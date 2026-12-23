import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { connectDatabase, type DatabaseConnection } from '@vio/database';
import { Router } from 'express';
import type { Logger } from 'pino';
import { createApp } from './app';
import type { ApiConfig } from './config/env';
import { createFindingRepository } from './findings/finding-repository';
import { createAssignmentApp } from './internal/assignment-app';
import { createOperationScopeApp } from './internal/operation-scope-app';
import { createFindingRouter } from './routes/findings';
import { createScanRouter } from './routes/scans';
import { createScanRepository } from './scans/scan-repository';
import { createScanAssignmentService } from './scans/assignment-service';
import { createScanService } from './scans/scan-service';

const shutdownTimeoutMs = 10_000;

export async function startGateway(
  config: ApiConfig,
  logger: Logger,
  signal: AbortSignal,
  connect: (
    config: ApiConfig['database'],
    logger: Logger,
  ) => Promise<DatabaseConnection> = connectDatabase,
) {
  signal.throwIfAborted();
  let draining = false;
  let stopping: Promise<void> | undefined;
  const database = await connect(config.database, logger);
  const listeners: Server[] = [];
  let server: Server;
  async function listen(listener: Server, port: number, host: string) {
    listeners.push(listener);
    const listening = once(listener, 'listening');
    listener.listen(port, host);
    await listening;
  }
  async function closeListeners() {
    await Promise.all(
      listeners
        .filter((listener) => listener.listening)
        .map(
          (listener) =>
            new Promise<void>((resolve, reject) => {
              listener.close((error) => (error ? reject(error) : resolve()));
            }),
        ),
    );
  }
  try {
    signal.throwIfAborted();
    const repository = createScanRepository(database.connection);
    const scans = createScanService(repository);
    const apiRouter = Router().use(
      createScanRouter(scans),
      createFindingRouter(scans, createFindingRepository(database.connection)),
    );
    server = createServer(
      createApp({
        config,
        logger,
        isReady: async () => !draining && (await database.isReady()) && !draining,
        apiRouter,
      }),
    );
    const assignments = createScanAssignmentService(repository, config.SCAN_ASSIGNMENT_TTL_SECONDS);
    if (config.VIO_ASSIGNMENT_POD_IP) {
      const privateServer = createServer(
        { requestTimeout: 10_000, headersTimeout: 5_000 },
        createAssignmentApp(logger, assignments),
      );
      await listen(privateServer, 3002, config.VIO_ASSIGNMENT_POD_IP);
    }
    if (config.VIO_OPERATION_SCOPE_POD_IP) {
      const scopeServer = createServer(
        { requestTimeout: 10_000, headersTimeout: 5_000 },
        createOperationScopeApp(logger, assignments),
      );
      await listen(scopeServer, 3003, config.VIO_OPERATION_SCOPE_POD_IP);
    }
    await listen(server, config.PORT, config.HOST);
  } catch (error: unknown) {
    await closeListeners().catch(() => logger.error('HTTP shutdown failed during startup'));
    await database.close().catch(() => logger.error('MongoDB shutdown failed during startup'));
    throw error;
  }

  function shutdown(): Promise<void> {
    if (stopping) return stopping;
    draining = true;
    logger.info('API Gateway shutting down');

    const deadline = setTimeout(() => {
      logger.warn('HTTP shutdown deadline exceeded');
      process.exitCode = 1;
      listeners.forEach((listener) => listener.closeAllConnections());
    }, shutdownTimeoutMs);
    deadline.unref();

    stopping = closeListeners().finally(async () => {
      clearTimeout(deadline);
      await database.close();
    });

    return stopping;
  }

  return { server, shutdown };
}
