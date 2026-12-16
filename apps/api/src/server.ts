import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { connectDatabase, type DatabaseConnection } from '@vio/database';
import { Router } from 'express';
import type { Logger } from 'pino';
import { createApp } from './app';
import type { ApiConfig } from './config/env';
import { createFindingRepository } from './findings/finding-repository';
import { createFindingRouter } from './routes/findings';
import { createScanRouter } from './routes/scans';
import { createScanRepository } from './scans/scan-repository';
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
  let server: Server;
  try {
    signal.throwIfAborted();
    const scans = createScanService(createScanRepository(database.connection));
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
    const listening = once(server, 'listening');
    server.listen(config.PORT, config.HOST);
    await listening;
  } catch (error: unknown) {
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
      server.closeAllConnections();
    }, shutdownTimeoutMs);
    deadline.unref();

    stopping = new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    }).finally(async () => {
      clearTimeout(deadline);
      await database.close();
    });

    return stopping;
  }

  return { server, shutdown };
}
