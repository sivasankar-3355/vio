import { once } from 'node:events';
import { createServer } from 'node:http';
import { connectDatabase, type DatabaseConnection } from '@vio/database';
import type { Logger } from 'pino';
import { createApp } from './app';
import type { ApiConfig } from './config/env';

const shutdownTimeoutMs = 10_000;

export async function startGateway(
  config: ApiConfig,
  logger: Logger,
  signal: AbortSignal,
  connect: (
    config: ApiConfig['database'],
    logger: Logger,
  ) => Promise<Pick<DatabaseConnection, 'isReady' | 'close'>> = connectDatabase,
) {
  signal.throwIfAborted();
  let draining = false;
  let stopping: Promise<void> | undefined;
  const server = createServer(
    createApp({
      config,
      logger,
      isReady: async () => !draining && (await database.isReady()) && !draining,
    }),
  );

  const database = await connect(config.database, logger);
  try {
    signal.throwIfAborted();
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
