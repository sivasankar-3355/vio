import mongoose, { type Connection } from 'mongoose';
import type { DatabaseConfig } from './config';

interface DatabaseLogger {
  info(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

export interface DatabaseConnection {
  readonly connection: Connection;
  isReady(): Promise<boolean>;
  close(): Promise<void>;
}

export class DatabaseConnectionError extends Error {
  constructor(readonly code: 'MONGODB_START_FAILED' | 'MONGODB_CLOSE_FAILED') {
    super(
      code === 'MONGODB_START_FAILED' ? 'MongoDB initialization failed' : 'MongoDB shutdown failed',
    );
  }
}

export async function connectDatabase(
  config: DatabaseConfig,
  logger: DatabaseLogger,
): Promise<DatabaseConnection> {
  const connection = mongoose.createConnection();
  let closing: Promise<void> | undefined;
  let pendingPing: Promise<boolean> | undefined;

  connection.on('connected', () => logger.info('MongoDB connected'));
  connection.on('disconnected', () => logger.warn('MongoDB disconnected'));
  connection.on('error', () => logger.error('MongoDB connection error'));
  connection.on('close', () => logger.info('MongoDB connection closed'));

  function close(): Promise<void> {
    // Dispose the pool and remove it from Mongoose’s connection registry.
    closing ??= connection.destroy().then(
      () => undefined,
      () => {
        throw new DatabaseConnectionError('MONGODB_CLOSE_FAILED');
      },
    );
    return closing;
  }

  function isReady(): Promise<boolean> {
    const db = connection.db;
    if (closing || connection.readyState !== mongoose.STATES.connected || !db) {
      return Promise.resolve(false);
    }

    // Share one bounded probe across concurrent health requests.
    pendingPing ??= db
      .command({ ping: 1 }, { signal: AbortSignal.timeout(1000) })
      .then(
        () => !closing && connection.readyState === mongoose.STATES.connected,
        () => false,
      )
      .finally(() => {
        pendingPing = undefined;
      });

    return pendingPing;
  }

  try {
    await connection.openUri(config.MONGODB_URI, {
      maxPoolSize: config.MONGODB_MAX_POOL_SIZE,
      minPoolSize: config.MONGODB_MIN_POOL_SIZE,
      serverSelectionTimeoutMS: config.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
      connectTimeoutMS: config.MONGODB_CONNECT_TIMEOUT_MS,
      socketTimeoutMS: config.MONGODB_SOCKET_TIMEOUT_MS,
      waitQueueTimeoutMS: config.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
      monitorCommands: false,
      mongodbLogComponentSeverities: { default: 'off' },
      bufferCommands: false,
      autoCreate: false,
      autoIndex: false,
    });
    if (await isReady()) return { connection, isReady, close };
  } catch {
    // The driver can include endpoints and credentials in diagnostics.
  }

  await close().catch(() =>
    logger.error('Unable to close partially initialized MongoDB connection'),
  );
  throw new DatabaseConnectionError('MONGODB_START_FAILED');
}
