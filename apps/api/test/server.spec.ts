import { DatabaseConnectionError } from '@vio/database';
import mongoose from 'mongoose';
import { describe, expect, it, vi } from 'vitest';
import { parseEnvironment } from '../src/config/env';
import { createLogger } from '../src/config/logger';
import { startGateway } from '../src/server';
import { databaseEnvironment } from './fixtures';

const config = { ...parseEnvironment(databaseEnvironment), PORT: 0 };
const logger = createLogger('silent');

describe('API Gateway database lifecycle', () => {
  it('rejects startup on database failure', async () => {
    const connect = vi.fn().mockRejectedValue(new DatabaseConnectionError('MONGODB_START_FAILED'));
    await expect(
      startGateway(config, logger, new AbortController().signal, connect),
    ).rejects.toThrow('MongoDB initialization failed');
  });

  it('closes the database when shutdown is signaled during initialization', async () => {
    const controller = new AbortController();
    const close = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
    const connection = mongoose.createConnection();
    const connect = vi.fn().mockImplementation(() => {
      controller.abort();
      return Promise.resolve({ isReady: vi.fn(), close, connection });
    });
    try {
      await expect(startGateway(config, logger, controller.signal, connect)).rejects.toThrow(
        expect.objectContaining({ name: 'AbortError' }),
      );
      expect(close).toHaveBeenCalledOnce();
    } finally {
      await connection.destroy();
    }
  });

  it('serves database readiness separately from liveness and closes the database after HTTP', async () => {
    const isReady = vi.fn().mockResolvedValue(true);
    const connection = mongoose.createConnection();
    const close = vi.fn(() => connection.destroy());
    const connect = vi.fn().mockResolvedValue({ isReady, close, connection });
    const gateway = await startGateway(config, logger, new AbortController().signal, connect);
    expect(connect).toHaveBeenCalledWith(config.database, logger);
    try {
      const address = gateway.server.address();
      if (!address || typeof address === 'string') throw new Error('No HTTP listener');
      const base = `http://127.0.0.1:${address.port}`;
      expect((await fetch(base + '/health/ready')).status).toBe(200);
      isReady.mockResolvedValue(false);
      const unavailable = await fetch(base + '/health/ready');
      expect(unavailable.status).toBe(503);
      expect(await unavailable.json()).toEqual({ status: 'not_ready' });
      expect((await fetch(base + '/health/live')).status).toBe(200);
      expect(isReady).toHaveBeenCalledTimes(2);
      isReady.mockResolvedValue(true);
      expect((await fetch(base + '/health/ready')).status).toBe(200);
      close.mockImplementation(async () => {
        expect(gateway.server.listening).toBe(false);
        await connection.destroy();
      });
      const stopping = gateway.shutdown();
      expect(gateway.shutdown()).toBe(stopping);
      await stopping;
      expect(close).toHaveBeenCalledOnce();
    } finally {
      await gateway.shutdown();
    }
  });
});
