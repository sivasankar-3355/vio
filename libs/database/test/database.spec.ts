import mongoose from 'mongoose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { connectDatabase, parseDatabaseConfig } from '../src';

const uri = 'mongodb://fixture:synthetic-password@127.0.0.1:27017/vio?authSource=vio';
const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };

afterEach(() => {
  vi.restoreAllMocks();
  vi.clearAllMocks();
});

describe('database configuration', () => {
  it('uses conservative defaults with a supplied URI', () => {
    expect(parseDatabaseConfig({ MONGODB_URI: uri })).toEqual({
      MONGODB_URI: uri,
      MONGODB_MAX_POOL_SIZE: 5,
      MONGODB_MIN_POOL_SIZE: 0,
      MONGODB_SERVER_SELECTION_TIMEOUT_MS: 5000,
      MONGODB_CONNECT_TIMEOUT_MS: 5000,
      MONGODB_SOCKET_TIMEOUT_MS: 10000,
    });
  });

  it.each([
    ['MONGODB_URI', undefined],
    ['MONGODB_URI', 'http://sensitive'],
    ['MONGODB_URI', 'mongodb://:'],
    ['MONGODB_URI', 'mongodb://127.0.0.1/vio'],
    ['MONGODB_URI', uri + ' '],
    ['MONGODB_MAX_POOL_SIZE', '0'],
    ['MONGODB_MAX_POOL_SIZE', '51'],
    ['MONGODB_MIN_POOL_SIZE', '6'],
    ['MONGODB_MIN_POOL_SIZE', '-1'],
    ['MONGODB_CONNECT_TIMEOUT_MS', '0'],
    ['MONGODB_SERVER_SELECTION_TIMEOUT_MS', '1e3'],
    ['MONGODB_SOCKET_TIMEOUT_MS', '60001'],
  ])('rejects invalid %s without returning input values', (key, value) => {
    expect(() => parseDatabaseConfig({ MONGODB_URI: uri, [key]: value })).toThrow(
      expect.objectContaining({
        message: 'Invalid MongoDB configuration',
        invalidVariables: [key],
      }),
    );
  });
});

function mockConnection() {
  // Use a real disconnected Mongoose connection while replacing all network operations.
  const connection = mongoose.createConnection();
  vi.spyOn(mongoose, 'createConnection').mockReturnValue(connection);
  const ping = vi.spyOn(mongoose.mongo.Db.prototype, 'command').mockResolvedValue({ ok: 1 });
  const state = vi
    .spyOn(connection, 'readyState', 'get')
    .mockReturnValue(mongoose.STATES.disconnected);
  const open = vi.spyOn(connection, 'openUri').mockImplementation(async () => {
    Object.defineProperty(connection, 'db', { value: new mongoose.mongo.MongoClient(uri).db() });
    state.mockReturnValue(mongoose.STATES.connected);
    return connection;
  });
  const close = vi.spyOn(connection, 'destroy').mockImplementation(async () => {
    state.mockReturnValue(mongoose.STATES.disconnected);
  });
  return { connection, ping, open, close, state };
}

describe('explicit connection', () => {
  it('opens once, checks connectivity and reuses concurrent probes', async () => {
    const { connection, ping, open, state } = mockConnection();
    const database = await connectDatabase(parseDatabaseConfig({ MONGODB_URI: uri }), logger);
    expect(database.connection).toBe(connection);
    expect(open).toHaveBeenCalledWith(
      uri,
      expect.objectContaining({ bufferCommands: false, autoIndex: false, autoCreate: false }),
    );
    expect(ping.mock.calls[0]?.[0]).toEqual({ ping: 1 });
    expect(ping.mock.calls[0]?.[1]?.signal).toBeInstanceOf(AbortSignal);
    expect(await Promise.all([database.isReady(), database.isReady()])).toEqual([true, true]);
    expect(ping).toHaveBeenCalledTimes(2);
    ping.mockRejectedValueOnce(new Error(uri));
    expect(await database.isReady()).toBe(false);
    state.mockReturnValue(mongoose.STATES.disconnected);
    expect(await database.isReady()).toBe(false);
    expect(ping).toHaveBeenCalledTimes(3);
    await database.close();
  });

  it.each(['open', 'ping'] as const)('sanitizes a failed %s and cleans up', async (stage) => {
    const mocked = mockConnection();
    mocked[stage].mockImplementationOnce(() => {
      const error = new Error(uri);
      mocked.connection.emit('error', error);
      return Promise.reject(error);
    });
    await expect(
      connectDatabase(parseDatabaseConfig({ MONGODB_URI: uri }), logger),
    ).rejects.toThrow(
      expect.objectContaining({
        code: 'MONGODB_START_FAILED',
        message: 'MongoDB initialization failed',
      }),
    );
    expect(mocked.close).toHaveBeenCalledOnce();
    expect(JSON.stringify(logger.error.mock.calls)).not.toContain(uri);
  });

  it('shuts down once and rejects readiness after shutdown begins', async () => {
    const { close } = mockConnection();
    const database = await connectDatabase(parseDatabaseConfig({ MONGODB_URI: uri }), logger);
    const stopping = database.close();
    expect(database.close()).toBe(stopping);
    expect(await database.isReady()).toBe(false);
    await stopping;
    expect(close).toHaveBeenCalledOnce();
  });
});
