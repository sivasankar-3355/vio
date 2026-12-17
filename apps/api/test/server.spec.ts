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

it('keeps protected scan routes unmounted in the production Gateway composition', async () => {
  const scanId = '79db5800-f0e2-4e01-aed6-01e6b1ca1434';
  const connection = mongoose.createConnection();
  const scans = connection.collection('scans');
  const read = vi.spyOn(scans, 'findOne');
  const mutate = vi.spyOn(scans, 'findOneAndUpdate');
  const insert = vi.spyOn(scans, 'insertOne');
  const connect = vi.fn().mockResolvedValue({
    connection,
    isReady: () => true,
    close: () => connection.destroy(),
  });
  const request = globalThis.fetch;
  const outboundFetch = vi
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('Unexpected fetch'));
  try {
    const gateway = await startGateway(config, logger, new AbortController().signal, connect);
    try {
      const address = gateway.server.address();
      if (!address || typeof address === 'string') throw new Error('No HTTP listener');
      const base = 'http://127.0.0.1:' + address.port;
      const proposedRoutes = [
        { path: '/scans/' + scanId + '/scope', method: 'GET' },
        {
          path: '/scans/' + scanId + '/transitions',
          method: 'POST',
          body: { expected: 'ACCEPTED', next: 'INITIALIZING' },
        },
        {
          path: '/scans/' + scanId + '/snapshot',
          method: 'POST',
          body: { checkoutExecutionId: scanId, commitSha: 'a'.repeat(40), artifactId: scanId },
        },
        {
          path: '/scans/' + scanId + '/assignment/verify',
          method: 'POST',
          body: { workloadId: 'orchestrator', assignmentCredential: 'A'.repeat(43) },
        },
        { path: '/scans/initiate', method: 'POST', body: { scanId } },
      ];
      const headerCases: HeadersInit[] = [
        { 'Content-Type': 'application/json' },
        {
          'Content-Type': 'application/json',
          Authorization: 'Bearer synthetic-unverified-token',
          'X-Workload-Identity': 'orchestrator',
        },
      ];
      for (const prefix of ['/internal/v1', '/api/v1']) {
        for (const { path, method, body } of proposedRoutes) {
          for (const headers of headerCases) {
            const response = await request(base + prefix + path, {
              method,
              headers,
              body: body === undefined ? undefined : JSON.stringify(body),
            });
            expect(response.status).toBe(404);
            expect(await response.json()).toEqual({
              error: {
                code: 'NOT_FOUND',
                message: 'Route not found',
                requestId: response.headers.get('x-request-id'),
              },
            });
          }
        }
      }
      for (const [method, path] of [
        ['GET', '/debug'],
        ['GET', '/metrics'],
        ['GET', '/openapi.json'],
        ['POST', '/api/v1/fixture/42'],
        ['PATCH', '/api/v1/scans/' + scanId],
        ['DELETE', '/api/v1/scans/' + scanId],
        ['POST', '/internal/v1/workload-tokens'],
        ['POST', '/internal/v1/tokens'],
        ['POST', '/api/v1/workload-tokens'],
      ]) {
        expect((await request(base + path, { method })).status).toBe(404);
      }
      const head = await request(base + '/health/live', { method: 'HEAD' });
      expect(head.status).toBe(200);
      expect(await head.text()).toBe('');
      const options = await request(base + '/health/live', { method: 'OPTIONS' });
      expect(options.status).toBe(200);
      expect(options.headers.get('allow')?.split(/,\s*/).sort()).toEqual(['GET', 'HEAD']);
      expect(read).not.toHaveBeenCalled();
      expect(mutate).not.toHaveBeenCalled();
      expect(insert).not.toHaveBeenCalled();
      expect(outboundFetch).not.toHaveBeenCalled();
    } finally {
      await gateway.shutdown();
    }
  } finally {
    outboundFetch.mockRestore();
  }
});
