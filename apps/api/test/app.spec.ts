import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { Writable } from 'node:stream';
import { Router } from 'express';
import mongoose, { mongo, type Connection } from 'mongoose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { createApp } from '../src/app';
import { parseEnvironment } from '../src/config/env';
import { createLogger } from '../src/config/logger';
import { AppError } from '../src/errors/app-error';
import {
  createFindingRepository,
  type FindingRepository,
} from '../src/findings/finding-repository';
import { toFindingResponse } from '../src/findings/finding-response';
import { createFindingRouter } from '../src/routes/findings';
import { validateRequest } from '../src/middleware/validate-request';
import { createScanRouter } from '../src/routes/scans';
import { buildScanScope } from '../src/scans/scan-policy';
import { createScanRepository } from '../src/scans/scan-repository';
import { createScanService } from '../src/scans/scan-service';

import { databaseEnvironment } from './fixtures';

const allowedOrigin = 'http://localhost:4200';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const servers: Server[] = [];
const clientFetch = globalThis.fetch;

async function startTestApp(environment: NodeJS.ProcessEnv = {}, apiRouter?: Router) {
  const logLines: string[] = [];
  const destination = new Writable({
    write(chunk, _encoding, done) {
      logLines.push(String(chunk));
      done();
    },
  });
  let ready = true;
  const server = createServer(
    createApp({
      config: parseEnvironment({ NODE_ENV: 'test', ...databaseEnvironment, ...environment }),
      logger: createLogger('info', destination),
      isReady: () => ready,
      apiRouter,
    }),
  );
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  servers.push(server);
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected an HTTP listener');

  return {
    fetch: (path: string, init?: RequestInit) =>
      clientFetch(`http://127.0.0.1:${address.port}${path}`, init),
    setUnready: () => {
      ready = false;
    },
    logLines,
  };
}

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (server) =>
        new Promise<void>((resolve, reject) => {
          server.close((error) => (error ? reject(error) : resolve()));
          server.closeAllConnections();
        }),
    ),
  );
});

describe('POST /api/v1/scans', () => {
  const input = { repositoryUrl: 'https://GITHUB.com:443/Example/App.git/' };
  let connection: Connection;

  beforeEach(() => {
    connection = mongoose.createConnection();
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await connection.destroy();
  });

  async function startScans(environment: NodeJS.ProcessEnv = {}) {
    const insert = vi
      .spyOn(connection.collection('scans'), 'insertOne')
      .mockResolvedValue({ acknowledged: true, insertedId: new mongo.ObjectId() });
    const router = createScanRouter(createScanService(createScanRepository(connection)));
    const app = await startTestApp(environment, router);
    return {
      ...app,
      insert,
      post: (body: unknown, headers: Record<string, string> = {}) =>
        app.fetch('/api/v1/scans', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...headers },
          body: JSON.stringify(body),
        }),
    };
  }

  it('persists only a new authoritative record and returns the public DTO', async () => {
    const fetch = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Unexpected fetch'));
    const app = await startScans();
    const response = await app.post(input, {
      'Content-Type': 'application/json; charset=utf-8',
      Origin: allowedOrigin,
      'X-Request-Id': 'caller-supplied',
    });
    expect(response.status).toBe(201);
    expect(response.headers.get('x-request-id')).toMatch(uuid);
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect(response.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
    expect(app.insert).toHaveBeenCalledOnce();
    const [document] = app.insert.mock.calls[0];
    const { _id: scanId, createdAt }: { _id?: unknown; createdAt?: unknown } = document;
    expect(scanId).toMatch(uuid);
    if (!(createdAt instanceof Date)) throw new Error('Expected a server timestamp');
    expect(document).toEqual({
      _id: scanId,
      repository: {
        canonicalUrl: 'https://github.com/Example/App',
        owner: 'Example',
        repository: 'App',
      },
      allowedActions: [
        'repository-checkout',
        'sast',
        'sca',
        'secrets',
        'api-security',
        'container',
        'iac',
        'ai-security',
      ],
      status: 'ACCEPTED',
      createdAt,
      updatedAt: createdAt,
    });
    expect(await response.json()).toEqual({
      scanId,
      repositoryUrl: 'https://github.com/Example/App',
      status: 'ACCEPTED',
      createdAt: createdAt.toISOString(),
    });
    expect(fetch).not.toHaveBeenCalled();
    expect(app.logLines.join('')).not.toContain(input.repositoryUrl);
  });

  it.each(
    [
      {},
      [input],
      { repositoryUrl: 42 },
      { repositoryUrl: [input.repositoryUrl] },
      { repositoryUrl: { $ne: null } },
      { ...input, allowedActions: ['*'] },
      { ...input, snapshot: { artifactId: 'fixture-artifact' } },
      { ...input, storageId: 'fixture-storage' },
      { ...input, assignment: { status: 'ACTIVE' } },
      { ...input, assignmentCredential: 'synthetic-assignment-credential' },
      { ...input, credentialHash: 'synthetic-credential-hash' },
      { ...input, $set: { status: 'RUNNING' } },
      ...['unexpected', 'scanId', 'scope', 'allowedActions', 'status', 'snapshot', 'createdAt'].map(
        (field) => ({ ...input, [field]: 'caller-supplied' }),
      ),
    ].map((body) => ({ body })),
  )('rejects invalid request shapes before storage ($body)', async ({ body }) => {
    const app = await startScans();
    await expectError(await app.post(body), 400, 'VALIDATION_ERROR', 'Invalid request');
    expect(app.insert).not.toHaveBeenCalled();
  });

  it.each([
    '',
    'x'.repeat(201),
    'not a URL',
    'http://github.com/example/app',
    'https://localhost/example/app',
    'https://10.0.0.3/example/app',
    'https://169.254.169.254/example/app',
    'https://github.com.example.test/example/app',
    'https://user:password@github.com/example/app',
    'https://github.com:8443/example/app',
    'https://github.com/example/app/issues',
    'https://github.com/example/app?parameter=value',
    'https://github.com/example/app#fragment',
    'https://github.com/example/../app',
    'https://github.com/example/%2e%2e/app',
  ])('rejects invalid repository URLs before storage (%s)', async (repositoryUrl) => {
    const app = await startScans();
    await expectError(
      await app.post({ repositoryUrl }),
      400,
      'INVALID_REPOSITORY_URL',
      'Invalid GitHub repository URL',
    );
    expect(app.insert).not.toHaveBeenCalled();
  });

  it.each(['?&&', '?scope=caller-supplied&scope=duplicate', '?scope[%24ne]=value'])(
    'requires an empty raw creation query before storage (%s)',
    async (query) => {
      const app = await startScans();
      await expectError(
        await app.fetch('/api/v1/scans' + query, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(input),
        }),
        400,
        'VALIDATION_ERROR',
        'Invalid request',
      );
      expect(app.insert).not.toHaveBeenCalled();
    },
  );

  it('rejects unsupported content types, invalid JSON and oversized bodies before storage', async () => {
    const app = await startScans({ REQUEST_BODY_LIMIT: '128b' });
    await expectError(
      await app.post(input, { 'Content-Type': 'text/plain' }),
      415,
      'UNSUPPORTED_MEDIA_TYPE',
      'Content-Type must be application/json',
    );
    await expectError(
      await app.post({ repositoryUrl: 'x'.repeat(128) }),
      413,
      'PAYLOAD_TOO_LARGE',
      'Request body is too large',
    );
    await expectError(
      await app.fetch('/api/v1/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{"repositoryUrl":',
      }),
      400,
      'MALFORMED_JSON',
      'Malformed JSON body',
    );
    expect(app.insert).not.toHaveBeenCalled();
  });

  it('sanitizes storage failures and counts scan requests against the rate limit', async () => {
    const app = await startScans({ RATE_LIMIT_MAX_REQUESTS: '1' });
    app.insert.mockRejectedValueOnce(new Error('mongodb://fixture:secret@internal-host'));
    await expectError(await app.post(input), 503, 'SCAN_STORAGE_ERROR', 'Scan storage unavailable');
    await expectError(await app.post(input), 429, 'RATE_LIMIT_EXCEEDED', 'Too many requests');
    expect(app.insert).toHaveBeenCalledOnce();
    expect(app.logLines.join('')).not.toMatch(/secret|internal-host/);
  });
});

describe('scan read APIs', () => {
  const scanId = '79db5800-f0e2-4e01-aed6-01e6b1ca1434';
  const scan = {
    scanId,
    repositoryUrl: 'https://github.com/example/project',
    status: 'COMPLETED' as const,
    createdAt: new Date('2026-01-01T00:00:00Z'),
    startedAt: new Date('2026-01-01T00:00:01Z'),
    completedAt: new Date('2026-01-01T00:00:02Z'),
    commitSha: 'a'.repeat(40),
    _id: 'internal-db-field',
    allowedActions: ['internal-scope'],
    snapshot: { artifactId: 'internal-artifact' },
    __v: 0,
  };
  const publicScan = {
    scanId,
    repositoryUrl: scan.repositoryUrl,
    status: scan.status,
    createdAt: scan.createdAt.toISOString(),
    startedAt: scan.startedAt.toISOString(),
    completedAt: scan.completedAt.toISOString(),
    commitSha: scan.commitSha,
  };

  async function startReads(environment: NodeJS.ProcessEnv = {}) {
    const repository = {
      insert: vi.fn(),
      listSummaries: vi.fn().mockResolvedValue([]),
      findSummaryById: vi.fn().mockResolvedValue(scan),
      transition: vi.fn(),
    };
    const app = await startTestApp(environment, createScanRouter(createScanService(repository)));
    return { ...app, ...repository };
  }

  it('returns an empty page with the defaults and existing security headers', async () => {
    const app = await startReads();
    const response = await app.fetch('/api/v1/scans', { headers: { Origin: allowedOrigin } });
    expect(response.status).toBe(200);
    expect(response.headers.get('x-request-id')).toMatch(uuid);
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect(response.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
    expect(await response.json()).toEqual({ data: [], page: 1, limit: 20, hasNextPage: false });
    expect(app.listSummaries).toHaveBeenCalledExactlyOnceWith({ page: 1, limit: 20 });
  });

  it('filters, returns only the requested rows and reports whether another page is available', async () => {
    const app = await startReads();
    app.listSummaries.mockResolvedValueOnce([scan, scan]);
    const response = await app.fetch('/api/v1/scans?page=2&limit=1&status=COMPLETED');
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      data: [publicScan],
      page: 2,
      limit: 1,
      hasNextPage: true,
    });
    expect(app.listSummaries).toHaveBeenCalledExactlyOnceWith({
      page: 2,
      limit: 1,
      status: 'COMPLETED',
    });
  });

  it('accepts each pagination boundary and stops advertising pages outside the window', async () => {
    const app = await startReads();
    app.listSummaries.mockResolvedValueOnce(Array.from({ length: 101 }, () => scan));
    const response = await app.fetch('/api/v1/scans?page=101&limit=100');
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      data: Array.from({ length: 100 }, () => publicScan),
      page: 101,
      limit: 100,
      hasNextPage: false,
    });
    const lastPage = await app.fetch('/api/v1/scans?page=1000&limit=1');
    expect(lastPage.status).toBe(200);
    expect(app.listSummaries.mock.calls).toEqual([
      [{ page: 101, limit: 100 }],
      [{ page: 1000, limit: 1 }],
    ]);
  });

  it('exposes only approved detail fields', async () => {
    const app = await startReads();
    const response = await app.fetch('/api/v1/scans/' + scanId);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(publicScan);
    expect(app.findSummaryById).toHaveBeenCalledExactlyOnceWith(scanId);
  });

  it.each([
    'page=-1',
    'page=0',
    'limit=0',
    'page=1.5',
    'limit=1e2',
    'page=01',
    'page=+1',
    'page=1001',
    'page=102&limit=100',
    'limit=101',
    'status=PENDING',
    'status=',
    'page=1&page=2',
    'page=1&page=1',
    'page=1&%70age=2',
    'limit=%31',
    'page[]=1',
    'status[nested][name]=RUNNING',
    'status%5B%24ne%5D=FAILED',
    '%24where=value',
    'sort=createdAt',
    'projection=snapshot',
    'unknown=1',
    'page=1&&limit=2',
    'page=1&',
    'page',
    'page=' + '9'.repeat(129),
  ])('rejects ambiguous or unsupported raw query %s before repository calls', async (query) => {
    const app = await startReads();
    await expectError(
      await app.fetch('/api/v1/scans?' + query),
      400,
      'VALIDATION_ERROR',
      'Invalid request',
    );
    expect(app.listSummaries).not.toHaveBeenCalled();
  });

  it.each(['invalid', '79DB5800-F0E2-4E01-AED6-01E6B1CA1434', '%ZZ', scanId + '?sort=createdAt'])(
    'rejects invalid details input %s before repository calls',
    async (suffix) => {
      const app = await startReads();
      await expectError(
        await app.fetch('/api/v1/scans/' + suffix),
        400,
        'VALIDATION_ERROR',
        'Invalid request',
      );
      expect(app.findSummaryById).not.toHaveBeenCalled();
    },
  );

  it('sanitizes unexpected errors and rate limits reads', async () => {
    const app = await startReads({ RATE_LIMIT_MAX_REQUESTS: '1' });
    app.listSummaries.mockRejectedValueOnce(new Error('mongodb://fixture:secret@internal-host'));
    await expectError(
      await app.fetch('/api/v1/scans?status=RUNNING'),
      500,
      'INTERNAL_ERROR',
      'Internal server error',
    );
    await expectError(
      await app.fetch('/api/v1/scans/' + scanId),
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many requests',
    );
    expect(app.findSummaryById).not.toHaveBeenCalled();
    expect(app.logLines.join('')).not.toMatch(/secret|internal-host|status=RUNNING/);
  });

  it('maps missing records and database failures to sanitized HTTP responses', async () => {
    const connection = mongoose.createConnection();
    try {
      const findOne = vi.spyOn(connection.collection('scans'), 'findOne');
      findOne.mockResolvedValueOnce(null);
      findOne.mockRejectedValueOnce(new Error('mongodb://fixture:secret@internal-host'));
      const router = createScanRouter(createScanService(createScanRepository(connection)));
      const app = await startTestApp({}, router);
      const path = '/api/v1/scans/' + scanId;
      await expectError(await app.fetch(path), 404, 'SCAN_NOT_FOUND', 'Scan not found');
      await expectError(
        await app.fetch(path),
        503,
        'SCAN_STORAGE_ERROR',
        'Scan storage unavailable',
      );
      expect(app.logLines.join('')).not.toMatch(/secret|internal-host/);
    } finally {
      await connection.destroy();
    }
  });
});

describe('POST /api/v1/scans/:scanId/cancel', () => {
  const scanId = '79db5800-f0e2-4e01-aed6-01e6b1ca1434';
  const path = '/api/v1/scans/' + scanId + '/cancel';
  const createdAt = new Date('2026-01-01T00:00:00Z');
  const completedAt = new Date('2026-01-01T00:00:02Z');
  const scope = buildScanScope({ repositoryUrl: 'https://github.com/example/project' });
  const cancelled = {
    _id: scanId,
    ...scope,
    status: 'CANCELLED',
    createdAt,
    completedAt,
    updatedAt: completedAt,
  };
  let connection: Connection;

  beforeEach(() => {
    connection = mongoose.createConnection();
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await connection.destroy();
  });

  async function startCancellation(environment: NodeJS.ProcessEnv = {}) {
    const collection = connection.collection<{ _id: string; status: string }>('scans');
    const update = vi.spyOn(collection, 'findOneAndUpdate').mockResolvedValue(null);
    const find = vi.spyOn(collection, 'findOne').mockResolvedValue(null);
    const deleteOne = vi.spyOn(collection, 'deleteOne');
    const router = createScanRouter(createScanService(createScanRepository(connection)));
    const app = await startTestApp(environment, router);
    return {
      ...app,
      update,
      find,
      deleteOne,
      post: (requestPath = path, init?: RequestInit) =>
        app.fetch(requestPath, { ...init, method: 'POST' }),
    };
  }

  it('updates only status and server timestamps and returns the same safe DTO on replay', async () => {
    const app = await startCancellation();
    app.update.mockResolvedValueOnce(cancelled);
    app.find.mockResolvedValueOnce(cancelled);
    const publicScan = {
      scanId,
      repositoryUrl: scope.repository.canonicalUrl,
      status: 'CANCELLED',
      createdAt: createdAt.toISOString(),
      completedAt: completedAt.toISOString(),
    };
    const first = await app.post(path, {
      headers: { Origin: allowedOrigin, 'X-Request-Id': 'fake' },
    });
    expect(first.status).toBe(200);
    expect(first.headers.get('x-request-id')).toMatch(uuid);
    expect(first.headers.get('x-content-type-options')).toBe('nosniff');
    expect(first.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
    expect(await first.json()).toEqual(publicScan);
    const replay = await app.post();
    expect(replay.status).toBe(200);
    expect(await replay.json()).toEqual(publicScan);
    expect(app.update).toHaveBeenCalledTimes(2);
    for (const attempt of [1, 2]) {
      expect(app.update).toHaveBeenNthCalledWith(
        attempt,
        { _id: scanId, status: 'ACCEPTED' },
        [
          {
            $set: {
              status: 'CANCELLED',
              updatedAt: '$$NOW',
              completedAt: '$$NOW',
              assignment: {
                $cond: [
                  { $eq: ['$assignment.status', 'ACTIVE'] },
                  { $mergeObjects: ['$assignment', { status: 'REVOKED', revokedAt: '$$NOW' }] },
                  { $ifNull: ['$assignment', '$$REMOVE'] },
                ],
              },
            },
          },
        ],
        expect.objectContaining({ upsert: false, maxTimeMS: 2000 }),
      );
    }
    expect(app.deleteOne).not.toHaveBeenCalled();
  });

  it.each(['INITIALIZING', 'RUNNING', 'CANCELLING', 'COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED'])(
    'returns a conflict when the persisted status is %s',
    async (status) => {
      const app = await startCancellation();
      app.find.mockResolvedValueOnce({ ...cancelled, status });
      await expectError(
        await app.post(),
        409,
        'SCAN_STATE_CONFLICT',
        'Only pending scans can be cancelled. Active scan cancellation is unavailable.',
      );
    },
  );

  it('returns 404 for a missing scan and provides no DELETE alternative', async () => {
    const app = await startCancellation();
    await expectError(await app.post(), 404, 'SCAN_NOT_FOUND', 'Scan not found');
    await expectError(
      await app.fetch(path, { method: 'DELETE' }),
      404,
      'NOT_FOUND',
      'Route not found',
    );
    expect(app.update).toHaveBeenCalledTimes(1);
    expect(app.deleteOne).not.toHaveBeenCalled();
  });

  it.each([
    '/api/v1/scans/invalid/cancel',
    '/api/v1/scans/%zz/cancel',
    '/api/v1/scans/' + scanId.toUpperCase() + '/cancel',
    path + '?status=CANCELLED',
    path + '?status%5B%24ne%5D=RUNNING',
  ])('rejects an invalid path or query %s before MongoDB', async (requestPath) => {
    const app = await startCancellation();
    await expectError(await app.post(requestPath), 400, 'VALIDATION_ERROR', 'Invalid request');
    expect(app.update).not.toHaveBeenCalled();
    expect(app.find).not.toHaveBeenCalled();
  });

  it.each([
    { status: 'CANCELLED' },
    { assignment: { status: 'ACTIVE' } },
    { assignmentCredential: 'synthetic-assignment-credential' },
    { credentialHash: 'synthetic-credential-hash' },
    { allowedActions: ['*'] },
    { storageId: 'fixture-storage' },
    { repository: scope.repository },
    { snapshot: { commitSha: 'a'.repeat(40) } },
    { completedAt: '2026-01-01T00:00:00Z' },
    { scanId },
    { $set: { status: 'RUNNING' } },
    {},
  ])('rejects JSON payload %j before MongoDB', async (body) => {
    const app = await startCancellation();
    await expectError(
      await app.post(path, {
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      }),
      400,
      'VALIDATION_ERROR',
      'Invalid request',
    );
    expect(app.update).not.toHaveBeenCalled();
    expect(app.find).not.toHaveBeenCalled();
  });

  it('rejects non-JSON payloads before MongoDB', async () => {
    const app = await startCancellation();
    await expectError(
      await app.post(path, { body: 'status=CANCELLED' }),
      400,
      'VALIDATION_ERROR',
      'Invalid request',
    );
    expect(app.update).not.toHaveBeenCalled();
  });

  it('sanitizes update and fallback read failures and retains rate limiting', async () => {
    const app = await startCancellation({ RATE_LIMIT_MAX_REQUESTS: '2' });
    const failure = new Error('mongodb://fixture:secret@internal-host');
    app.update.mockRejectedValueOnce(failure);
    app.find.mockRejectedValueOnce(failure);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      await expectError(await app.post(), 503, 'SCAN_STORAGE_ERROR', 'Scan storage unavailable');
    }
    await expectError(await app.post(), 429, 'RATE_LIMIT_EXCEEDED', 'Too many requests');
    expect(app.update).toHaveBeenCalledTimes(2);
    expect(app.logLines.join('')).not.toMatch(/secret|internal-host/);
  });
});

async function expectError(response: Response, status: number, code: string, message: string) {
  expect(response.status).toBe(status);
  const requestId = response.headers.get('x-request-id');
  expect(requestId).toMatch(uuid);
  expect(await response.json()).toEqual({ error: { code, message, requestId } });
}

describe('HTTP foundation', () => {
  it('reports liveness and readiness without caching or infrastructure details', async () => {
    const app = await startTestApp();
    const live = await app.fetch('/health/live');
    expect(live.status).toBe(200);
    expect(live.headers.get('cache-control')).toBe('no-store');
    expect(await live.json()).toEqual({ status: 'ok' });
    const ready = await app.fetch('/health/ready');
    expect(ready.status).toBe(200);
    expect(ready.headers.get('cache-control')).toBe('no-store');
    expect(await ready.json()).toEqual({ status: 'ready' });
    app.setUnready();
    const draining = await app.fetch('/health/ready');
    expect(draining.status).toBe(503);
    expect(await draining.json()).toEqual({ status: 'not_ready' });
    expect((await app.fetch('/health/live')).status).toBe(200);
  });

  it('uses Helmet headers and creates a fresh server-owned request ID for each request', async () => {
    const app = await startTestApp();
    const first = await app.fetch('/health/live', {
      headers: { 'X-Request-Id': 'client-supplied' },
    });
    const second = await app.fetch('/health/live');
    expect(first.headers.get('x-content-type-options')).toBe('nosniff');
    expect(first.headers.get('content-security-policy')).toBeTruthy();
    expect(first.headers.get('x-powered-by')).toBeNull();
    expect(first.headers.get('x-request-id')).toMatch(uuid);
    expect(second.headers.get('x-request-id')).toMatch(uuid);
    expect(first.headers.get('x-request-id')).not.toBe(second.headers.get('x-request-id'));
  });

  it('allows configured origins and handles browser preflight without credentials', async () => {
    const app = await startTestApp();
    const headers = { Origin: allowedOrigin };
    const response = await app.fetch('/health/live', { headers });
    expect(response.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
    expect(response.headers.get('access-control-allow-credentials')).toBeNull();
    expect(response.headers.get('access-control-expose-headers')).toBe('X-Request-Id');
    const preflight = await app.fetch('/api/v1/scans', {
      method: 'OPTIONS',
      headers: { ...headers, 'Access-Control-Request-Method': 'POST' },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get('access-control-allow-origin')).toBe(allowedOrigin);
    expect(preflight.headers.get('access-control-allow-methods')).toContain('POST');
    for (const origin of ['http://localhost:4201', 'null']) {
      const denied = await app.fetch('/health/live', { headers: { Origin: origin } });
      expect(denied.headers.get('access-control-allow-origin')).toBeNull();
    }
  });

  it('rate-limits API requests without trusting forwarded IPs or counting health probes', async () => {
    const app = await startTestApp({ RATE_LIMIT_MAX_REQUESTS: '1' });
    expect((await app.fetch('/health/live')).status).toBe(200);
    expect((await app.fetch('/api/v1/scans')).status).toBe(404);
    const limited = await app.fetch('/api/v1/scans', {
      headers: { 'X-Forwarded-For': '198.51.100.7' },
    });
    expect(limited.headers.get('retry-after')).toBeTruthy();
    await expectError(limited, 429, 'RATE_LIMIT_EXCEEDED', 'Too many requests');
    expect((await app.fetch('/health/ready')).status).toBe(200);
  });

  it('returns a safe 404 for unsupported routes', async () => {
    const app = await startTestApp();
    await expectError(await app.fetch('/api/v1/scans'), 404, 'NOT_FOUND', 'Route not found');
    const submission = await app.fetch('/api/v1/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repositoryUrl: 'https://github.com/example/project' }),
    });
    await expectError(submission, 404, 'NOT_FOUND', 'Route not found');
  });

  it('returns sanitized errors for malformed, oversized and compressed JSON', async () => {
    const app = await startTestApp({ REQUEST_BODY_LIMIT: '32b' });
    const send = (body: string, headers: Record<string, string> = {}) =>
      app.fetch('/api/v1/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body,
      });
    await expectError(await send('{"secret":'), 400, 'MALFORMED_JSON', 'Malformed JSON body');
    await expectError(
      await send(JSON.stringify({ data: 'x'.repeat(50) })),
      413,
      'PAYLOAD_TOO_LARGE',
      'Request body is too large',
    );
    await expectError(
      await send('{}', { 'Content-Encoding': 'gzip' }),
      415,
      'UNSUPPORTED_BODY_ENCODING',
      'Unsupported body encoding',
    );
  });

  it('keeps malformed request content out of operational logs', async () => {
    const app = await startTestApp();
    const response = await app.fetch('/api/v1/scans?token=fixture-query-marker', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"credential":"fixture-body-marker"',
    });

    await expectError(response, 400, 'MALFORMED_JSON', 'Malformed JSON body');
    const logs = app.logLines.join('');
    expect(logs).toContain('"statusCode":400');
    expect(logs).not.toMatch(/fixture-(query|body)-marker/);
  });

  it('validates bodies, parameters and query inputs and exposes only parsed values', async () => {
    const router = Router();
    router.post(
      '/fixture/:id',
      validateRequest(
        z.object({
          body: z.object({ name: z.string().trim().min(1) }),
          params: z.object({ id: z.string().regex(/^\d+$/).transform(Number) }),
          query: z.object({ mode: z.literal('preview') }),
        }),
      ),
      (_request, response) => {
        response.json(response.locals.validated);
      },
    );
    const app = await startTestApp({}, router);
    const send = (path: string, body: object) =>
      app.fetch(`/api/v1/fixture/${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

    const valid = await send('42?mode=preview&ignored=1', { name: ' example ', ignored: 1 });
    expect(valid.status).toBe(200);
    expect(await valid.json()).toEqual({
      body: { name: 'example' },
      params: { id: 42 },
      query: { mode: 'preview' },
    });
    const invalid = await send('bad-id?mode=disallowed', { name: ' ' });
    await expectError(invalid, 400, 'VALIDATION_ERROR', 'Invalid request');
    const invalidEncoding = await send('%C0?mode=preview', { name: 'example' });
    await expectError(invalidEncoding, 400, 'VALIDATION_ERROR', 'Invalid request');
  });

  it('logs request metadata and safe application errors without sensitive content', async () => {
    const router = Router();
    router.post('/fixture/:id', async () => {
      throw new Error('sensitive-exception with /tmp/private-path');
    });
    const app = await startTestApp({}, router);
    const response = await app.fetch('/api/v1/fixture/sensitive-id?token=sensitive-query', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer sensitive-authorization',
        Cookie: 'session=sensitive-cookie',
        'Content-Type': 'application/json',
      },
      body: '{"secret":"sensitive-body"}',
    });

    const requestId = response.headers.get('x-request-id');
    await expectError(response, 500, 'INTERNAL_ERROR', 'Internal server error');
    expect(app.logLines.join('')).not.toMatch(/sensitive-|\/tmp\/private-path/);
    const entries = app.logLines.map((line): unknown => JSON.parse(line));
    const responseTime: unknown = expect.any(Number);
    expect(entries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ requestId, code: 'INTERNAL_ERROR', statusCode: 500 }),
        expect.objectContaining({
          requestId,
          req: { method: 'POST' },
          res: { statusCode: 500 },
          route: '/fixture/:id',
          responseTime,
        }),
      ]),
    );
  });
});

describe('findings routes', () => {
  const scanId = '79db5800-f0e2-4e01-aed6-01e6b1ca1434';
  const scoped = '/api/v1/scans/' + scanId + '/findings';
  const global = '/api/v1/findings';

  async function setup(environment: NodeJS.ProcessEnv = {}) {
    const details = vi.fn<ReturnType<typeof createScanService>['details']>().mockResolvedValue({
      scanId,
      status: 'COMPLETED',
      repositoryUrl: 'https://github.com/vio-test/repo',
      createdAt: new Date(),
    });
    const list = vi.fn<FindingRepository['list']>().mockResolvedValue({
      data: [],
      page: 1,
      limit: 20,
      hasNextPage: false,
    });
    const app = await startTestApp(environment, createFindingRouter({ details }, { list }));
    return { ...app, details, list };
  }

  it('returns an empty global page with default pagination and no-store', async () => {
    const app = await setup();
    const response = await app.fetch(global);
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect(await response.json()).toEqual({ data: [], page: 1, limit: 20, hasNextPage: false });
    expect(app.details).not.toHaveBeenCalled();
    expect(app.list).toHaveBeenCalledExactlyOnceWith({ page: 1, limit: 20 }, undefined);
  });

  it('verifies the scan and forwards only approved filters at the pagination boundary', async () => {
    const app = await setup();
    const response = await app.fetch(scoped + '?page=101&limit=100&severity=high&category=sast');
    expect(response.status).toBe(200);
    expect(app.details).toHaveBeenCalledExactlyOnceWith(scanId);
    expect(app.list).toHaveBeenCalledExactlyOnceWith(
      { page: 101, limit: 100, severity: 'high', category: 'sast' },
      scanId,
    );
    expect(app.details.mock.invocationCallOrder[0]).toBeLessThan(
      app.list.mock.invocationCallOrder[0],
    );
  });

  it.each([
    'severity=unknown',
    'severity=HIGH',
    'category=repository-checkout',
    'category=dast',
    'severity=low&severity=low',
    'category=sast&category=sca',
    'limit=20&limit=20',
    'category[$ne]=sast',
    'severity%5B%24gt%5D=low',
    'page[]=1',
    '%24where=value',
    'sort=title',
    'projection=evidence',
    'scanId=other',
    'constructor=1',
    'page=0',
    'page=1.1',
    'page=-1',
    'page=1001',
    'page=102&limit=100',
    'limit=101',
    'limit=%31',
  ])('rejects %s without calling either repository', async (query) => {
    const app = await setup();
    for (const path of [global, scoped]) {
      expect((await app.fetch(path + '?' + query)).status).toBe(400);
    }
    expect(app.details).not.toHaveBeenCalled();
    expect(app.list).not.toHaveBeenCalled();
  });

  it('rejects malformed scan IDs before reading stored data', async () => {
    const app = await setup();
    const response = await app.fetch('/api/v1/scans/%7B%22%24ne%22%3Anull%7D/findings');
    expect(response.status).toBe(400);
    expect(app.details).not.toHaveBeenCalled();
    expect(app.list).not.toHaveBeenCalled();
  });

  it('returns the existing scan not found response without listing findings', async () => {
    const app = await setup();
    app.details.mockRejectedValueOnce(new AppError(404, 'SCAN_NOT_FOUND', 'Scan not found'));
    await expectError(await app.fetch(scoped), 404, 'SCAN_NOT_FOUND', 'Scan not found');
    expect(app.list).not.toHaveBeenCalled();
  });

  it('returns eligible finding text as JSON without writing it or request credentials to logs', async () => {
    const app = await setup();
    const evidence = 'fixture-finding-evidence';
    const finding = toFindingResponse(
      {
        _id: scanId,
        scanId,
        category: 'sast',
        title: 'Synthetic finding',
        description: 'Synthetic diagnostic',
        severity: 'high',
        provenance: { scannerId: 'sast' },
        snapshot: { commitSha: 'a'.repeat(40) },
        location: { kind: 'source', file: { path: 'main.ts', startLine: 1 } },
        evidence: [{ kind: 'source-snippet', text: evidence }],
      },
      new Map(),
    );
    app.list.mockResolvedValueOnce({ data: [finding], page: 1, limit: 20, hasNextPage: false });
    const response = await app.fetch(global, {
      headers: { Authorization: 'Bearer fixture-bearer', Cookie: 'fixture=session-marker' },
    });
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('application/json');
    expect(await response.json()).toMatchObject({
      data: [{ evidence: [{ kind: 'source-snippet', text: evidence }] }],
    });
    const logs = app.logLines.join('');
    expect(logs).toContain('"/findings"');
    expect(logs).not.toMatch(/fixture-finding-evidence|fixture-bearer|session-marker/);
  });

  it('sanitizes storage errors and keeps the existing request limiter', async () => {
    const app = await setup({ RATE_LIMIT_MAX_REQUESTS: '1' });
    const unavailable = mongoose.createConnection();
    try {
      app.list.mockImplementationOnce(createFindingRepository(unavailable).list);
      await expectError(
        await app.fetch(global),
        503,
        'FINDING_STORAGE_ERROR',
        'Findings are temporarily unavailable',
      );
      expect((await app.fetch(global)).status).toBe(429);
      expect(app.list).toHaveBeenCalledOnce();
    } finally {
      await unavailable.destroy();
    }
  });
});
