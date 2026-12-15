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
import { validateRequest } from '../src/middleware/validate-request';
import { createScanRouter } from '../src/routes/scans';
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
