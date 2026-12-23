import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer, request as httpRequest } from 'node:http';
import { Writable } from 'node:stream';
import { afterEach, expect, it, vi } from 'vitest';
import { createLogger } from '../src/config/logger';
import { createAssignmentApp } from '../src/internal/assignment-app';
import {
  createDispatcherScopeApp,
  createOperationScopeApp,
} from '../src/internal/operation-scope-app';
import {
  createDispatcherBootstrapVerifier,
  createIssuerBootstrapVerifier,
  createToolGatewayBootstrapVerifier,
} from '../src/internal/issuer-bootstrap';
import { buildScanScope } from '../src/scans/scan-policy';

const scanId = randomUUID();
const path = `/internal/v1/scans/${scanId}/assignment/verify`;
const bearer = 'synthetic.header.credential';
const requestBody = {
  workloadId: 'orchestrator',
  assignmentCredential: randomBytes(32).toString('base64url'),
};
const responseBody = {
  ...buildScanScope({ repositoryUrl: 'https://github.com/example/app' }),
  scanId,
  assignmentId: randomUUID(),
  workloadId: 'orchestrator',
  status: 'INITIALIZING',
  assignmentExpiresAt: new Date(Date.now() + 60_000).toISOString(),
} as const;
const review = {
  apiVersion: 'authentication.k8s.io/v1',
  kind: 'TokenReview',
  status: {
    authenticated: true,
    audiences: ['vio-api-gateway'],
    user: {
      username: 'system:serviceaccount:vio-platform:workload-identity-issuer',
      uid: randomUUID(),
      groups: [
        'system:authenticated',
        'system:serviceaccounts',
        'system:serviceaccounts:vio-platform',
      ],
      extra: { 'authentication.kubernetes.io/pod-uid': [randomUUID()] },
    },
  },
};
const close: (() => Promise<void>)[] = [];
const clientFetch = globalThis.fetch;

afterEach(async () => {
  vi.unstubAllGlobals();
  await Promise.all(close.splice(0).map((stop) => stop()));
});

async function start() {
  const log: string[] = [];
  const logger = createLogger(
    'info',
    new Writable({
      write(chunk, _encoding, done) {
        log.push(String(chunk));
        done();
      },
    }),
  );
  const tokenReview = vi.fn(async (): Promise<unknown> => review);
  const verify = vi.fn(async () => responseBody);
  const app = createAssignmentApp(logger, { verify }, createIssuerBootstrapVerifier(tokenReview));
  const server = createServer(app).listen(0, '127.0.0.1');
  close.push(
    () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  );
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected port');
  const opa = vi.fn<typeof globalThis.fetch>(async () =>
    Response.json({ result: { allow: true, reasonCode: 'ALLOWED' } }),
  );
  vi.stubGlobal('fetch', opa);
  return {
    port: address.port,
    log,
    verify,
    tokenReview,
    opa,
    post: (body: unknown = requestBody, auth = `Bearer ${bearer}`, route = path) =>
      clientFetch(`http://127.0.0.1:${address.port}${route}`, {
        method: 'POST',
        headers: { authorization: auth, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      }),
  };
}

it('requires TokenReview, evaluates only the resolved route and returns safe authoritative scope', async () => {
  const server = await start();
  const response = await server.post();
  expect(response.status).toBe(200);
  expect(response.headers.get('cache-control')).toBe('no-store');
  expect(await response.json()).toEqual(responseBody);
  expect(server.verify).toHaveBeenCalledWith(scanId, requestBody);
  const [url, call] = server.opa.mock.calls[0];
  expect(url).toBe('http://vio-opa.vio-platform.svc.cluster.local:8181/v1/data/vio/api/decision');
  expect(call?.redirect).toBe('error');
  expect(JSON.parse(String(call?.body))).toEqual({
    input: {
      category: 'api',
      context: {
        identity: {
          kind: 'kubernetes-tokenreview',
          workloadId: 'workload-identity-issuer',
          audience: 'vio-api-gateway',
        },
        request: { destination: 'api', method: 'POST', path, scanId },
      },
    },
  });
  expect(JSON.stringify(server.log)).not.toContain(requestBody.assignmentCredential);
  expect(JSON.stringify(server.log)).not.toContain(bearer);
});

it('denies missing, ambiguous, and audience-mismatched credentials before policy or storage', async () => {
  const server = await start();
  expect((await server.post(requestBody, '')).status).toBe(401);
  const status = await new Promise<number | undefined>((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: server.port,
        path,
        method: 'POST',
        headers: [
          'Host',
          `127.0.0.1:${server.port}`,
          'Authorization',
          `Bearer ${bearer}`,
          'Authorization',
          `Bearer ${bearer}`,
        ],
      },
      (response) => {
        response.resume();
        resolve(response.statusCode);
      },
    );
    req.on('error', reject);
    req.end();
  });
  expect(status).toBe(401);
  expect(server.tokenReview).not.toHaveBeenCalled();
  server.tokenReview.mockResolvedValue({
    ...review,
    status: { ...review.status, audiences: ['vio-workload-identity-issuer'] },
  });
  expect((await server.post()).status).toBe(401);
  expect(server.opa).not.toHaveBeenCalled();
  expect(server.verify).not.toHaveBeenCalled();
});

it('denies scope overrides, alternate paths, policy denial, and policy failure', async () => {
  const server = await start();
  expect((await server.post({ ...requestBody, targets: ['*'] })).status).toBe(400);
  expect((await server.post(requestBody, undefined, `${path}?debug=1`)).status).toBe(400);
  expect((await server.post(requestBody, undefined, '/api/v1/scans')).status).toBe(404);
  server.opa.mockResolvedValueOnce(
    Response.json({ result: { allow: false, reasonCode: 'DENIED' } }),
  );
  expect((await server.post()).status).toBe(403);
  server.opa.mockResolvedValueOnce(Response.json({ result: { allow: 'true' } }));
  expect((await server.post()).status).toBe(503);
  expect(server.verify).not.toHaveBeenCalled();
});

it('fails closed on TokenReview errors and unavailable OPA without reading the assignment', async () => {
  const server = await start();
  server.tokenReview.mockRejectedValueOnce(new Error('synthetic TokenReview outage'));
  expect((await server.post()).status).toBe(503);
  expect(server.opa).not.toHaveBeenCalled();
  server.opa.mockRejectedValueOnce(new Error('synthetic OPA transport outage'));
  expect((await server.post()).status).toBe(503);
  expect(server.verify).not.toHaveBeenCalled();
  expect(JSON.stringify(server.log)).not.toContain('synthetic TokenReview outage');
  expect(JSON.stringify(server.log)).not.toContain('synthetic OPA transport outage');
});

it('isolates the Tool Gateway scope route and returns only current assigned scope', async () => {
  const scopeForOperation = vi.fn(async () => responseBody);
  const authorize = vi.fn(async () => 'allowed' as const);
  const tokenReview = vi.fn(
    async (): Promise<unknown> => ({
      ...review,
      status: {
        ...review.status,
        user: {
          ...review.status.user,
          username: 'system:serviceaccount:vio-platform:tool-gateway',
        },
      },
    }),
  );
  const app = createOperationScopeApp(
    createLogger('silent'),
    { scopeForOperation },
    createToolGatewayBootstrapVerifier(tokenReview),
    authorize,
  );
  const server = app.listen(0, '127.0.0.1');
  close.push(
    () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  );
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected port');
  const route = path.replace('/verify', '/scope');
  const body = {
    assignmentId: responseBody.assignmentId,
    workloadId: 'orchestrator',
    action: 'repository-checkout',
  };
  const post = (url = route, input: unknown = body) =>
    clientFetch(`http://127.0.0.1:${address.port}${url}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json' },
      body: JSON.stringify(input),
    });
  const success = await post();
  expect(success.status).toBe(200);
  expect(await success.json()).toEqual(responseBody);
  expect((await post(path)).status).toBe(404);
  expect((await post(route + '?debug=1')).status).toBe(400);
  expect((await post(route, { ...body, assignmentCredential: bearer })).status).toBe(400);

  tokenReview.mockResolvedValueOnce(review);
  expect((await post()).status).toBe(401);
  tokenReview.mockResolvedValueOnce({
    ...review,
    status: { ...review.status, audiences: ['vio-orchestrator'] },
  });
  expect((await post()).status).toBe(401);
  tokenReview.mockRejectedValueOnce(new Error('Unavailable'));
  expect((await post()).status).toBe(503);
  scopeForOperation.mockRejectedValueOnce(new Error(bearer));
  const unavailable = await post();
  expect(unavailable.status).toBe(503);
  expect(await unavailable.text()).not.toContain(bearer);
  expect(scopeForOperation).toHaveBeenCalledTimes(2);
});

it('isolates Dispatcher scope and authenticates the exact workload before OPA or scope reads', async () => {
  const scopeForOperation = vi.fn(async () => responseBody);
  const authorize = vi.fn(async (): Promise<'allowed' | 'denied' | 'unavailable'> => 'allowed');
  const dispatcherReview = {
    ...review,
    status: {
      ...review.status,
      user: {
        ...review.status.user,
        username: 'system:serviceaccount:vio-platform:worker-dispatcher',
      },
    },
  };
  const tokenReview = vi.fn(async (): Promise<unknown> => dispatcherReview);
  const app = createDispatcherScopeApp(
    createLogger('silent'),
    { scopeForOperation },
    createDispatcherBootstrapVerifier(tokenReview),
    authorize,
  );
  const server = app.listen(0, '127.0.0.1');
  close.push(
    () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  );
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected port');
  const route = path.replace('/assignment/verify', '/execution/scope');
  const body = {
    executionId: randomUUID(),
    assignmentId: responseBody.assignmentId,
    workloadId: 'orchestrator',
    action: 'repository-checkout',
  };
  const post = (url = route, input: unknown = body) =>
    clientFetch(`http://127.0.0.1:${address.port}${url}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json' },
      body: JSON.stringify(input),
    });

  for (const username of [
    'system:serviceaccount:vio-platform:tool-gateway',
    'system:serviceaccount:vio-app:worker-dispatcher',
  ]) {
    tokenReview.mockResolvedValueOnce({
      ...review,
      status: { ...review.status, user: { ...review.status.user, username } },
    });
    expect((await post()).status).toBe(401);
  }
  tokenReview.mockResolvedValueOnce({
    ...dispatcherReview,
    status: { ...dispatcherReview.status, audiences: ['vio-orchestrator'] },
  });
  expect((await post()).status).toBe(401);
  tokenReview.mockRejectedValueOnce(new Error('unavailable'));
  expect((await post()).status).toBe(503);
  expect(authorize).not.toHaveBeenCalled();
  authorize.mockResolvedValueOnce('denied').mockResolvedValueOnce('unavailable');
  expect((await post()).status).toBe(403);
  expect((await post()).status).toBe(503);
  expect((await post(path.replace('/verify', '/scope'))).status).toBe(404);
  expect((await post(path)).status).toBe(404);
  expect((await post(route, { ...body, assignmentCredential: bearer })).status).toBe(400);
  expect(scopeForOperation).not.toHaveBeenCalled();
  const accepted = await post();
  expect(accepted.status).toBe(200);
  const { repository, assignmentExpiresAt, status, workloadId } = responseBody;
  expect(await accepted.json()).toEqual({
    ...body,
    scanId,
    repository,
    assignmentExpiresAt,
    status,
    workloadId,
  });
});
