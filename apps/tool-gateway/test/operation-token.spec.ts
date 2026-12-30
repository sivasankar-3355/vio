import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { request } from 'node:http';
import type { AddressInfo } from 'node:net';
import express from 'express';
import {
  calculateJwkThumbprint,
  CompactSign,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  SignJWT,
  UnsecuredJWT,
  type JWTPayload,
} from 'jose';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { checkOperationScope, createWorkloadAuthentication } from '../src/auth/middleware';
import type { evaluateOperation, readOperationAuthority } from '../src/auth/operation-authority';
import { createOperationReceiver } from '../src/auth/operation-receiver';
import { createOperationTokenVerifier, extractBearerToken } from '../src/auth/operation-token';
import { createExecutionSubmission } from '../src/execution-submission';
import {
  createLocalVerificationKeys,
  createRemoteVerificationKeys,
} from '../src/auth/verification-keys';

async function signingFixture() {
  const { publicKey, privateKey } = await generateKeyPair('RS256', { modulusLength: 2048 });
  const { kty, n, e } = await exportJWK(publicKey);
  if (!kty || !n || !e) throw new Error('Invalid fixture');
  const kid = await calculateJwkThumbprint({ kty, n, e });
  return { privateKey, jwk: { kty, n, e, kid, alg: 'RS256', use: 'sig' } };
}

let active: Awaited<ReturnType<typeof signingFixture>>;
let incoming: typeof active;
let verify: ReturnType<typeof createOperationTokenVerifier>;

const scanId = randomUUID();
const assignmentId = randomUUID();
const target = { repositoryUrl: 'https://github.com/vio-fixture/checkout' };
const scannerTarget = {
  ...target,
  snapshot: { commitSha: 'a'.repeat(40), artifactId: randomUUID() },
};
const operation = { scanId, target: scannerTarget, action: 'sast' };
const scope = { runId: scanId, assignmentId, targets: [scannerTarget], actions: ['sast'] };

function payload(): JWTPayload {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: 'vio-workload-identity-issuer',
    aud: 'vio-tool-gateway',
    sub: 'orchestrator',
    actor: 'orchestrator',
    iat: now - 1,
    exp: now + 59,
    jti: randomUUID(),
    reg: scope,
  };
}

function sign(
  claims: Record<string, unknown> = payload(),
  signer = active,
  headers: Record<string, unknown> = {},
) {
  return new CompactSign(Buffer.from(JSON.stringify(claims)))
    .setProtectedHeader({ alg: 'RS256', typ: 'vio-operation+jwt', kid: signer.jwk.kid, ...headers })
    .sign(signer.privateKey);
}

beforeAll(async () => {
  [active, incoming] = await Promise.all([signingFixture(), signingFixture()]);
  verify = createOperationTokenVerifier(await createLocalVerificationKeys({ keys: [active.jwk] }));
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('operation JWT verification', () => {
  it('verifies the issuer wire format and supplies an immutable context without the token', async () => {
    const token = await sign();
    const result = await verify(token);
    expect(result.outcome).toBe('authenticated');
    if (result.outcome !== 'authenticated') throw new Error('Expected authentication');
    expect(result.context).toMatchObject({
      workloadId: 'orchestrator',
      actor: 'orchestrator',
      audience: 'vio-tool-gateway',
      scanId,
      assignmentId,
      actions: ['sast'],
      targets: [scannerTarget],
    });
    expect(JSON.stringify(result)).not.toContain(token);
    expect(Object.isFrozen(result.context.targets[0].snapshot)).toBe(true);
    expect(checkOperationScope(result.context, operation)).toBe('matched');
    expect(checkOperationScope(result.context, { ...operation, scanId: randomUUID() })).toBe(
      'scope-denied',
    );
    expect(checkOperationScope(result.context, { ...operation, action: 'sca' })).toBe(
      'scope-denied',
    );
    expect(
      checkOperationScope(result.context, {
        ...operation,
        target: { ...scannerTarget, repositoryUrl: target.repositoryUrl + '-other' },
      }),
    ).toBe('scope-denied');
    expect(
      checkOperationScope(result.context, {
        ...operation,
        target: {
          ...scannerTarget,
          snapshot: { ...scannerTarget.snapshot, artifactId: randomUUID() },
        },
      }),
    ).toBe('scope-denied');
    expect(
      checkOperationScope(result.context, {
        ...operation,
        workloadId: 'orchestrator',
        assignmentId,
      }),
    ).toBe('invalid-request');
    expect(checkOperationScope(result.context, { ...operation, scanId: { $ne: null } })).toBe(
      'invalid-request',
    );
  });

  it('accepts signed checkout only with a repository target and no snapshot', async () => {
    expect(
      (
        await verify(
          await sign({
            ...payload(),
            reg: { ...scope, actions: ['repository-checkout'], targets: [target] },
          }),
        )
      ).outcome,
    ).toBe('authenticated');
  });

  it('rejects a modified payload, protected header or signature, as well as an unrelated signer', async () => {
    const original = await sign();
    const [header, body, signature] = original.split('.');
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const modifiedHeader = encode({ ...decodeProtectedHeader(original), kid: incoming.jwk.kid });
    const rotated = createOperationTokenVerifier(
      await createLocalVerificationKeys({ keys: [active.jwk, incoming.jwk] }),
    );
    for (const token of [
      [header, encode({ ...payload(), reg: { ...scope, runId: randomUUID() } }), signature].join(
        '.',
      ),
      [modifiedHeader, body, signature].join('.'),
      [header, body, (signature[0] === 'A' ? 'B' : 'A') + signature.slice(1)].join('.'),
      await sign(payload(), incoming, { kid: active.jwk.kid }),
    ]) {
      expect(await rotated(token)).toEqual({
        outcome: 'invalid',
      });
    }
    expect(await verify(await sign(payload(), incoming))).toEqual({ outcome: 'invalid' });
  });

  it('rejects unsigned and symmetric-algorithm substitutions', async () => {
    const unsigned = new UnsecuredJWT(payload()).encode();
    const confused = await new SignJWT(payload())
      .setProtectedHeader({ alg: 'HS256', typ: 'vio-operation+jwt', kid: active.jwk.kid })
      .sign(Buffer.from(active.jwk.n, 'base64url'));
    const otherAlgorithm = await new SignJWT(payload())
      .setProtectedHeader({ alg: 'RS384', typ: 'vio-operation+jwt', kid: active.jwk.kid })
      .sign((await generateKeyPair('RS384')).privateKey);
    for (const token of [unsigned, confused, otherAlgorithm, 'a.b.c.d.e', 'a.b.c\n']) {
      expect(await verify(token)).toEqual({ outcome: 'invalid' });
    }
  });

  it.each([
    { jku: 'https://untrusted.invalid/jwks' },
    { x5u: 'https://untrusted.invalid/cert' },
    { x5c: ['invalid'] },
    { jwk: { kty: 'RSA' } },
    { typ: 'JWT' },
    { kid: '../../keys' },
    { kid: undefined },
  ])('rejects unsupported header fields before key resolution %#', async (fields) => {
    const resolver = vi.fn(await createLocalVerificationKeys({ keys: [active.jwk] }));
    expect(
      await createOperationTokenVerifier(resolver)(await sign(payload(), active, fields)),
    ).toEqual({ outcome: 'invalid' });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('denies unsupported critical parameters', async () => {
    const token = await sign();
    const [, body, signature] = token.split('.');
    const header = Buffer.from(
      JSON.stringify({
        ...decodeProtectedHeader(token),
        extension: true,
        crit: ['extension'],
      }),
    ).toString('base64url');
    expect(await verify([header, body, signature].join('.'))).toEqual({ outcome: 'invalid' });
  });

  it.each([
    { iss: 'another-issuer' },
    { aud: 'vio-api-gateway' },
    { aud: ['vio-tool-gateway'] },
    { aud: ['vio-tool-gateway', 'vio-api-gateway'] },
    { aud: '*' },
    { sub: 'unknown' },
    { actor: 'remediation' },
    { reg: undefined },
    { actor: undefined },
    { jti: 'invalid' },
    { exp: undefined },
    { iat: undefined },
    { iat: '5' },
    { exp: -1 },
    { nbf: 0 },
    { arbitrary: true },
    { reg: { ...scope, runId: 'invalid' } },
    { reg: { ...scope, assignmentId: undefined } },
    { reg: { ...scope, assignmentId: 'invalid' } },
    { reg: { ...scope, actions: ['*'] } },
    { reg: { ...scope, actions: ['sast', 'sca'] } },
    { reg: { ...scope, actions: [] } },
    { reg: { ...scope, actions: ['repository-checkout'] } },
    { reg: { ...scope, targets: [target] } },
    { reg: { ...scope, targets: [scannerTarget, scannerTarget] } },
    {
      reg: {
        ...scope,
        targets: [{ ...scannerTarget, repositoryUrl: target.repositoryUrl + '.git' }],
      },
    },
    {
      reg: {
        ...scope,
        targets: [
          { ...scannerTarget, repositoryUrl: 'https://github.com/vio-fixture/../checkout' },
        ],
      },
    },
    {
      reg: {
        ...scope,
        targets: [
          { ...scannerTarget, snapshot: { ...scannerTarget.snapshot, commitSha: 'invalid' } },
        ],
      },
    },
    { reg: { ...scope, targets: [{ ...scannerTarget, wildcard: true }] } },
    { reg: { ...scope, unknown: true } },
  ])('rejects malformed or unsupported claims %#', async (patch) => {
    expect(await verify(await sign({ ...payload(), ...patch }))).toEqual({ outcome: 'invalid' });
  });

  it('enforces the exact lifetime ceiling and configured clock tolerance', async () => {
    const now = Math.floor(Date.now() / 1000);
    vi.spyOn(Date, 'now').mockReturnValue(now * 1000);
    for (const [iat, exp] of [
      [now - 10, now - 5],
      [now, now + 301],
      [now + 6, now + 66],
      [now - 1, now - 1],
      [now - 0.5, now + 60],
    ]) {
      expect(await verify(await sign({ ...payload(), iat, exp }))).toEqual({ outcome: 'invalid' });
    }
    const maximum = await sign({ ...payload(), iat: now + 5, exp: now + 305 });
    expect((await verify(maximum)).outcome).toBe('authenticated');
    const zeroTolerance = createOperationTokenVerifier(
      await createLocalVerificationKeys({ keys: [active.jwk] }),
      0,
    );
    expect(await zeroTolerance(maximum)).toEqual({ outcome: 'invalid' });
    expect(() => createOperationTokenVerifier(vi.fn(), 6)).toThrow(
      'Invalid operation JWT clock tolerance',
    );
  });
});

describe('trusted key discovery', () => {
  it('rejects duplicate, private, mismatched, unsupported and weak key material', async () => {
    const weakPublic = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({
      format: 'jwk',
    });
    const weak = {
      ...weakPublic,
      kid: await calculateJwkThumbprint(weakPublic),
      alg: 'RS256',
      use: 'sig',
    };
    for (const keys of [
      [active.jwk, active.jwk],
      [{ ...active.jwk, d: 'private' }],
      [{ ...active.jwk, kid: incoming.jwk.kid }],
      [{ ...active.jwk, alg: 'HS256' }],
      [{ ...active.jwk, n: 'invalid!' }],
      [weak],
      [],
    ]) {
      await expect(createLocalVerificationKeys({ keys })).rejects.toThrow(
        'Verification keys unavailable',
      );
    }
  });

  it('retains both verification keys during local rotation overlap', async () => {
    const rotated = createOperationTokenVerifier(
      await createLocalVerificationKeys({ keys: [active.jwk, incoming.jwk] }),
    );
    expect((await rotated(await sign())).outcome).toBe('authenticated');
    expect((await rotated(await sign(payload(), incoming))).outcome).toBe('authenticated');
  });

  const endpoint = 'https://issuer.vio-platform.svc/.well-known/jwks.json';

  it.each([
    'http://issuer.vio-platform.svc/.well-known/jwks.json',
    'https://127.0.0.1/.well-known/jwks.json',
    'https://issuer.vio-platform.svc:444/.well-known/jwks.json',
    endpoint + '?redirect=true',
    endpoint + '#fragment',
    'https://user@issuer.vio-platform.svc/.well-known/jwks.json',
    'https://issuer.vio-platform.svc/keyset',
  ])('rejects unsupported deployment URL %s', (url) => {
    expect(() => createRemoteVerificationKeys(url)).toThrow('Invalid issuer JWKS configuration');
  });

  it('validates cache configuration', () => {
    expect(() =>
      createRemoteVerificationKeys(endpoint, { cooldownDuration: 60000, cacheMaxAge: 1000 }),
    ).toThrow();
    expect(() => createRemoteVerificationKeys(endpoint, { timeoutDuration: Infinity })).toThrow();
  });

  it('coalesces fetches, bounds unknown-kid refreshes and fails closed after cache expiry', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'performance'] });
    const token = await sign();
    const nextToken = await sign(payload(), incoming);
    const fetchJwks = vi
      .fn<typeof fetch>()
      .mockImplementationOnce(async () => Response.json({ keys: [active.jwk] }))
      .mockImplementationOnce(async () => Response.json({ keys: [active.jwk, incoming.jwk] }))
      .mockRejectedValue(new Error('synthetic network diagnostic'));
    vi.stubGlobal('fetch', fetchJwks);
    const remote = createOperationTokenVerifier(createRemoteVerificationKeys(endpoint));
    const initial = await Promise.all([remote(token), remote(token)]);
    expect(initial.map(({ outcome }) => outcome)).toEqual(['authenticated', 'authenticated']);
    expect(await remote(nextToken)).toEqual({ outcome: 'invalid' });
    expect(fetchJwks).toHaveBeenCalledTimes(1);
    expect(fetchJwks).toHaveBeenCalledWith(
      endpoint,
      expect.objectContaining({ redirect: 'error' }),
    );
    expect(fetchJwks.mock.calls[0][1]?.signal).toBeInstanceOf(AbortSignal);
    vi.advanceTimersByTime(30000);
    expect((await remote(nextToken)).outcome).toBe('authenticated');
    expect(fetchJwks).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(60000);
    const freshToken = await sign();
    expect(await remote(freshToken)).toEqual({ outcome: 'unavailable' });
    expect(await remote(freshToken)).toEqual({ outcome: 'unavailable' });
    expect(fetchJwks).toHaveBeenCalledTimes(3);
  });

  it.each(['duplicate', 'oversize', 'redirect', 'timeout'])(
    'rejects %s JWKS responses and throttles failures',
    async (failure) => {
      const fetchJwks = vi.fn<typeof fetch>(async (_url, options) => {
        if (failure === 'duplicate') return Response.json({ keys: [active.jwk, active.jwk] });
        if (failure === 'oversize') return new Response(' '.repeat(16385));
        if (failure === 'redirect') return Response.redirect('https://untrusted.invalid/');
        await new Promise<void>((_resolve, reject) => {
          options?.signal?.addEventListener('abort', () => reject(new Error('Timed out')), {
            once: true,
          });
        });
        throw new Error('Timeout fixture unexpectedly completed');
      });
      vi.stubGlobal('fetch', fetchJwks);
      const remote = createOperationTokenVerifier(
        createRemoteVerificationKeys(endpoint, { timeoutDuration: 100 }),
      );
      const token = await sign();
      expect(await remote(token)).toEqual({ outcome: 'unavailable' });
      expect(await remote(token)).toEqual({ outcome: 'unavailable' });
      expect(fetchJwks).toHaveBeenCalledTimes(1);
    },
  );
});

describe('Express authentication boundary', () => {
  it.each([
    [],
    ['Authorization', ''],
    ['Authorization', 'Basic a.b.c'],
    ['Authorization', 'Bearer a.b.c, Bearer d.e.f'],
    ['Authorization', 'Bearer  a.b.c'],
    ['Authorization', 'Bearer a.b.c', 'authorization', 'Bearer a.b.c'],
    ['Authorization', 'Bearer ' + 'a'.repeat(4097)],
    ['Cookie', 'Authorization=Bearer a.b.c'],
  ])('rejects missing or ambiguous bearer headers %#', (...headers) => {
    expect(extractBearerToken(headers)).toBeUndefined();
  });

  it('passes verified context only and denies bad credentials, wrong scope and key errors without disclosures', async () => {
    const token = await sign();
    const credentials = ['Authorization', `Bearer ${token}`];
    const unavailable = createOperationTokenVerifier(() => {
      throw new Error('private-key-fixture Authorization Bearer credential-fixture');
    });
    const authentication = createWorkloadAuthentication(verify);
    const failingAuthentication = createWorkloadAuthentication(unavailable);
    const accepted = vi.fn();
    const app = express();
    app.get(
      '/test-only/:scanId',
      authentication.authenticate,
      authentication.requireCredentialScope((req) => ({
        ...operation,
        scanId: req.params['scanId'],
      })),
      (req, res) => {
        accepted(authentication.contextFor(req));
        res.sendStatus(204);
      },
    );
    app.get('/test-unavailable', failingAuthentication.authenticate, () => accepted());
    const server = app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve, reject) => {
      server.once('listening', resolve);
      server.once('error', reject);
    });
    const { port } = server.address() as AddressInfo;
    const get = (path: string, headers: string[]) =>
      new Promise<{ status: number | undefined; body: string; challenge: string | undefined }>(
        (resolve, reject) => {
          request(
            { port, hostname: '127.0.0.1', path, headers: ['Host', '127.0.0.1', ...headers] },
            (res) => {
              let body = '';
              res.setEncoding('utf8');
              res.on('data', (chunk: string) => {
                body += chunk;
              });
              res.on('end', () =>
                resolve({
                  status: res.statusCode,
                  body,
                  challenge: res.headers['www-authenticate'],
                }),
              );
              res.on('error', reject);
            },
          )
            .on('error', reject)
            .end();
        },
      );
    try {
      const path = `/test-only/${scanId}`;
      const missing = await get(path + '?token=' + token, ['Cookie', 'token=' + token]);
      expect(missing).toMatchObject({ status: 401, challenge: 'Bearer' });
      expect((await get(path, [...credentials, ...credentials])).status).toBe(401);
      expect((await get(path, ['Authorization', 'Bearer a.b.c'])).status).toBe(401);
      expect((await get('/test-only/' + randomUUID(), credentials)).status).toBe(403);
      expect((await get('/test-only/invalid', credentials)).status).toBe(400);
      expect((await get('/internal/v1/operations', credentials)).status).toBe(404);
      const failed = await get('/test-unavailable', credentials);
      expect(failed.status).toBe(503);
      expect(failed.body).not.toMatch(/private-key-fixture|credential-fixture|Bearer/);
      expect(failed.body).not.toContain(token);
      expect(accepted).not.toHaveBeenCalled();
      expect((await get(path, [...credentials, 'X-Workload-Identity', 'attacker'])).status).toBe(
        204,
      );
      expect(accepted).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ workloadId: 'orchestrator', scanId, assignmentId }),
      );
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      });
    }
  });
});

describe('operation receiver with independent live authority', () => {
  const current = {
    scanId,
    assignmentId,
    workloadId: 'orchestrator',
    status: 'RUNNING',
    repository: {
      canonicalUrl: target.repositoryUrl,
      owner: 'vio-fixture',
      repository: 'checkout',
    },
    snapshot: scannerTarget.snapshot,
    allowedActions: ['sast'],
  };

  async function receive(
    credential: string,
    read: typeof readOperationAuthority,
    evaluate: typeof evaluateOperation,
    body: unknown = { ...operation, idempotencyKey: 'fixture-retry' },
    record = vi.fn<Parameters<typeof createOperationReceiver>[1]>().mockResolvedValue(undefined),
    submit?: ReturnType<typeof createExecutionSubmission>,
  ) {
    const handler = createOperationReceiver(verify, record, read, evaluate, submit);
    const app = express();
    app.post('/', handler.authenticate, express.json({ limit: '1kb' }), handler.authorize);
    const server = app.listen(0, '127.0.0.1');
    try {
      await new Promise<void>((resolve) => server.once('listening', resolve));
      const { port } = server.address() as AddressInfo;
      const response = await fetch(`http://127.0.0.1:${port}/`, {
        method: 'POST',
        headers: { authorization: `Bearer ${credential}`, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      expect(JSON.stringify(record.mock.calls)).not.toContain(credential);
      return response.status;
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }

  const response = (patch: Record<string, unknown> = {}) => ({
    outcome: 'current' as const,
    data: {
      ...current,
      assignmentExpiresAt: new Date(Date.now() + 120_000).toISOString(),
      ...patch,
    },
  });

  it('reports failed token authentication using the registered audit event', async () => {
    const read = vi.fn<typeof readOperationAuthority>();
    const evaluate = vi.fn<typeof evaluateOperation>();
    const audit = vi
      .fn<Parameters<typeof createOperationReceiver>[1]>()
      .mockResolvedValue(undefined);
    expect(await receive('invalid.fixture.token', read, evaluate, undefined, audit)).toBe(401);
    expect(read).not.toHaveBeenCalled();
    expect(evaluate).not.toHaveBeenCalled();
    expect(audit).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        type: 'workload.authentication',
        category: 'workload-authentication',
        action: 'authenticate-workload',
        decision: 'DENY',
        actor: { verification: 'unverified' },
      }),
    );
  });

  it('rechecks the same JWT and request on every retry, and denies after revocation', async () => {
    const credential = await sign();
    const read = vi
      .fn<typeof readOperationAuthority>()
      .mockResolvedValueOnce(response())
      .mockResolvedValueOnce(response())
      .mockResolvedValue({ outcome: 'denied' });
    const evaluate = vi.fn<typeof evaluateOperation>().mockResolvedValue('allowed');
    expect(await receive(credential, read, evaluate)).toBe(501);
    expect(await receive(credential, read, evaluate)).toBe(501);
    expect(await receive(credential, read, evaluate)).toBe(403);
    expect(read).toHaveBeenCalledTimes(3);
    expect(evaluate).toHaveBeenCalledTimes(2);
  });

  it.each([
    [
      'repository changed',
      {
        repository: {
          canonicalUrl: 'https://github.com/example/changed',
          owner: 'example',
          repository: 'changed',
        },
      },
      403,
    ],
    ['scope narrowed', { allowedActions: ['sca'] }, 403],
    ['assignment replaced', { assignmentId: randomUUID() }, 403],
    ['different scan', { scanId: randomUUID() }, 403],
    ['assignment expired', { assignmentExpiresAt: new Date(Date.now() - 2000).toISOString() }, 403],
    [
      'snapshot changed',
      { snapshot: { ...scannerTarget.snapshot, artifactId: randomUUID() } },
      403,
    ],
    ['malformed trust response', { credentialHash: 'synthetic' }, 503],
  ] as const)('rejects %s before OPA', async (_description, patch, status) => {
    const evaluate = vi.fn<typeof evaluateOperation>();
    expect(await receive(await sign(), async () => response(patch), evaluate)).toBe(status);
    expect(evaluate).not.toHaveBeenCalled();
  });

  it('denies scope mismatch, authority outage, OPA outage, and failed audit acknowledgement', async () => {
    const credential = await sign();
    const read = vi.fn<typeof readOperationAuthority>().mockResolvedValue(response());
    const evaluate = vi.fn<typeof evaluateOperation>().mockResolvedValue('unavailable');
    expect(
      await receive(credential, read, evaluate, {
        ...operation,
        action: 'sca',
        idempotencyKey: 'fixture-retry',
      }),
    ).toBe(403);
    expect(read).not.toHaveBeenCalled();
    expect(await receive(credential, async () => ({ outcome: 'unavailable' }), evaluate)).toBe(503);
    expect(await receive(credential, read, evaluate)).toBe(503);
    evaluate.mockResolvedValue('allowed');
    const audit = vi
      .fn<Parameters<typeof createOperationReceiver>[1]>()
      .mockRejectedValue(new Error('Audit unavailable'));
    expect(await receive(credential, read, evaluate, undefined, audit)).toBe(503);
  });

  it('requires current authority, OPA and audit before creating or publishing a grant', async () => {
    const token = await sign();
    const executionId = randomUUID();
    const writes: string[] = [];
    const persist = vi.fn(async (_input: unknown) => {
      writes.push('grant');
      return {
        executionId,
        scanId,
        action: 'sast',
        workerType: 'sast',
        repository: current.repository,
        requestingWorkload: current.workloadId,
        authorizedAt: new Date(),
        expiresAt: new Date(Date.now() + 60_000),
        idempotencyKey: 'fixture-retry',
      } as const;
    });
    const publish = vi.fn(async (_id: string) => {
      writes.push('publish');
    });
    const submit = createExecutionSubmission(
      { recordApproved: persist },
      publish,
      new Set(['sast']),
    );
    const audit = vi
      .fn<Parameters<typeof createOperationReceiver>[1]>()
      .mockImplementation(async () => {
        writes.push('audit');
      });
    const body = { ...operation, idempotencyKey: 'fixture-retry' };
    const read = async () => response();
    const allow = async () => 'allowed' as const;
    expect(
      await receive(token, async () => ({ outcome: 'denied' }), allow, body, audit, submit),
    ).toBe(403);
    expect(await receive(token, read, async () => 'unavailable', body, audit, submit)).toBe(503);
    expect(await receive(token, read, async () => 'denied', body, audit, submit)).toBe(403);
    for (const invalid of [
      { ...body, command: 'synthetic' },
      { ...body, image: 'synthetic' },
      { ...body, action: 'unknown' },
    ])
      expect(await receive(token, read, allow, invalid, audit, submit)).toBe(400);
    expect(
      await receive(
        token,
        async () => response({ snapshot: undefined }),
        allow,
        body,
        audit,
        submit,
      ),
    ).toBe(403);
    expect(
      await receive(
        token,
        read,
        allow,
        { ...body, target: { ...scannerTarget, repositoryUrl: 'https://github.com/test/other' } },
        audit,
        submit,
      ),
    ).toBe(403);
    expect(
      await receive(token, read, allow, { ...body, scanId: randomUUID() }, audit, submit),
    ).toBe(403);
    audit.mockRejectedValueOnce(new Error('offline'));
    expect(await receive(token, read, allow, body, audit, submit)).toBe(503);
    expect(persist).not.toHaveBeenCalled();
    expect(publish).not.toHaveBeenCalled();

    writes.length = 0;
    expect(await receive(token, read, allow, body, audit, submit)).toBe(202);
    expect(writes).toEqual(['audit', 'grant', 'publish']);
    expect(publish.mock.calls).toEqual([[executionId]]);
    expect(persist.mock.calls).toEqual([
      [
        expect.objectContaining({
          scanId,
          requestingWorkload: 'orchestrator',
          approval: {
            assignmentId,
            requestHash: createHash('sha256')
              .update(
                JSON.stringify([
                  scanId,
                  assignmentId,
                  'orchestrator',
                  'sast',
                  target.repositoryUrl,
                  scannerTarget.snapshot.commitSha,
                  scannerTarget.snapshot.artifactId,
                ]),
              )
              .digest('hex'),
            decisionRequestId: audit.mock.lastCall?.[0].correlation?.requestId,
          },
        }),
      ],
    ]);
    expect(JSON.stringify(persist.mock.calls)).not.toContain(token);

    publish.mockRejectedValueOnce(new Error('synthetic Redis failure'));
    expect(await receive(token, read, allow, body, audit, submit)).toBe(503);
    expect(audit.mock.lastCall?.[0]).toMatchObject({
      executionId,
      decision: 'DENY',
      reasonCode: 'INVALID_STATE',
    });
  });
});
