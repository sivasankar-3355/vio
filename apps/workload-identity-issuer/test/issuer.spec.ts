import { randomBytes, randomUUID } from 'node:crypto';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  OPERATION_TOKEN_AUDIENCE,
  OPERATION_TOKEN_TYPE,
  SCAN_ACTION_IDS,
  type VerifiedScanAssignment,
  type OperationTokenRequest,
} from '@vio/shared-types';
import {
  createLocalJWKSet,
  decodeProtectedHeader,
  exportPKCS8,
  exportSPKI,
  generateKeyPair,
  jwtVerify,
  SignJWT,
  UnsecuredJWT,
} from 'jose';
import pino from 'pino';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { parseEnvironment } from '../src/config';
import { createIssuerFoundation } from '../src/foundation';
import { prepareCredentialIssuance } from '../src/issuance-context';
import { startIssuer } from '../src/server';
import { operationTokenRequest } from '../src/token-request';

let directory: string;
let active: string;
let secondary: string;
let secondaryPrivate: string;
const scope: VerifiedScanAssignment = {
  assignmentId: randomUUID(),
  workloadId: 'orchestrator',
  assignmentExpiresAt: new Date(Date.now() + 1_800_000).toISOString(),
  scanId: randomUUID(),
  repository: {
    canonicalUrl: 'https://github.com/example/repo',
    owner: 'example',
    repository: 'repo',
  },
  allowedActions: SCAN_ACTION_IDS,
  status: 'RUNNING',
  snapshot: { commitSha: 'a'.repeat(40), artifactId: randomUUID() },
};
const request: OperationTokenRequest = {
  scanId: scope.scanId,
  assignmentCredential: randomBytes(32).toString('base64url'),
  audience: OPERATION_TOKEN_AUDIENCE,
  action: 'sast',
};
const identity = { outcome: 'authenticated', workloadId: 'orchestrator' } as const;
function authorized(operation = request, assignment = scope) {
  return {
    identity,
    request: operation,
    assignment,
    decision: { allow: true, input: prepareCredentialIssuance(identity, operation, assignment) },
  };
}
const grant = authorized();
const expected = {
  algorithms: ['RS256'],
  issuer: 'vio-workload-identity-issuer',
  audience: OPERATION_TOKEN_AUDIENCE,
  typ: OPERATION_TOKEN_TYPE,
};
const silent = pino({ level: 'silent' });

beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'vio-issuer-test-'));
  active = join(directory, 'active.pem');
  secondary = join(directory, 'rotation.pem');
  secondaryPrivate = join(directory, 'rotation-key.pem');
  const [first, other] = await Promise.all([
    generateKeyPair('RS256', { extractable: true }),
    generateKeyPair('RS256', { extractable: true }),
  ]);
  await Promise.all([
    writeFile(active, await exportPKCS8(first.privateKey), { mode: 0o600 }),
    writeFile(secondary, await exportSPKI(other.publicKey)),
    writeFile(secondaryPrivate, await exportPKCS8(other.privateKey), { mode: 0o600 }),
  ]);
});

afterAll(async () => {
  if (directory) await rm(directory, { recursive: true, force: true });
});

function config(overrides: NodeJS.ProcessEnv = {}) {
  return parseEnvironment({ JWT_SIGNING_KEY_FILE: active, ...overrides });
}

function verifier(issuer: Awaited<ReturnType<typeof createIssuerFoundation>>) {
  return createLocalJWKSet({ keys: [...issuer.jwks.keys] });
}

function replaceSegment(token: string, index: number, data: object) {
  const segments = token.split('.');
  segments[index] = Buffer.from(JSON.stringify(data)).toString('base64url');
  return segments.join('.');
}

describe('operation credential contract', () => {
  it('accepts one registered action, a scan UUID and the Tool Gateway audience', () => {
    expect(operationTokenRequest.parse(request)).toEqual(request);
  });

  it.each([
    { scanId: { $ne: null } },
    { scanId: 'bad' },
    { assignmentCredential: undefined },
    { assignmentCredential: 'B'.repeat(43) },
    { assignmentCredential: request.assignmentCredential + '=' },
    { assignmentCredential: { $ne: null } },
    { scanId: [scope.scanId] },
    { audience: '*' },
    { audience: 'vio-api-gateway' },
    { audience: [OPERATION_TOKEN_AUDIENCE] },
    { action: '*' },
    { action: 'dast' },
    { action: ['sast', 'sca'] },
  ])('rejects malformed requests %#', (override) => {
    expect(operationTokenRequest.safeParse({ ...request, ...override }).success).toBe(false);
  });

  it.each([
    'sub',
    'actor',
    'iss',
    'iat',
    'exp',
    'jti',
    'reg',
    'targets',
    'alg',
    'kid',
    'extra',
    'assignmentId',
  ])('rejects caller-controlled %s', (key) => {
    expect(operationTokenRequest.safeParse({ ...request, [key]: 'synthetic' }).success).toBe(false);
  });

  it.each([
    { JWT_TTL_SECONDS: '0' },
    { JWT_TTL_SECONDS: '301' },
    { JWT_TTL_SECONDS: '1.5' },
    { JWT_ALGORITHM: 'HS256' },
    { JWT_ALGORITHM: 'none' },
    { PORT: '65536' },
    { HOST: '0.0.0.0' },
  ])('rejects unsafe config %#', (variables) => {
    expect(() => config(variables)).toThrow('Invalid issuer configuration');
  });
});

describe('signing and verification', () => {
  it('signs only the authorized repository, snapshot, scan, audience and action', async () => {
    const issuer = await createIssuerFoundation(config());
    const token = await issuer.signAuthorizedOperation(grant);
    const { payload, protectedHeader } = await jwtVerify(token, verifier(issuer), expected);
    expect(protectedHeader).toEqual({
      alg: 'RS256',
      kid: issuer.jwks.keys[0].kid,
      typ: OPERATION_TOKEN_TYPE,
    });
    expect(payload).toEqual({
      iss: expected.issuer,
      sub: 'orchestrator',
      actor: 'orchestrator',
      aud: expected.audience,
      iat: payload.iat,
      exp: Number(payload.iat) + 60,
      jti: payload.jti,
      reg: {
        runId: scope.scanId,
        assignmentId: scope.assignmentId,
        targets: [{ repositoryUrl: scope.repository.canonicalUrl, snapshot: scope.snapshot }],
        actions: ['sast'],
      },
    });
    expect(Number.isSafeInteger(payload.iat)).toBe(true);
    expect(payload.jti).toMatch(/^[a-f0-9-]{36}$/);
    const second = await jwtVerify(
      await issuer.signAuthorizedOperation(grant),
      verifier(issuer),
      expected,
    );
    expect(second.payload.jti).not.toBe(payload.jti);
  });

  it('enforces one matching action and the required verified snapshot', async () => {
    const issuer = await createIssuerFoundation(config());
    for (const invalidScope of [
      { ...scope, scanId: randomUUID() },
      { ...scope, allowedActions: [] },
      { ...scope, snapshot: undefined },
    ]) {
      await expect(
        issuer.signAuthorizedOperation({ ...grant, assignment: invalidScope }),
      ).rejects.toThrow('Operation issuance prerequisites not satisfied');
    }
    const checkout = await issuer.signAuthorizedOperation(
      authorized({ ...request, action: 'repository-checkout' }, { ...scope, snapshot: undefined }),
    );
    const { payload } = await jwtVerify(checkout, verifier(issuer), expected);
    expect(payload.reg).toEqual({
      runId: scope.scanId,
      assignmentId: scope.assignmentId,
      targets: [{ repositoryUrl: scope.repository.canonicalUrl }],
      actions: ['repository-checkout'],
    });
  });

  it('refuses rejected or unavailable bootstrap identity', async () => {
    const issuer = await createIssuerFoundation(config());
    for (const outcome of ['rejected', 'unavailable'] as const) {
      await expect(
        issuer.signAuthorizedOperation({ ...grant, identity: { outcome } }),
      ).rejects.toThrow('Operation issuance prerequisites not satisfied');
    }
  });

  it('refuses missing or mismatched authorization and unusable assignment context', async () => {
    const issuer = await createIssuerFoundation(config());
    for (const decision of [
      undefined,
      { ...grant.decision, allow: false },
      { ...grant.decision, input: { ...grant.decision.input, action: 'sca' as const } },
      {
        ...grant.decision,
        input: {
          ...grant.decision.input,
          assignment: { ...grant.decision.input.assignment, assignmentId: randomUUID() },
        },
      },
    ]) {
      await expect(issuer.signAuthorizedOperation({ ...grant, decision })).rejects.toThrow(
        'Credential issuance authorization required',
      );
    }
    await expect(
      issuer.signAuthorizedOperation({
        ...grant,
        identity: { outcome: 'authenticated', workloadId: 'api' },
      }),
    ).rejects.toThrow('Operation issuance prerequisites not satisfied');
    for (const override of [
      { assignmentId: 'bad' },
      { assignmentExpiresAt: new Date(Date.now() - 1).toISOString() },
      { status: 'CANCELLING' },
      { credentialHash: 'a'.repeat(64) },
      { repository: { ...scope.repository, canonicalUrl: 'https://github.com/example/repo.git' } },
    ]) {
      expect(() => prepareCredentialIssuance(identity, request, { ...scope, ...override })).toThrow(
        'Operation issuance prerequisites not satisfied',
      );
    }
  });

  it('caps JWT expiry at the assignment deadline without disclosing the credential', async () => {
    const issuer = await createIssuerFoundation(config({ JWT_TTL_SECONDS: '300' }));
    const deadline = Math.floor(Date.now() / 1000) + 30;
    const token = await issuer.signAuthorizedOperation(
      authorized(request, {
        ...scope,
        assignmentExpiresAt: new Date(deadline * 1000 + 999).toISOString(),
      }),
    );
    const { payload } = await jwtVerify(token, verifier(issuer), expected);
    expect(payload.exp).toBe(deadline);
    expect(JSON.stringify(payload)).not.toContain(request.assignmentCredential);
    expect(JSON.stringify(grant.decision.input)).not.toContain(request.assignmentCredential);
  });

  it('denies issuance with less than one remaining NumericDate second', async () => {
    const issuer = await createIssuerFoundation(config());
    const start = Math.floor(Date.now() / 1000) * 1000;
    const clock = vi.spyOn(Date, 'now').mockReturnValue(start);
    try {
      const context = authorized(request, {
        ...scope,
        assignmentExpiresAt: new Date(start + 999).toISOString(),
      });
      await expect(issuer.signAuthorizedOperation(context)).rejects.toThrow(
        'Operation issuance prerequisites not satisfied',
      );
    } finally {
      clock.mockRestore();
    }
  });

  it('rejects payload, header and signature tampering, wrong issuer and wrong audience', async () => {
    const issuer = await createIssuerFoundation(config());
    const token = await issuer.signAuthorizedOperation(grant);
    const keys = verifier(issuer);
    const { payload } = await jwtVerify(token, keys, expected);
    const header = decodeProtectedHeader(token);
    const segments = token.split('.');
    segments[2] = Buffer.alloc(256).toString('base64url');
    for (const altered of [
      replaceSegment(token, 1, { ...payload, sub: 'other' }),
      replaceSegment(token, 0, { ...header, typ: 'other+jwt' }),
      segments.join('.'),
    ]) {
      await expect(jwtVerify(altered, keys, expected)).rejects.toMatchObject({
        code: 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED',
      });
    }
    await expect(jwtVerify(token, keys, { ...expected, issuer: 'other' })).rejects.toMatchObject({
      claim: 'iss',
    });
    await expect(
      jwtVerify(token, keys, { ...expected, audience: 'vio-orchestrator' }),
    ).rejects.toMatchObject({ claim: 'aud' });
  });

  it('rejects none, HMAC with public-key bytes, and unrelated public keys', async () => {
    const issuer = await createIssuerFoundation(config());
    const other = await createIssuerFoundation(config({ JWT_SIGNING_KEY_FILE: secondaryPrivate }));
    const token = await issuer.signAuthorizedOperation(grant);
    const keys = verifier(issuer);
    const { payload, protectedHeader } = await jwtVerify(token, keys, expected);
    const hmac = await new SignJWT(payload)
      .setProtectedHeader({ ...protectedHeader, alg: 'HS256' })
      .sign(Buffer.from(issuer.jwks.keys[0].n));
    for (const unexpected of [new UnsecuredJWT(payload).encode(), hmac]) {
      await expect(jwtVerify(unexpected, keys, expected)).rejects.toMatchObject({
        code: 'ERR_JOSE_ALG_NOT_ALLOWED',
      });
    }
    const [unrelated] = other.jwks.keys;
    const unrelatedWithMatchingKid = createLocalJWKSet({
      keys: [{ ...unrelated, kid: issuer.jwks.keys[0].kid }],
    });
    await expect(jwtVerify(token, unrelatedWithMatchingKid, expected)).rejects.toMatchObject({
      code: 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED',
    });
  });

  it('enforces expiration at the maximum configured lifetime', async () => {
    const issuer = await createIssuerFoundation(config({ JWT_TTL_SECONDS: '300' }));
    const token = await issuer.signAuthorizedOperation(grant);
    const { payload } = await jwtVerify(token, verifier(issuer), expected);
    expect(Number(payload.exp) - Number(payload.iat)).toBe(300);
    await expect(
      jwtVerify(token, verifier(issuer), {
        ...expected,
        currentDate: new Date(Number(payload.exp) * 1000),
      }),
    ).rejects.toMatchObject({ code: 'ERR_JWT_EXPIRED' });
  });

  it('publishes only public RSA parameters and rotates with one explicitly active key', async () => {
    const first = await createIssuerFoundation(config({ JWT_VERIFICATION_KEY_FILES: secondary }));
    const previousToken = await first.signAuthorizedOperation(grant);
    const [firstKey, nextKey] = first.jwks.keys;
    for (const key of first.jwks.keys) {
      expect(Object.keys(key).sort()).toEqual(['alg', 'e', 'kid', 'kty', 'n', 'use']);
    }
    const previousPublic = join(directory, 'previous.pem');
    const { createPrivateKey, createPublicKey } = await import('node:crypto');
    const { readFile } = await import('node:fs/promises');
    await writeFile(
      previousPublic,
      createPublicKey(createPrivateKey(await readFile(active))).export({
        format: 'pem',
        type: 'spki',
      }),
    );
    const second = await createIssuerFoundation(
      config({
        JWT_SIGNING_KEY_FILE: secondaryPrivate,
        JWT_VERIFICATION_KEY_FILES: previousPublic,
      }),
    );
    expect(second.jwks.keys).toEqual([nextKey, firstKey]);
    const nextToken = await second.signAuthorizedOperation(grant);
    expect(decodeProtectedHeader(nextToken).kid).toBe(nextKey.kid);
    await expect(jwtVerify(nextToken, verifier(first), expected)).resolves.toHaveProperty(
      'payload',
    );
    await expect(jwtVerify(previousToken, verifier(second), expected)).resolves.toHaveProperty(
      'payload',
    );
  });

  it('rejects absent, malformed, weak, non-RSA, and world-readable signing keys safely', async () => {
    const invalid = join(directory, 'invalid.pem');
    const weak = join(directory, 'weak.pem');
    const ec = join(directory, 'ec.pem');
    const world = join(directory, 'world.pem');
    const { generateKeyPairSync } = await import('node:crypto');
    const { readFile } = await import('node:fs/promises');
    const weakKey = generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey;
    const ecKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
    await Promise.all([
      writeFile(invalid, 'synthetic-private-contents', { mode: 0o600 }),
      writeFile(weak, weakKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 }),
      writeFile(ec, ecKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 }),
      writeFile(world, await readFile(active)),
    ]);
    await chmod(world, 0o644);
    for (const path of [join(directory, 'missing.pem'), invalid, weak, ec, world, secondary]) {
      await expect(createIssuerFoundation(config({ JWT_SIGNING_KEY_FILE: path }))).rejects.toThrow(
        /^Issuer signing keys unavailable$/,
      );
    }
    expect(() => parseEnvironment({})).toThrow('Invalid issuer configuration');
    await expect(
      startIssuer(config({ JWT_SIGNING_KEY_FILE: invalid }), silent, new AbortController().signal),
    ).rejects.toThrow(/^Issuer signing keys unavailable$/);
  });

  it('rejects duplicate kids and private rotation files', async () => {
    for (const files of [`${secondary},${secondary}`, secondaryPrivate]) {
      await expect(
        createIssuerFoundation(config({ JWT_VERIFICATION_KEY_FILES: files })),
      ).rejects.toThrow(/^Issuer signing keys unavailable$/);
    }
  });
});

describe('issuer HTTP boundary', () => {
  it('serves health and public keys and keeps issuance inaccessible without prerequisites', async () => {
    const messages: string[] = [];
    const logger = pino({ level: 'trace' }, { write: (message: string) => messages.push(message) });
    const running = await startIssuer(
      { ...config(), PORT: 0 },
      logger,
      new AbortController().signal,
    );
    try {
      const address = running.server.address();
      if (!address || typeof address === 'string') throw new Error('Missing server address');
      const base = `http://127.0.0.1:${address.port}`;
      expect(address.address).toBe('127.0.0.1');
      for (const path of ['/health/live', '/health/ready']) {
        expect((await fetch(base + path)).status).toBe(200);
      }
      const keys = await fetch(base + '/.well-known/jwks.json');
      expect(keys.headers.get('Cache-Control')).toBe('no-store');
      expect(await keys.json()).toEqual((await createIssuerFoundation(config())).jwks);
      const rejected = await fetch(base + '/internal/v1/tokens?secret=synthetic-query', {
        method: 'POST',
        headers: {
          authorization: 'Bearer synthetic.service.token',
          'content-type': 'application/json',
          'x-workload-identity': 'orchestrator',
          'x-request-id': 'caller-selected-id',
        },
      });
      expect(rejected.status).toBe(404);
      const id = rejected.headers.get('x-request-id');
      expect(id).toMatch(/^[a-f0-9-]{36}$/);
      expect(await rejected.json()).toEqual({
        error: { code: 'NOT_FOUND', message: 'Route not found', requestId: id },
      });
      const bodyRejected = await fetch(base + '/internal/v1/tokens', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ...request,
          key: 'synthetic-private-key-contents',
          token: 'synthetic-jwt',
        }),
      });
      expect(bodyRejected.status).toBe(413);
      expect(bodyRejected.headers.get('connection')).toBe('close');
      const combined = messages.join('');
      expect(combined).toContain(String(id));
      expect(combined).not.toContain(request.assignmentCredential);
      expect(combined).not.toMatch(/synthetic|orchestrator|caller-selected-id|BEGIN PRIVATE KEY/);
    } finally {
      const stopping = running.shutdown();
      expect(running.shutdown()).toBe(stopping);
      await stopping;
    }
  });
});

describe('Scoped credential issuance composition', () => {
  it('composes verified scope and policy and releases a narrow JWT after audit acknowledgement', async () => {
    const { createOperationIssuance } = await import('../src/issue-operation');
    const issuer = await createIssuerFoundation(config());
    const assignment = {
      ...scope,
      assignmentExpiresAt: new Date(Date.now() + 15_000).toISOString(),
    };
    const bootstrapToken = 'synthetic.bootstrap.credential';
    const authenticateBootstrap = vi.fn(async () => identity);
    const verify = vi.fn(async () => ({ outcome: 'verified', assignment }) as const);
    const decisionId = randomUUID();
    const evaluate = vi.fn(
      async () =>
        ({
          ...authorized(request, assignment).decision,
          allow: true,
          reasonCode: 'ALLOWED',
          requestId: randomUUID(),
          decisionId,
        }) as const,
    );
    const recordEvent = vi.fn(async () => undefined);
    const issue = createOperationIssuance({
      ...issuer,
      authenticateBootstrap,
      verify,
      evaluate,
      recordEvent,
    });
    const result = await issue(bootstrapToken, request);
    expect(result.outcome).toBe('issued');
    if (result.outcome !== 'issued') throw new Error('Expected scoped credential');
    const { payload } = await jwtVerify(result.token, verifier(issuer), expected);
    expect(payload).toMatchObject({
      aud: OPERATION_TOKEN_AUDIENCE,
      actor: 'orchestrator',
      reg: {
        runId: scope.scanId,
        assignmentId: scope.assignmentId,
        actions: ['sast'],
        targets: [{ repositoryUrl: scope.repository.canonicalUrl }],
      },
    });
    expect(payload.exp).toBe(Math.floor(Date.parse(assignment.assignmentExpiresAt) / 1000));
    const serialized = JSON.stringify(recordEvent.mock.calls);
    for (const secret of [result.token, request.assignmentCredential, bootstrapToken]) {
      expect(serialized).not.toContain(secret);
      expect(JSON.stringify(payload)).not.toContain(secret);
    }
    expect(recordEvent).toHaveBeenCalledWith(
      expect.objectContaining({
        decision: 'ALLOW',
        actor: 'orchestrator',
        scanId: scope.scanId,
        decisionId,
      }),
    );
    recordEvent.mockRejectedValueOnce(new Error('Audit unavailable'));
    expect(await issue(bootstrapToken, request)).toMatchObject({ outcome: 'unavailable' });
  });

  it('fails closed for missing audit, mismatched assignment, failed bootstrap and unavailable policy', async () => {
    const { createOperationIssuance } = await import('../src/issue-operation');
    const issuer = await createIssuerFoundation(config());
    const authenticateBootstrap = vi
      .fn<typeof issuer.authenticateBootstrap>()
      .mockResolvedValue(identity);
    const signAuthorizedOperation = vi.fn(issuer.signAuthorizedOperation);
    const verify = vi.fn(async () => ({ outcome: 'verified', assignment: scope }) as const);
    const evaluate = vi.fn(
      async () => ({ allow: false, reasonCode: 'UNAVAILABLE', requestId: randomUUID() }) as const,
    );
    const dependencies = { authenticateBootstrap, signAuthorizedOperation, verify, evaluate };
    expect(await createOperationIssuance(dependencies)('synthetic.token.value', request)).toEqual({
      outcome: 'unavailable',
    });
    expect(authenticateBootstrap).not.toHaveBeenCalled();
    const recordEvent = vi.fn(async () => undefined);
    const issue = createOperationIssuance({ ...dependencies, recordEvent });
    authenticateBootstrap.mockResolvedValueOnce({ outcome: 'rejected' });
    expect(await issue(undefined, request)).toMatchObject({ outcome: 'denied' });
    expect(verify).not.toHaveBeenCalled();
    expect(await issue(undefined, request)).toMatchObject({ outcome: 'unavailable' });
    expect(signAuthorizedOperation).not.toHaveBeenCalled();
    expect(recordEvent).toHaveBeenCalledWith(
      expect.objectContaining({ decision: 'DENY', reasonCode: 'POLICY_UNAVAILABLE' }),
    );
  });
});
