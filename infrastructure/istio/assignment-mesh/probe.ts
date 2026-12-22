import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { readFile, unlink, writeFile } from 'node:fs/promises';
import { OPERATION_TOKEN_AUDIENCE } from '@vio/shared-types';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { createLogger } from '../../../apps/api/src/config/logger';
import { createAssignmentApp } from '../../../apps/api/src/internal/assignment-app';
import { createScanAssignmentService } from '../../../apps/api/src/scans/assignment-service';
import { buildScanScope } from '../../../apps/api/src/scans/scan-policy';
import { parseEnvironment } from '../../../apps/workload-identity-issuer/src/config';
import { createIssuerFoundation } from '../../../apps/workload-identity-issuer/src/foundation';
import { createOperationIssuance } from '../../../apps/workload-identity-issuer/src/issue-operation';

const scanId = '11111111-1111-4111-8111-111111111111';
const expired = '22222222-2222-4222-8222-222222222222';
const revoked = '33333333-3333-4333-8333-333333333333';
// Public, test-only input. Never used with durable records or live signing keys.
const proof = Buffer.alloc(32, 7).toString('base64url');
const url = `http://vio-api-assignment.vio-app.svc.cluster.local:3002/internal/v1/scans/${scanId}/assignment/verify`;
const fixtureScope = buildScanScope({ repositoryUrl: 'https://github.com/fixtures/issuance' });

function runGateway() {
  const expiresAt = new Date(Date.now() + 300_000);
  const assignmentId = randomUUID();
  const service = createScanAssignmentService(
    {
      async establishAssignment() {
        throw new Error('Fixture is read only');
      },
      async revokeAssignment() {
        throw new Error('Fixture is read only');
      },
      async findForAssignment(id) {
        if (id !== scanId && id !== expired && id !== revoked) return null;
        return {
          scan: {
            ...fixtureScope,
            scanId: id,
            status: 'INITIALIZING',
            createdAt: new Date(),
            updatedAt: new Date(),
          },
          assignment: {
            assignmentId,
            credentialHash: createHash('sha256').update(proof, 'ascii').digest('hex'),
            workloadId: 'orchestrator',
            status: id === revoked ? 'REVOKED' : 'ACTIVE',
            assignedAt: new Date(Date.now() - 600_000),
            expiresAt: id === expired ? new Date(Date.now() - 60_000) : expiresAt,
            ...(id === revoked && { revokedAt: new Date() }),
          },
        };
      },
    },
    1800,
  );
  const host = process.env.POD_IP;
  if (!host) throw new Error('Expected fixture Pod IP');
  createAssignmentApp(createLogger('info'), service).listen(3002, host);
}

async function verifyIssuance(bootstrapAudience: 'correct' | 'wrong') {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) if (Buffer.isBuffer(chunk)) chunks.push(chunk);
  const orchestratorToken = Buffer.concat(chunks).toString('utf8').trim();
  const keyPath = `/tmp/probe-signing-${randomUUID()}.pem`;
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  await writeFile(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), {
    mode: 0o600,
    flag: 'wx',
  });
  const issuer = await createIssuerFoundation(
    parseEnvironment({ JWT_SIGNING_KEY_FILE: keyPath }),
  ).finally(() => unlink(keyPath));
  const events: unknown[] = [];
  const issue = createOperationIssuance({
    ...issuer,
    recordEvent: async (event) => {
      events.push(event);
    },
  });
  const input = {
    scanId,
    assignmentCredential: proof,
    audience: OPERATION_TOKEN_AUDIENCE,
    action: 'repository-checkout',
  };

  if (bootstrapAudience === 'wrong') {
    assert.equal((await issue(orchestratorToken, input)).outcome, 'denied');
    console.log('Wrong Orchestrator token audience denied');
    return;
  }

  const allowed = await issue(orchestratorToken, input);
  if (allowed.outcome !== 'issued') {
    console.error('Expected issuance decision', JSON.stringify(events));
    throw new Error('Expected synthetic issuance');
  }
  const { payload } = await jwtVerify(
    allowed.token,
    createLocalJWKSet({ keys: [...issuer.jwks.keys] }),
    {
      algorithms: ['RS256'],
      issuer: 'vio-workload-identity-issuer',
      audience: OPERATION_TOKEN_AUDIENCE,
      typ: 'vio-operation+jwt',
    },
  );
  assert.ok(payload.reg && typeof payload.reg === 'object' && 'assignmentId' in payload.reg);
  assert.equal(typeof payload.reg.assignmentId, 'string');
  assert.match(payload.reg.assignmentId, /^[a-f0-9-]{36}$/);
  assert.deepEqual(payload.reg, {
    runId: scanId,
    assignmentId: payload.reg.assignmentId,
    targets: [{ repositoryUrl: fixtureScope.repository.canonicalUrl }],
    actions: ['repository-checkout'],
  });
  assert.equal(payload.sub, 'orchestrator');
  assert.equal(payload.actor, 'orchestrator');
  assert.equal(Number(payload.exp) - Number(payload.iat), 60);
  for (const change of [
    { assignmentCredential: Buffer.alloc(32, 8).toString('base64url') },
    { scanId: randomUUID() },
    { scanId: expired },
    { scanId: revoked },
    { action: 'sast' },
    { action: '*' },
    { targets: ['https://github.com/fixtures/other'] },
  ]) {
    assert.notEqual((await issue(orchestratorToken, { ...input, ...change })).outcome, 'issued');
  }
  const wrongGatewayToken = (
    await readFile('/var/run/vio/bootstrap/vio-workload-identity-issuer.token', 'utf8')
  ).trim();
  const wrongGatewayResponse = await fetch(url, {
    method: 'POST',
    headers: { authorization: `Bearer ${wrongGatewayToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ workloadId: 'orchestrator', assignmentCredential: proof }),
    signal: AbortSignal.timeout(3000),
  });
  assert.equal(wrongGatewayResponse.status, 401);

  const audited = JSON.stringify(events);
  for (const value of [proof, orchestratorToken, wrongGatewayToken, allowed.token])
    assert.equal(audited.includes(value), false);
  console.log(
    'Kind issued and verified synthetic RS256 credential. Wrong proof, scan, expired/revoked assignment, action, target override and Gateway audience denied.',
  );
}

async function verifyNetwork(host?: string, authorized = false) {
  const target = new URL(url);
  if (host) target.hostname = host;
  const code = await fetch(target, { method: 'POST', signal: AbortSignal.timeout(3000) }).then(
    (response) => response.status,
    () => 'blocked',
  );
  assert.equal(code, authorized ? 401 : 'blocked');
  console.log(
    authorized
      ? 'Issuer direct Pod IP still requires a valid bearer'
      : 'Private assignment connection blocked before application',
  );
}

async function main() {
  switch (process.argv[2]) {
    case 'gateway':
      return runGateway();
    case 'correct':
      return verifyIssuance('correct');
    case 'wrong':
      return verifyIssuance('wrong');
    case 'network':
      return verifyNetwork(process.argv[3]);
    case 'issuer-direct':
      return verifyNetwork(process.argv[3], true);
    default:
      throw new Error('Unknown probe');
  }
}

main().catch(() => {
  // Never serialize failed assertions as they may contain credential values.
  console.error('Assignment mesh probe did not meet its expected result');
  process.exitCode = 1;
});
