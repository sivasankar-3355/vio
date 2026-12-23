import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile, unlink, writeFile } from 'node:fs/promises';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { setTimeout } from 'node:timers/promises';
import {
  ASSIGNED_SCAN_WORKLOAD,
  OPERATION_TOKEN_AUDIENCE,
  type SecurityAuditEvent,
} from '@vio/shared-types';
import express from 'express';
import pino from 'pino';
import { createLogger } from '../../../apps/api/src/config/logger';
import { createAssignmentApp } from '../../../apps/api/src/internal/assignment-app';
import { createOperationScopeApp } from '../../../apps/api/src/internal/operation-scope-app';
import { createScanAssignmentService } from '../../../apps/api/src/scans/assignment-service';
import { buildScanScope } from '../../../apps/api/src/scans/scan-policy';
import {
  authorizeInitiation,
  verifyGatewayBootstrap,
} from '../../../apps/orchestrator/src/initiation-authorization';
import { createOperationReceiver } from '../../../apps/tool-gateway/src/auth/operation-receiver';
import { createOperationTokenVerifier } from '../../../apps/tool-gateway/src/auth/operation-token';
import { createLocalVerificationKeys } from '../../../apps/tool-gateway/src/auth/verification-keys';
import { createGatewayBootstrapReviewApp } from '../../../apps/workload-identity-issuer/src/bootstrap/review-app';
import { parseEnvironment } from '../../../apps/workload-identity-issuer/src/config';
import { createIssuerFoundation } from '../../../apps/workload-identity-issuer/src/foundation';
import { createOperationIssuance } from '../../../apps/workload-identity-issuer/src/issue-operation';

const scanId = '11111111-1111-4111-8111-111111111111';
const assignmentId = '22222222-2222-4222-8222-222222222222';
const proof = Buffer.alloc(32, 7).toString('base64url');
const repositoryUrl = 'https://github.com/fixtures/receiving';
const operation = {
  scanId,
  action: 'repository-checkout',
  target: { repositoryUrl },
  idempotencyKey: 'fixture-1',
};
const tokenPath = '/var/run/vio/bootstrap';

function serveGateway(host: string) {
  const expiresAt = new Date(Date.now() + 300_000);
  const fixtureScope = buildScanScope({ repositoryUrl });
  const service = createScanAssignmentService(
    {
      async establishAssignment() {
        throw new Error('Unsupported fixture operation');
      },
      async revokeAssignment() {
        throw new Error('Use operator fixture revocation marker');
      },
      async findForAssignment(id) {
        if (id !== scanId) return null;
        const revoked = existsSync('/tmp/revoked');
        return {
          scan: {
            ...fixtureScope,
            scanId,
            status: 'INITIALIZING',
            createdAt: new Date(),
            updatedAt: new Date(),
          },
          assignment: {
            assignmentId,
            workloadId: ASSIGNED_SCAN_WORKLOAD,
            credentialHash: createHash('sha256').update(proof, 'ascii').digest('hex'),
            assignedAt: new Date(Date.now() - 60_000),
            expiresAt,
            status: revoked ? 'REVOKED' : 'ACTIVE',
            ...(revoked && { revokedAt: new Date() }),
          },
        };
      },
    },
    1800,
  );
  const logger = createLogger('info');
  createAssignmentApp(logger, service).listen(3002, host);
  createOperationScopeApp(logger, service).listen(3003, host);
}

async function stdin() {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) if (Buffer.isBuffer(chunk)) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function issue() {
  const orchestratorToken = await stdin();
  const keyPath = `/tmp/fixture-key-${randomUUID()}`;
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  await writeFile(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), {
    mode: 0o600,
    flag: 'wx',
  });
  const issuer = await createIssuerFoundation(
    parseEnvironment({ JWT_SIGNING_KEY_FILE: keyPath }),
  ).finally(() => unlink(keyPath));
  const issued = await createOperationIssuance({
    ...issuer,
    recordEvent: async () => Promise.resolve(),
  })(orchestratorToken, {
    scanId,
    assignmentCredential: proof,
    audience: OPERATION_TOKEN_AUDIENCE,
    action: operation.action,
  });
  assert(issued.outcome === 'issued', 'Synthetic issuance did not return a credential');
  // The script pipes this directly to the receiver process.
  process.stdout.write(JSON.stringify({ credential: issued.token, jwks: issuer.jwks }));
}

async function receive() {
  const input: { credential: string; jwks: unknown } = JSON.parse(await stdin());
  const { credential, jwks } = input;
  const verify = createOperationTokenVerifier(await createLocalVerificationKeys(jwks));
  const events: Pick<
    SecurityAuditEvent,
    'scanId' | 'producer' | 'actor' | 'correlation' | 'decision' | 'reasonCode'
  >[] = [];
  const receiver = createOperationReceiver(verify, async (event) => {
    events.push(event);
  });
  const app = express();
  app.post('/', receiver.authenticate, express.json({ limit: '1kb' }), receiver.authorize);
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;
  const post = async (body: unknown = operation) => {
    const response = await fetch(`http://127.0.0.1:${port}/`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${credential}` },
      body: JSON.stringify(body),
    });
    await response.body?.cancel();
    return response.status;
  };
  try {
    assert.equal(await post(), 501, 'Legitimate operation authorization did not reach the stub');
    assert.equal(await post(), 501, 'Retry failed to recheck the live authorization');
    assert.equal(await post({ ...operation, scanId: randomUUID() }), 403);
    assert.equal(
      await post({ ...operation, target: { repositoryUrl: 'https://github.com/fixtures/other' } }),
      403,
    );
    await writeFile('/tmp/receiver-ready', '');
    const deadline = Date.now() + 20_000;
    while (!existsSync('/tmp/recheck') && Date.now() < deadline) await setTimeout(200);
    assert(existsSync('/tmp/recheck'), 'Fixture revocation was not signaled');
    assert.equal(await post(), 403, 'Receiver accepted JWT after assignment revocation');
    assert.deepEqual(
      events.map((event) => event.decision),
      ['ALLOW', 'ALLOW', 'DENY', 'DENY', 'DENY'],
    );
    assert(
      events.every((event) => event.scanId === scanId),
      'Audit lost verified scan correlation',
    );
    const requestIds = events.map((event) => event.correlation?.requestId ?? '');
    assert(
      requestIds.every((id) => /^[a-f0-9-]{36}$/.test(id)),
      'Audit lost request correlation',
    );
    assert.equal(new Set(requestIds).size, events.length, 'Audit reused a request ID');
    assert(events.every((event) => event.producer.workloadId === 'tool-gateway'));
    assert(
      events.every(
        (event) =>
          event.actor?.verification === 'verified' && event.actor.workloadId === 'orchestrator',
      ),
    );
    assert(!JSON.stringify(events).includes(credential), 'Audit leaked a token');
    assert(!JSON.stringify(events).includes(proof), 'Audit leaked a proof');
    console.log(
      'Live operation allow, repeat check, scope denial, post-issuance revocation and sanitized audit correlation passed',
    );
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

async function initiate() {
  const gatewayToken = await stdin();
  const agentToken = (
    await readFile(`${tokenPath}/vio-workload-identity-issuer.token`, 'utf8')
  ).trim();
  assert.equal(await verifyGatewayBootstrap(agentToken), 'denied');
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  const handoff = { scanId, assignmentCredential: proof, assignmentExpiresAt: expiresAt };
  assert.equal(
    await authorizeInitiation(
      {
        recordEvent: async () => Promise.resolve(),
        readCurrent: async () => ({
          scanId,
          assignmentId,
          workloadId: ASSIGNED_SCAN_WORKLOAD,
          status: 'ACTIVE',
          scanStatus: 'INITIALIZING',
          expiresAt,
        }),
      },
      gatewayToken,
      handoff,
    ),
    'allowed',
  );
  console.log(
    'Live Gateway TokenReview and separate OPA initiation allow passed with synthetic current state',
  );
}

async function main() {
  const mode = process.argv[2];
  try {
    if (mode === 'gateway') {
      assert(process.env.POD_IP);
      serveGateway(process.env.POD_IP);
    } else if (mode === 'review') {
      assert(process.env.POD_IP);
      createGatewayBootstrapReviewApp(pino()).listen(3004, process.env.POD_IP);
    } else if (mode === 'issue') {
      await issue();
    } else if (mode === 'receive') {
      await receive();
    } else if (mode === 'initiate') {
      await initiate();
    } else if (mode === 'wrong-gateway-audience') {
      assert.equal(await verifyGatewayBootstrap(await stdin()), 'denied');
      console.log('Gateway token for the wrong audience denied');
    } else {
      throw new Error('Unknown fixture command');
    }
  } catch (error) {
    // Assertion messages in this fixture never contain credentials.
    console.error(error instanceof Error ? error.message : 'Fixture failed');
    process.exitCode = 1;
  }
}

void main();
