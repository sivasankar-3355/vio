import assert from 'node:assert/strict';
import { deliverSecurityEvent } from '../../../apps/audit-service/src/internal/delivery';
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
import {
  createAssignmentApp,
  createAssignmentHandoffApp,
} from '../../../apps/api/src/internal/assignment-app';
import { createOperationScopeApp } from '../../../apps/api/src/internal/operation-scope-app';
import { createScanAssignmentService } from '../../../apps/api/src/scans/assignment-service';
import { buildScanScope } from '../../../apps/api/src/scans/scan-policy';
import {
  authorizeInitiation,
  readCurrentHandoff,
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
const runtime = process.env.VIO_ACCEPTANCE === '1';
const runtimeExpiry = () => new Date(process.env.VIO_FIXTURE_EXPIRES ?? '').toISOString();
const audit: typeof deliverSecurityEvent = runtime ? deliverSecurityEvent : async () => undefined;

function serveGateway(host: string) {
  const expiresAt = runtime ? new Date(runtimeExpiry()) : new Date(Date.now() + 300_000);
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
            expiresAt: existsSync('/tmp/expired') ? new Date(Date.now() - 1000) : expiresAt,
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
  if (runtime) createAssignmentHandoffApp(logger, service).listen(3007, host);
}

async function stdin() {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) if (Buffer.isBuffer(chunk)) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function issue(expectUnavailable = false) {
  const orchestratorToken = await stdin();
  const keyPath = `/tmp/fixture-key-${randomUUID()}`;
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  await writeFile(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), {
    mode: 0o600,
    flag: 'wx',
  });
  const issuer = await createIssuerFoundation(
    parseEnvironment({ JWT_SIGNING_KEY_FILE: keyPath, ...(runtime && { JWT_TTL_SECONDS: '180' }) }),
  ).finally(() => unlink(keyPath));
  const issued = await createOperationIssuance({
    ...issuer,
    recordEvent: (event) =>
      audit({
        type: event.type,
        action: 'issue-token',
        occurredAt: new Date(event.occurredAt),
        correlation: { requestId: event.requestId },
        scanId: event.scanId,
        decision: event.decision,
        reasonCode: event.reasonCode,
      }),
  })(orchestratorToken, {
    scanId,
    assignmentCredential: proof,
    audience: OPERATION_TOKEN_AUDIENCE,
    action: operation.action,
  });
  if (expectUnavailable) {
    assert.equal(issued.outcome, 'unavailable');
    console.log('Issuer withheld credential when required audit was unavailable');
    return;
  }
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
  function listener(record: Parameters<typeof createOperationReceiver>[1]) {
    const receiver = createOperationReceiver(verify, record);
    const app = express();
    app.post('/', receiver.authenticate, express.json({ limit: '1kb' }), receiver.authorize);
    return app;
  }
  const app = listener(async (event) => {
    await audit(event);
    events.push(event);
  });
  const server = app.listen(0, '127.0.0.1');
  const privateServer = runtime ? listener(audit).listen(3009, process.env.POD_IP) : undefined;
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
    if (runtime) {
      await writeFile('/tmp/audit-outage-ready', '');
      await waitFor('/tmp/audit-outage');
      assert.equal(await post(), 503, 'Operation receiver accepted without durable audit');
      await writeFile('/tmp/audit-outage-checked', '');
      await waitFor('/tmp/audit-restored');
    }
    await writeFile('/tmp/receiver-ready', '');
    await waitFor('/tmp/recheck');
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
    privateServer?.closeAllConnections();
    privateServer?.close();
  }
}

async function remoteReceive() {
  const { credential }: { credential: string } = JSON.parse(await stdin());
  const url = 'http://vio-tool-accept.vio-platform.svc.cluster.local:3009/';
  const deadline = Date.now() + 12000;
  for (;;) {
    let response: Response;
    try {
      response = await fetch(url, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(2500),
        headers: { authorization: `Bearer ${credential}`, 'content-type': 'application/json' },
        body: JSON.stringify(operation),
      });
    } catch {
      if (Date.now() >= deadline) throw new Error('Private operation receiver unavailable');
      await setTimeout(300);
      continue;
    }
    assert.equal(response.status, 501, 'Private operation could not reach the authorization stub');
    await response.body?.cancel();
    break;
  }
  console.log('Orchestrator reached the private Tool Gateway receiver using the signed credential');
}

async function checkLostAuditAck() {
  const eventId = '55555555-5555-4555-8555-555555555555';
  const requestId = '66666666-6666-4666-8666-666666666666';
  let attempts = 0;
  await deliverSecurityEvent(
    {
      type: 'api.authorization',
      action: 'call-api',
      occurredAt: new Date(),
      correlation: { eventId, requestId },
      decision: 'ALLOW',
    },
    async (url, options) => {
      const response = await fetch(url, options);
      if (attempts++ === 0) {
        assert.equal(response.status, 204);
        await response.body?.cancel();
        throw new Error('Fixture discarded the acknowledgement');
      }
      return response;
    },
  );
  assert.equal(attempts, 2);
}

async function waitFor(marker: string) {
  const deadline = Date.now() + 90_000;
  while (!existsSync(marker) && Date.now() < deadline) await setTimeout(200);
  assert(existsSync(marker), 'Fixture transition was not signaled');
}

function serveInitiation(host: string) {
  const app = express();
  app.post(
    '/internal/v1/scans/initiate',
    express.json({ limit: '1kb', inflate: false }),
    async (request, response) => {
      const header = request.headersDistinct.authorization;
      const bearer = header?.length === 1 ? /^Bearer ([^\s]+)$/.exec(header[0])?.[1] : undefined;
      const result = await authorizeInitiation(
        { readCurrent: readCurrentHandoff, recordEvent: audit },
        bearer,
        request.body,
      );
      response.sendStatus(result === 'allowed' ? 204 : result === 'denied' ? 403 : 503);
    },
  );
  app.use((_request, response) => response.sendStatus(404));
  app.listen(3008, host);
}

async function callInitiation(mode: string) {
  const file = mode === 'audience' ? 'vio-api-gateway' : 'vio-orchestrator';
  const bearer = (await readFile(`${tokenPath}/${file}.token`, 'utf8')).trim();
  const response = await fetch(
    'http://vio-orchestrator-accept.vio-app.svc.cluster.local:3008/internal/v1/scans/initiate',
    {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(12000),
      headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        scanId: mode === 'scan' ? randomUUID() : scanId,
        assignmentCredential: mode === 'proof' ? Buffer.alloc(32, 9).toString('base64url') : proof,
        assignmentExpiresAt: runtimeExpiry(),
      }),
    },
  );
  assert.equal(
    response.status,
    mode === 'valid' ? 204 : mode === 'outage' ? 503 : 403,
    'Unexpected initiation outcome',
  );
  console.log(`Private initiation authorization case passed: ${mode}`);
}

async function checkAudit(mode: string) {
  const bearer = (
    await readFile(
      `${tokenPath}/${mode === 'audience' ? 'vio-api-gateway' : 'vio-audit-service'}.token`,
      'utf8',
    )
  ).trim();
  const payload = {
    type: mode === 'wrong-event' ? 'token.issuance' : 'api.authorization',
    action: 'call-api',
    occurredAt: new Date().toISOString(),
    correlation: { requestId: randomUUID(), eventId: randomUUID() },
    decision: 'ALLOW',
    ...(mode === 'sensitive' && { assignmentCredential: proof }),
  };
  const response = await fetch(
    'http://vio-audit-ingest.vio-platform.svc.cluster.local:3006/internal/v1/audit/events',
    {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(4000),
      headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    },
  );
  assert.equal(response.status, mode === 'audience' ? 401 : mode === 'sensitive' ? 400 : 403);
  console.log(`Audit denial passed: ${mode}`);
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
    } else if (mode === 'issue' || mode === 'issue-outage') {
      await issue(mode === 'issue-outage');
    } else if (mode === 'serve-initiation') {
      assert(process.env.POD_IP);
      serveInitiation(process.env.POD_IP);
    } else if (mode === 'call-initiation') {
      await callInitiation(process.argv[3]);
    } else if (mode === 'audit-denial') {
      await checkAudit(process.argv[3]);
    } else if (mode === 'receive') {
      await receive();
    } else if (mode === 'remote-receive') {
      await remoteReceive();
    } else if (mode === 'audit-lost-ack') {
      await checkLostAuditAck();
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
