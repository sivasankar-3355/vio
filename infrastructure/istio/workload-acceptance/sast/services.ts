import assert from 'node:assert/strict';
import { createPublicKey, randomUUID } from 'node:crypto';
import { createReadStream, existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { isDeepStrictEqual } from 'node:util';
import { createResultConsumer, createResultQueue } from '@vio/queue';
import { sastExecution, sastReport } from '@vio/scanner-sdk';
import {
  DISPATCHER_SCOPE_ROUTE,
  RESULT_RECONCILIATION_ROUTE,
  WORKER_EXECUTION_READ_ROUTE,
  WORKER_TOKEN_AUDIENCE,
  type SastWorkerAuthority,
  type WorkerTokenAction,
} from '@vio/shared-types';
import { Queue } from 'bullmq';
import mongoose, { mongo } from 'mongoose';
import { z } from 'zod';
import { createFindingRepository as createPublicFindings } from '../../../../apps/api/src/findings/finding-repository';
import { createSastCollector } from '../../../../apps/finding-processing/src/persistence/sast-collector';
// @ts-expect-error The existing administrative ES module has no declarations.
import { provisionDatabase } from '../../../docker/mongodb/database-provisioning.mjs';
import { createLogger } from '../../../../apps/api/src/config/logger';
import { AppError } from '../../../../apps/api/src/errors/app-error';
import { buildScanScope } from '../../../../apps/api/src/scans/scan-policy';
import { createDispatcherScopeApp } from '../../../../apps/api/src/internal/operation-scope-app';
import { createWorkerPeerReviewApp } from '../../../../apps/api/src/internal/worker-peer-review-app';
import { deliverSecurityEvent } from '../../../../apps/audit-service/src/internal/delivery';
import { createArtifactRepository } from '../../../../apps/finding-processing/src/persistence/artifact-repository';
import { createSastIntake } from '../../../../apps/finding-processing/src/persistence/sast-intake';
import { createSnapshotStreams } from '../../../../apps/finding-processing/src/persistence/snapshot-streams';
import { createSastWorkerApp } from '../../../../apps/finding-processing/src/sast-worker-app';
import {
  createSastWorkerAuthorizer,
  sastWorkerAuthority,
} from '../../../../apps/finding-processing/src/sast-worker-auth';
import { createFixtureDispatcher } from '../../../../apps/worker-dispatcher/src/dispatch';
import { createSastScopeApp } from '../../../../apps/worker-dispatcher/src/sast-scope-app';
import { reviewServiceAccountToken } from '../../../../apps/workload-identity-issuer/src/bootstrap/token-review';
import { createSastIssuer } from '../../../../apps/workload-identity-issuer/src/issue-sast';
import { createSastIssuerApp } from '../../../../apps/workload-identity-issuer/src/sast-issuer-app';
import { loadSigningKeys } from '../../../../apps/workload-identity-issuer/src/signing-keys';

const bootstrap = '/var/run/vio/bootstrap';
const credential = z
  .string()
  .max(8192)
  .regex(/^[\w-]+\.[\w-]+\.[\w-]+$/);
const manifest = z.strictObject({
  execution: sastExecution,
  digest: z
    .string()
    .length(64)
    .regex(/^[0-9a-f]{64}$/),
  storedBytes: z.int().positive().max(16000000),
});
const ids = z.strictObject({
  assignmentId: z.uuidv4(),
  jobUid: z.uuid(),
  podUid: z.uuid(),
  jobName: z.string().min(1),
  startedAt: z.iso.datetime({ precision: 3 }),
  expiresAt: z.iso.datetime({ precision: 3 }),
});
const opa = z.strictObject({
  result: z.discriminatedUnion('allow', [
    z.strictObject({ allow: z.literal(true), reasonCode: z.literal('ALLOWED') }),
    z.strictObject({ allow: z.literal(false), reasonCode: z.literal('DENIED') }),
  ]),
  decision_id: z.uuid().optional(),
});
const scanScope = buildScanScope({ repositoryUrl: 'https://github.com/vio-fixture/sast' });

async function file(path: string): Promise<unknown> {
  return JSON.parse(await readFile(path, 'utf8'));
}

async function token(audience: string, signal: AbortSignal) {
  return credential.parse(
    (await readFile(`${bootstrap}/${audience}.token`, { encoding: 'utf8', signal })).trim(),
  );
}

function observe(
  stage: string,
  app: ReturnType<typeof createSastIssuerApp>,
  port: number,
  address: string,
) {
  const server = app.listen(port, address);
  server.on('request', (_request, response) => {
    response.once('finish', () => console.log(`${stage} HTTP ${response.statusCode}`));
  });
}

async function post(url: string, input: unknown, audience?: string): Promise<unknown> {
  const signal = AbortSignal.timeout(7000);
  const headers = {
    'content-type': 'application/json',
    ...(audience && { authorization: `Bearer ${await token(audience, signal)}` }),
  };
  const response = await fetch(url, {
    method: 'POST',
    headers,
    redirect: 'error',
    signal,
    body: JSON.stringify(input),
  });
  console.log(`Fixture dependency TCP ${new URL(url).port} HTTP ${response.status}`);
  if (
    response.status !== 200 ||
    !response.body ||
    response.headers.get('content-type')?.split(';', 1)[0] !== 'application/json'
  ) {
    await response.body?.cancel();
    throw new Error('Protected fixture dependency refused');
  }
  const body = Buffer.alloc(4096);
  let length = 0;
  const reader = response.body.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (length + value.length > body.length) {
        await reader.cancel();
        throw new Error('Protected fixture response too large');
      }
      body.set(value, length);
      length += value.length;
    }
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body.subarray(0, length)));
}

async function workerPolicy(
  category: 'api' | 'credential_issuance',
  action: WorkerTokenAction,
  execution: SastWorkerAuthority,
) {
  return opa.parse(
    await post(
      `http://vio-opa.vio-platform.svc.cluster.local:8181/v1/data/vio/${category}/decision`,
      {
        input: { category, context: { action, execution, audience: WORKER_TOKEN_AUDIENCE } },
      },
    ),
  ).result.allow;
}

const readScope = (id: string) =>
  post(
    'http://vio-sast-dispatcher.vio-platform.svc.cluster.local:3011' +
      WORKER_EXECUTION_READ_ROUTE.replace(':executionId', id),
    undefined,
    'vio-worker-execution-reader',
  );

async function state() {
  return ids.parse(await file('/tmp/authority.json'));
}

function disabled(): never {
  throw new Error('Mutation unavailable in this acceptance adapter');
}

async function serveGateway() {
  const { execution } = manifest.parse(await file('/fixture/manifest.json'));
  assert(process.env.POD_IP);
  observe('Peer review', createWorkerPeerReviewApp(), 3010, process.env.POD_IP);
  const scope = createDispatcherScopeApp(createLogger('silent'), {
    async scopeForOperation(scan, input) {
      const trusted = await state();
      const request = z
        .strictObject({
          assignmentId: z.uuidv4(),
          workloadId: z.literal('orchestrator'),
          action: z.literal('sast'),
        })
        .parse(input);
      if (
        scan !== execution.scanId ||
        request.assignmentId !== trusted.assignmentId ||
        existsSync('/tmp/revoked') ||
        Date.parse(trusted.expiresAt) <= Date.now()
      ) {
        throw new AppError(403, 'FORBIDDEN', 'Operation not permitted');
      }
      return {
        scanId: execution.scanId,
        assignmentId: trusted.assignmentId,
        workloadId: 'orchestrator',
        status: 'RUNNING',
        ...scanScope,
        assignmentExpiresAt: trusted.expiresAt,
        snapshot: { commitSha: execution.commitSha, artifactId: execution.artifactId },
      };
    },
  });
  observe('Gateway scope', scope, 3005, process.env.POD_IP);
}

async function serveDispatcher() {
  const { execution } = manifest.parse(await file('/fixture/manifest.json'));
  const snapshot = { commitSha: execution.commitSha, artifactId: execution.artifactId };
  const lookup = createFixtureDispatcher(
    async (id) => {
      if (id !== execution.executionId) return null;
      const trusted = await state();
      return {
        executionId: id,
        scanId: execution.scanId,
        action: 'sast',
        workerType: 'sast',
        requestingWorkload: 'orchestrator',
        approval: { assignmentId: trusted.assignmentId },
        repository: scanScope.repository,
        snapshot,
        authorizedAt: new Date('2026-12-01T00:00:00Z'),
        expiresAt: new Date(trusted.expiresAt),
      };
    },
    (scanId, request) =>
      post(
        'http://vio-api-dispatcher-scope.vio-app.svc.cluster.local:3005' +
          DISPATCHER_SCOPE_ROUTE.replace(':scanId', scanId),
        request,
        'vio-api-gateway',
      ),
    {
      async findById(id) {
        if (id !== execution.executionId) return null;
        const record = await state();
        const completedAt = existsSync('/tmp/completed')
          ? new Date(await readFile('/tmp/completed', 'utf8'))
          : undefined;
        return {
          executionId: id,
          startedAt: new Date(record.startedAt),
          completedAt,
          status: completedAt ? 'COMPLETED' : 'RUNNING',
          attemptCount: execution.attempt,
          deadlineAt: new Date(record.expiresAt),
          job: {
            namespace: 'vio-workers',
            name: record.jobName,
            uid: record.jobUid,
            podUid: record.podUid,
          },
          updatedAt: new Date(),
        };
      },
      ensureQueued: disabled,
      claimQueued: disabled,
      recordCreatedJob: disabled,
      recordObservedWorker: disabled,
    },
  );
  assert(process.env.POD_IP);
  observe(
    'Dispatcher scope',
    createSastScopeApp(
      lookup.readSastAuthority,
      undefined,
      undefined,
      lookup.readSastResultAuthority,
    ),
    3011,
    process.env.POD_IP,
  );
}

async function serveIssuer() {
  const keys = await loadSigningKeys({
    JWT_ALGORITHM: 'RS256',
    JWT_SIGNING_KEY_FILE: '/keys/signing.pem',
    JWT_VERIFICATION_KEY_FILES: [],
  });
  const issue = createSastIssuer(
    keys,
    readScope,
    ({ action, execution }) => workerPolicy('credential_issuance', action, execution),
    async ({ execution }) => {
      await deliverSecurityEvent({
        type: 'token.issuance',
        action: 'issue-token',
        decision: 'ALLOW',
        occurredAt: new Date(),
        scanId: execution.scanId,
        executionId: execution.executionId,
      });
    },
    async (credential, audience) => {
      const review = await reviewServiceAccountToken(credential, audience);
      const status = z
        .object({ status: z.object({ authenticated: z.boolean() }) })
        .safeParse(review);
      console.log(
        `Worker TokenReview accepted: ${status.success && status.data.status.authenticated}`,
      );
      return review;
    },
  );
  assert(process.env.POD_IP);
  observe('Issuer', createSastIssuerApp(issue), 3012, process.env.POD_IP);
}

const fpConnection = 'mongodb://127.0.0.1:27017/vio_sast_accept';
const authSource = 'vio_sast_accept';
const limits = {
  serverSelectionTimeoutMS: 1200,
  connectTimeoutMS: 1200,
  timeoutMS: 3000,
  maxPoolSize: 4,
};
const localRedis = { host: '127.0.0.1', port: 6379 };
async function serveFindingProcessing() {
  const { execution, digest, storedBytes } = manifest.parse(await file('/fixture/manifest.json'));
  const password = (await readFile('/storage/mongo', 'utf8')).trim();
  const client = new mongo.MongoClient(fpConnection, {
    ...limits,
    authSource,
    auth: { username: 'findings', password },
  });
  await client.connect();
  const db = client.db();
  const checkout = {
    scanId: execution.scanId,
    executionId: execution.artifactId,
    attempt: 1,
    serviceAccount: 'repository-checkout-worker',
    jobUid: randomUUID(),
    podUid: randomUUID(),
    action: 'repository-checkout' as const,
    expiresAt: new Date(Date.now() + 300000).toISOString(),
  };
  // The mounted synthetic archive is seeded with the existing upload pipeline. No worker upload is simulated.
  const seed = createSnapshotStreams({ db }, async (id) =>
    id === checkout.executionId ? checkout : null,
  );
  const seeded = await seed.upload(
    checkout,
    { digest, storedBytes, commitSha: execution.commitSha },
    createReadStream('/fixture/input.tar.gz'),
  );
  assert.equal(seeded.artifactId, execution.artifactId);
  const streams = createSnapshotStreams({ db }, async (id) =>
    sastWorkerAuthority.parse(await readScope(id)),
  );
  const queue = createResultQueue({
    ...localRedis,
    username: 'sast-results',
    password: (await readFile('/storage/redis', 'utf8')).trim(),
  });
  const intake = createSastIntake(
    { db },
    async (worker) => isDeepStrictEqual(worker, await readScope(worker.executionId)),
    queue.publish,
  );
  const verificationKey = createPublicKey(await readFile('/keys/public.pem'));
  const kid = z
    .string()
    .length(43)
    .parse(await file('/keys/kid.json'));
  const verify = createSastWorkerAuthorizer(verificationKey, kid, readScope, (action, worker) =>
    workerPolicy('api', action, worker),
  );
  assert(process.env.POD_IP);
  createSastWorkerApp(
    verify,
    async (action, bound) => {
      await deliverSecurityEvent({
        type: action === 'snapshot:read' ? 'artifact.access' : 'scanner.result-validation',
        action: action === 'snapshot:read' ? 'read-artifact' : 'validate-result',
        decision: 'ALLOW',
        occurredAt: new Date(),
        scanId: bound.scanId,
        executionId: bound.executionId,
      });
    },
    streams,
    intake,
  ).listen(3013, process.env.POD_IP);
}

async function storageAdmin(mode: 'setup' | 'verify') {
  const args: Buffer[] = [];
  for await (const part of process.stdin) if (Buffer.isBuffer(part)) args.push(part);
  const [admin, findings, redisAdmin, apiReader, reportId] = Buffer.concat(args)
    .toString()
    .trim()
    .split('\n');
  if (mode === 'setup') {
    const first = new mongo.MongoClient(fpConnection, limits);
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          await first
            .db('admin')
            .command({ createUser: 'fixture_admin', pwd: admin, roles: ['root'] });
          break;
        } catch (error) {
          if (attempt >= 9 || !(error instanceof mongo.MongoServerSelectionError)) throw error;
          await new Promise((resolve) => setTimeout(resolve, 500));
        }
      }
    } finally {
      await first.close();
    }
  }
  const client = new mongo.MongoClient(fpConnection, {
    ...limits,
    auth: { username: 'fixture_admin', password: admin },
    authSource: 'admin',
  });
  try {
    const db = client.db();
    if (mode === 'setup') {
      await provisionDatabase(db);
      for (const name of ['artifacts.files', 'artifacts.chunks']) await db.createCollection(name);
      await db.collection('artifacts.files').createIndex({ filename: 1, uploadDate: 1 });
      await db.collection('artifacts.chunks').createIndex({ files_id: 1, n: 1 }, { unique: true });
      await db.command({
        createRole: 'sast_storage_fixture',
        roles: [],
        privileges: [
          {
            resource: { db: authSource, collection: 'artifacts' },
            actions: ['find', 'insert', 'update'],
          },
          ...['artifacts.files', 'artifacts.chunks'].map((collection) => ({
            resource: { db: authSource, collection },
            actions: ['find', 'insert', 'remove', 'listIndexes'],
          })),
        ],
      });
      await db.command({
        createUser: 'findings',
        pwd: findings,
        roles: ['sast_storage_fixture', 'vio_finding_processing'],
      });
      await db.command({
        createUser: 'fixture_api_reader',
        pwd: apiReader,
        roles: ['vio_api_scans'],
      });
      return;
    }
    const { execution } = manifest.parse(await file('/fixture/manifest.json'));
    const artifact = await createArtifactRepository({ db }).findById(execution.scanId, reportId);
    assert(
      artifact?.status === 'AVAILABLE' &&
        artifact.executionId === execution.executionId &&
        artifact.validated?.type === 'scanner-report',
    );
    const bucket = new mongo.GridFSBucket(db, { bucketName: 'artifacts', timeoutMS: 3000 });
    const bytes: Buffer[] = [];
    for await (const part of bucket.openDownloadStream(
      new mongo.ObjectId(artifact.validated.storage.fileId),
    )) {
      if (Buffer.isBuffer(part)) bytes.push(part);
    }
    const report = sastReport.parse(JSON.parse(Buffer.concat(bytes).toString('utf8')));
    assert.deepEqual(report.findings.map(({ ruleId }) => ruleId).sort(), [
      'vio-browser-inner-html',
      'vio-python-shell-enabled',
      'vio-python-sql-string-format',
    ]);
    assert.equal(report.scannedFiles, 2);
    const inspector = new Queue('results', {
      prefix: 'vio',
      connection: {
        ...localRedis,
        password: redisAdmin,
        connectTimeout: 2000,
        maxRetriesPerRequest: 0,
      },
    });
    inspector.on('error', () => undefined);
    try {
      assert.deepEqual((await inspector.getJob(reportId))?.data, { artifactId: reportId });
      assert.equal(await inspector.getWaitingCount(), 1);
    } finally {
      await inspector.close();
    }
    console.log('Verified sanitized GridFS report and one reference-only Redis job');
  } finally {
    await client.close();
  }
}

async function processFinding(mode: 'process' | 'replay-revoked') {
  const buffers: Buffer[] = [];
  for await (const part of process.stdin) if (Buffer.isBuffer(part)) buffers.push(part);
  const artifactId = z.uuidv4().parse(Buffer.concat(buffers).toString().trim());
  const password = (await readFile('/storage/mongo', 'utf8')).trim();
  const client = new mongo.MongoClient(fpConnection, {
    ...limits,
    authSource,
    auth: { username: 'findings', password },
  });
  await client.connect();
  const db = client.db();
  try {
    const collect = createSastCollector(
      { db },
      (id) =>
        post(
          'http://vio-sast-dispatcher.vio-platform.svc.cluster.local:3011' +
            RESULT_RECONCILIATION_ROUTE.replace(':executionId', id),
          undefined,
          'vio-worker-execution-reader',
        ),
      async ({ scanId, executionId, decision }) =>
        deliverSecurityEvent({
          type: 'scanner.result-validation',
          action: 'validate-result',
          scanId,
          executionId,
          decision,
          occurredAt: new Date(),
          ...(decision === 'DENY' && { reasonCode: 'OUT_OF_SCOPE' }),
        }),
    );
    if (mode === 'replay-revoked') {
      await assert.rejects(collect({ artifactId }));
      console.log('Verified rejection of a previously consumed result after assignment revocation');
      return;
    }

    let resolve: () => void = () => undefined;
    let reject: (error: unknown) => void = () => undefined;
    const done = new Promise<void>((passed, failed) => {
      resolve = passed;
      reject = failed;
    });
    const consumer = createResultConsumer(
      {
        ...localRedis,
        username: 'sast-consumer',
        password: (await readFile('/storage/redis-consumer', 'utf8')).trim(),
      },
      async (message) => {
        try {
          assert.deepEqual(message, { artifactId });
          assert.deepEqual(await collect(message), {
            outcome: 'partial',
            scannedFiles: 2,
            omittedFiles: 1,
            findingCount: 3,
          });
          resolve();
        } catch (error) {
          reject(error);
          throw error;
        }
      },
    );
    const running = consumer.run().catch(reject);
    const deadline = setTimeout(() => reject(new Error('Fixture collector timed out')), 15000);
    try {
      await done;
    } finally {
      clearTimeout(deadline);
      await consumer.close();
      await running;
    }
    assert.equal((await collect({ artifactId })).findingCount, 3);
    const { execution } = manifest.parse(await file('/fixture/manifest.json'));
    const api = await mongoose
      .createConnection(fpConnection, {
        ...limits,
        authSource,
        user: 'fixture_api_reader',
        pass: (await readFile('/storage/api-reader', 'utf8')).trim(),
      })
      .asPromise();
    try {
      const page = await createPublicFindings(api).list({ page: 1, limit: 2 }, execution.scanId);
      assert.equal(page.data.length, 2);
      assert(page.hasNextPage);
      const rest = await createPublicFindings(api).list({ page: 2, limit: 2 }, execution.scanId);
      assert.equal(rest.data.length, 1);
      assert(!rest.hasNextPage);
      for (const row of [...page.data, ...rest.data]) {
        assert.equal(row.scanId, execution.scanId);
        assert.equal(row.commitSha, execution.commitSha);
        assert(!JSON.stringify(row).includes(artifactId));
      }
      console.log(
        'Verified Redis consumer, three durable findings, partial coverage and restricted API pagination after Job exit',
      );
    } finally {
      await api.destroy();
    }
  } finally {
    await client.close();
  }
}

async function main() {
  const mode = process.argv[2];
  switch (mode) {
    case 'gateway':
      return serveGateway();
    case 'dispatcher':
      return serveDispatcher();
    case 'issuer':
      return serveIssuer();
    case 'finding':
      return serveFindingProcessing();
    case 'setup':
    case 'verify':
      return storageAdmin(mode);
    case 'process':
    case 'replay-revoked':
      return processFinding(mode);
    case 'revoke':
      return writeFile('/tmp/revoked', '');
    default:
      throw new Error('Unknown connected fixture mode');
  }
}
void main().catch(() => {
  console.error('Connected SAST fixture dependency failed');
  process.exitCode = 1;
});
