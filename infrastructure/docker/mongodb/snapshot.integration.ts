import { execFileSync } from 'node:child_process';
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable, Writable } from 'node:stream';
import { isDeepStrictEqual } from 'node:util';
import { gzipSync } from 'node:zlib';
import { createResultQueue } from '@vio/queue';
import { Queue } from 'bullmq';
import { writeSnapshotArchive } from '@vio/repository-utils';
import {
  ASSIGNED_SCAN_WORKLOAD,
  type ActiveWorkerExecution,
  type ExecutionAuthorization,
  type SastWorkerAuthority,
  WORKER_TOKEN_AUDIENCE,
  type WorkerTokenAction,
} from '@vio/shared-types';
import dotenv from 'dotenv';
import mongoose, { type Connection } from 'mongoose';
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import { createScanRepository } from '../../../apps/api/src/scans/scan-repository';
import { buildScanScope } from '../../../apps/api/src/scans/scan-policy';
import { createFindingRepository as createPublicFindings } from '../../../apps/api/src/findings/finding-repository';
import { createFindingRepository } from '../../../apps/finding-processing/src/persistence/finding-repository';
import { createResultRecovery } from '../../../apps/finding-processing/src/persistence/result-recovery';
import { createSastCollector } from '../../../apps/finding-processing/src/persistence/sast-collector';
import { createSnapshotStreams } from '../../../apps/finding-processing/src/persistence/snapshot-streams';
import { createArtifactRepository } from '../../../apps/finding-processing/src/persistence/artifact-repository';
import { createSastIntake } from '../../../apps/finding-processing/src/persistence/sast-intake';
import { createSastWorkerApp } from '../../../apps/finding-processing/src/sast-worker-app';
import { createSastWorkerAuthorizer } from '../../../apps/finding-processing/src/sast-worker-auth';
import { createSastIssuer } from '../../../apps/workload-identity-issuer/src/issue-sast';
import { createSastIssuerApp } from '../../../apps/workload-identity-issuer/src/sast-issuer-app';
import { runAuthorizedSast } from '../../../workers/sast/protected-worker';
import { loadSigningKeys } from '../../../apps/workload-identity-issuer/src/signing-keys';
import { SAST_RULESET, SAST_VERSION } from '@vio/scanner-sdk';

import { checkoutFixture } from '../../../workers/repository-checkout/fixture-checkout';

const dbName = `vio_snapshot_test_${randomBytes(8).toString('hex')}`;
const uri = `mongodb://127.0.0.1:27017/${dbName}`;
const all: Connection[] = [];
let admin: Connection | undefined;
let owner: Connection;
let gateway: Connection;
let scans: ReturnType<typeof createScanRepository>;
const active = new Map<string, ActiveWorkerExecution>();
let streams: ReturnType<typeof createSnapshotStreams>;
const createdUsers: string[] = [];

async function connect(user: string, pass: string, authSource: string) {
  const connection = mongoose.createConnection(uri, {
    user,
    pass,
    authSource,
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
    socketTimeoutMS: 5000,
    autoCreate: false,
    autoIndex: false,
  });
  all.push(connection);
  return connection.asPromise();
}

interface Privilege {
  resource: { db: string; collection: string };
  actions: string[];
}

beforeAll(async () => {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  admin = await connect(env.MONGO_INITDB_ROOT_USERNAME, env.MONGO_INITDB_ROOT_PASSWORD, 'admin');
  const db = admin.getClient().db();
  // These privileges and indexes are intentionally provisioned only in the disposable database.
  // @ts-expect-error The existing administrative ES module has no declarations.
  const { provisionDatabase } = await import('./database-provisioning.mjs');
  await provisionDatabase(db);
  await db.createCollection('artifacts.files');
  await db.createCollection('artifacts.chunks');
  await db.collection('artifacts.files').createIndex({ filename: 1, uploadDate: 1 });
  await db.collection('artifacts.chunks').createIndex({ files_id: 1, n: 1 }, { unique: true });
  const privileges: Privilege[] = ['artifacts.files', 'artifacts.chunks'].map((collection) => ({
    resource: { db: dbName, collection },
    actions: ['find', 'insert', 'remove', 'listIndexes'],
  }));
  await db.command({
    createRole: 'snapshot_binary_fixture',
    privileges,
    roles: [],
  });
  async function identity(user: string, roles: string[]) {
    const password = randomBytes(32).toString('hex');
    await db.command({
      createUser: user,
      pwd: password,
      roles: roles.map((role) => ({ role, db: dbName })),
    });
    createdUsers.push(user);
    return connect(user, password, dbName);
  }
  owner = await identity('snapshot_owner', ['vio_finding_processing', 'snapshot_binary_fixture']);
  gateway = await identity('snapshot_gateway', ['vio_api_scans']);
  scans = createScanRepository(gateway);
  streams = createSnapshotStreams(owner, async (id) => active.get(id) ?? null);
}, 30000);

afterAll(async () => {
  try {
    if (admin) {
      const db = admin.getClient().db();
      for (const user of createdUsers) await db.command({ dropUser: user });
      await db.command({ dropAllRolesFromDatabase: 1 });
      await db.dropDatabase();
    }
  } finally {
    await Promise.all(all.map((connection) => connection.destroy()));
  }
});

function output() {
  const chunks: Buffer[] = [];
  return {
    stream: new Writable({
      write(chunk: Buffer, _, done) {
        chunks.push(chunk);
        done();
      },
    }),
    bytes: () => Buffer.concat(chunks),
  };
}

async function makeArchive() {
  const sink = output();
  async function* entries() {
    yield { path: 'source.bin', content: randomBytes(200_000) };
  }
  const { digest, storedBytes } = await writeSnapshotArchive(entries(), sink.stream);
  return { bytes: sink.bytes(), manifest: { digest, storedBytes, commitSha: 'a'.repeat(40) } };
}

async function archiveFromGit(repositoryUrl: string) {
  const root = await mkdtemp(join(tmpdir(), 'vio-snapshot-integration-'));
  try {
    const source = join(root, 'source');
    const owner = join(root, 'fixture-owner');
    await mkdir(source);
    await mkdir(owner);
    const git = (...args: string[]) =>
      execFileSync('/usr/bin/git', args, {
        cwd: source,
        env: {
          PATH: '/usr/bin:/bin',
          HOME: root,
          GIT_CONFIG_NOSYSTEM: '1',
          GIT_CONFIG_GLOBAL: '/dev/null',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      })
        .toString()
        .trim();
    git('init', '--initial-branch=fixture-default');
    await writeFile(join(source, 'tracked.txt'), 'track this content\n');
    git('add', 'tracked.txt');
    git(
      '-c',
      'user.name=Fixture',
      '-c',
      'user.email=fixture@example.invalid',
      'commit',
      '-m',
      'fixture',
    );
    git('clone', '--bare', '--', source, join(owner, 'fixture.git'));
    const sink = output();
    const { commitSha, digest, storedBytes } = await checkoutFixture(
      repositoryUrl,
      root,
      sink.stream,
    );
    expect(commitSha).toBe(git('rev-parse', 'HEAD'));
    return { bytes: sink.bytes(), manifest: { commitSha, digest, storedBytes } };
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

async function setupScan() {
  const scanId = randomUUID();
  const assignmentId = randomUUID();
  const scope = buildScanScope({ repositoryUrl: 'https://github.com/fixture-owner/fixture' });
  await scans.insert(scanId, scope);
  await scans.transition(scanId, { expected: 'ACCEPTED', next: 'INITIALIZING' });
  await scans.establishAssignment(scanId, {
    assignmentId,
    credentialHash: randomBytes(32).toString('hex'),
    lifetimeSeconds: 300,
  });
  function checkout() {
    const executionId = randomUUID();
    const expiresAt = new Date(Date.now() + 240_000);
    const worker: ActiveWorkerExecution = {
      executionId,
      scanId,
      action: 'repository-checkout',
      attempt: 1,
      serviceAccount: 'repository-checkout-worker',
      jobUid: randomUUID(),
      podUid: randomUUID(),
      expiresAt: expiresAt.toISOString(),
    };
    const grant: ExecutionAuthorization = {
      executionId,
      scanId,
      action: 'repository-checkout',
      workerType: 'repository-checkout',
      repository: scope.repository,
      requestingWorkload: ASSIGNED_SCAN_WORKLOAD,
      authorizedAt: new Date(),
      expiresAt,
      idempotencyKey: randomUUID(),
      approval: { assignmentId, requestHash: 'e'.repeat(64), decisionRequestId: randomUUID() },
    };
    active.set(executionId, worker);
    return { worker, grant };
  }
  return { scanId, assignmentId, checkout };
}

it('streams one immutable upload per execution and conditionally binds exactly one competing artifact', async () => {
  const fixture = await setupScan();
  const { worker, grant } = fixture.checkout();
  const second = fixture.checkout();
  const { bytes, manifest } = await archiveFromGit(grant.repository.canonicalUrl);
  const race = await Promise.allSettled(
    Array.from({ length: 4 }, () => streams.upload(worker, manifest, Readable.from(bytes))),
  );
  const uploaded = race.find((item) => item.status === 'fulfilled');
  expect(uploaded?.value).toEqual({
    artifactId: worker.executionId,
    commitSha: manifest.commitSha,
  });
  for (const item of race) {
    if (item.status === 'rejected')
      expect(item.reason).toMatchObject({ code: 'SNAPSHOT_UPLOAD_CONFLICT' });
    else expect(item.value).toEqual(uploaded?.value);
  }
  await expect(streams.upload(worker, manifest, Readable.from([]))).resolves.toEqual(
    uploaded?.value,
  );
  await expect(
    streams.upload(worker, { ...manifest, commitSha: 'b'.repeat(40) }, Readable.from(bytes)),
  ).rejects.toMatchObject({ code: 'SNAPSHOT_UPLOAD_CONFLICT' });
  const db = owner.getClient().db();
  expect(
    await db.collection('artifacts.files').countDocuments({ filename: worker.executionId }),
  ).toBe(1);

  const firstArtifact = await streams.readBindingArtifact(worker);
  const secondManifest = { ...manifest, commitSha: 'b'.repeat(40) };
  await streams.upload(second.worker, secondManifest, Readable.from(bytes));
  const secondArtifact = await streams.readBindingArtifact(second.worker);
  const attempts = await Promise.allSettled([
    scans.bindVerifiedCheckoutSnapshot(firstArtifact, grant, worker),
    scans.bindVerifiedCheckoutSnapshot(secondArtifact, second.grant, second.worker),
  ]);
  expect(attempts.filter((item) => item.status === 'fulfilled')).toHaveLength(1);
  expect(attempts.filter((item) => item.status === 'rejected')).toHaveLength(1);
  const current = await scans.findById(fixture.scanId);
  const firstWins = attempts[0].status === 'fulfilled';
  const winner = firstWins ? { worker, grant } : second;
  const selected = firstWins ? firstArtifact : secondArtifact;
  await expect(
    scans.bindVerifiedCheckoutSnapshot(selected, winner.grant, winner.worker),
  ).resolves.toEqual(current.snapshot);
  expect((await scans.findById(fixture.scanId)).updatedAt).toEqual(current.updatedAt);

  const scanner: ActiveWorkerExecution = {
    ...winner.worker,
    executionId: randomUUID(),
    action: 'sast',
    serviceAccount: 'sast-worker',
    snapshot: current.snapshot,
  };
  active.set(scanner.executionId, scanner);
  const destination = output();
  await expect(streams.download(scanner, selected.artifactId, destination.stream)).resolves.toEqual(
    {
      ...manifest,
      commitSha: selected.commitSha,
    },
  );
  expect(destination.bytes()).toEqual(bytes);
  const foreign = { ...scanner, scanId: randomUUID() };
  active.set(foreign.executionId, foreign);
  await expect(
    streams.download(foreign, selected.artifactId, output().stream),
  ).rejects.toMatchObject({ code: 'SNAPSHOT_ACCESS_DENIED' });
  active.delete(scanner.executionId);
  await expect(
    streams.download(scanner, selected.artifactId, output().stream),
  ).rejects.toMatchObject({ code: 'SNAPSHOT_ACCESS_DENIED' });
  await expect(
    streams.download(winner.worker, selected.artifactId, output().stream),
  ).rejects.toMatchObject({ code: 'SNAPSHOT_ACCESS_DENIED' });
  await expect(
    gateway.getClient().db().collection('artifacts.chunks').findOne({}),
  ).rejects.toMatchObject({ code: 13 });
  await expect(
    db
      .collection<{ _id: string }>('scans')
      .updateOne({ _id: fixture.scanId }, { $set: { updatedAt: new Date() } }),
  ).rejects.toMatchObject({ code: 13 });
  active.delete(worker.executionId);
  active.delete(second.worker.executionId);
}, 30000);

it('cleans up failed streams and rejects upload after execution revocation', async () => {
  const { bytes, manifest } = await makeArchive();
  const fixture = await setupScan();
  const artifacts = createArtifactRepository(owner);
  const db = owner.getClient().db();
  for (const mode of ['interrupted', 'digest', 'revoked', 'invalid-archive'] as const) {
    const { worker } = fixture.checkout();
    const filesBefore = await db.collection('artifacts.files').countDocuments();
    const chunksBefore = await db.collection('artifacts.chunks').countDocuments();
    const invalidBytes = gzipSync(Buffer.from('fixture bytes outside the snapshot format'));
    const source =
      mode === 'invalid-archive'
        ? Readable.from(invalidBytes)
        : Readable.from(
            (async function* () {
              yield bytes.subarray(0, 128 * 1024);
              if (mode === 'interrupted') throw new Error('synthetic source interrupted');
              if (mode === 'revoked') active.delete(worker.executionId);
              yield bytes.subarray(128 * 1024);
            })(),
          );
    await expect(
      streams.upload(
        worker,
        mode === 'digest'
          ? { ...manifest, digest: '0'.repeat(64) }
          : mode === 'invalid-archive'
            ? {
                ...manifest,
                digest: createHash('sha256').update(invalidBytes).digest('hex'),
                storedBytes: invalidBytes.length,
              }
            : manifest,
        source,
      ),
    ).rejects.toMatchObject({
      code:
        mode === 'digest'
          ? 'INTEGRITY_MISMATCH'
          : mode === 'invalid-archive'
            ? 'INVALID_CONTENT'
            : 'UPLOAD_INTERRUPTED',
    });
    expect(await db.collection('artifacts.files').countDocuments()).toBe(filesBefore);
    expect(await db.collection('artifacts.chunks').countDocuments()).toBe(chunksBefore);
    expect(await artifacts.findById(worker.scanId, worker.executionId)).toMatchObject({
      status: 'DELETED',
      deletedAt: expect.any(Date),
    });
    active.delete(worker.executionId);
  }
}, 30000);

it('denies wrong worker bindings and refuses scan binding after assignment revocation', async () => {
  const fixture = await setupScan();
  const { worker, grant } = fixture.checkout();
  const { bytes, manifest } = await makeArchive();
  for (const untrusted of [
    { ...worker, podUid: randomUUID() },
    { ...worker, jobUid: randomUUID() },
    { ...worker, attempt: 2 },
    { ...worker, scanId: randomUUID() },
  ]) {
    await expect(streams.upload(untrusted, manifest, Readable.from(bytes))).rejects.toMatchObject({
      code: 'SNAPSHOT_ACCESS_DENIED',
    });
  }
  expect(
    await createArtifactRepository(owner).findById(worker.scanId, worker.executionId),
  ).toBeNull();
  await streams.upload(worker, manifest, Readable.from(bytes));
  const artifact = await streams.readBindingArtifact(worker);
  await scans.revokeAssignment(fixture.scanId, fixture.assignmentId);
  await expect(scans.bindVerifiedCheckoutSnapshot(artifact, grant, worker)).rejects.toMatchObject({
    code: 'SCAN_SNAPSHOT_CONFLICT',
  });
  expect((await scans.findById(fixture.scanId)).snapshot).toBeUndefined();
  active.delete(worker.executionId);
}, 30000);

it('rejects corrupted GridFS bytes even when the authorized artifact metadata is intact', async () => {
  const fixture = await setupScan();
  const { worker } = fixture.checkout();
  const { manifest, bytes } = await makeArchive();
  const { artifactId } = await streams.upload(worker, manifest, Readable.from(bytes));
  const scanner: ActiveWorkerExecution = {
    ...worker,
    executionId: randomUUID(),
    action: 'sast',
    serviceAccount: 'sast-worker',
    snapshot: { artifactId, commitSha: manifest.commitSha },
  };
  active.set(scanner.executionId, scanner);
  const db = admin?.getClient().db();
  if (!db) throw new Error('Isolated test administrative connection is missing');
  const file = await db.collection('artifacts.files').findOne({ filename: artifactId });
  if (!file) throw new Error('Isolated test artifact was not stored');
  await db
    .collection('artifacts.chunks')
    .updateOne({ files_id: file._id, n: 0 }, { $set: { data: Buffer.alloc(64 * 1024, 27) } });
  await expect(streams.download(scanner, artifactId, output().stream)).rejects.toMatchObject({
    code: 'INTEGRITY_MISMATCH',
  });
  active.delete(worker.executionId);
  active.delete(scanner.executionId);
}, 30000);

function sastPolicy(
  category: 'api' | 'credential_issuance',
  action: WorkerTokenAction,
  execution: SastWorkerAuthority,
) {
  // The default integration suite needs only MongoDB. The explicit OPA run exercises the pinned
  // policy engine offline with the actual claims from this integration test.
  if (process.env.VIO_SAST_TEST_OPA !== '1') return true;
  const image =
    'docker.io/openpolicyagent/opa:1.23.3-static@sha256:897ef5d4b6620fdefbf24cc2bcb82d1fddc66d0f89235f4ca723710b722323a2';
  const response = execFileSync(
    'docker',
    [
      'run',
      '--rm',
      '--interactive',
      '--network=none',
      '-v',
      `${process.cwd()}/infrastructure/opa/policies:/policy:ro`,
      image,
      'eval',
      '--stdin-input',
      '--format=raw',
      '-d',
      '/policy',
      `data.vio.${category}.decision.allow`,
    ],
    {
      input: JSON.stringify({
        category,
        context: { action, execution, audience: WORKER_TOKEN_AUDIENCE },
      }),
      encoding: 'utf8',
      timeout: 5000,
    },
  );
  return response.trim() === 'true';
}

it('checks worker credentials independently and persists an idempotent scoped SAST report in real GridFS', async () => {
  const checkout: ActiveWorkerExecution = {
    scanId: randomUUID(),
    executionId: randomUUID(),
    attempt: 1,
    action: 'repository-checkout',
    serviceAccount: 'repository-checkout-worker',
    jobUid: randomUUID(),
    podUid: randomUUID(),
    expiresAt: new Date(Date.now() + 120000).toISOString(),
  };
  active.set(checkout.executionId, checkout);
  const { bytes, manifest } = await makeArchive();
  const snapshot = await streams.upload(checkout, manifest, Readable.from([bytes]));
  const worker: SastWorkerAuthority = {
    ...checkout,
    executionId: randomUUID(),
    action: 'sast',
    serviceAccount: 'sast-worker',
    jobUid: randomUUID(),
    podUid: randomUUID(),
    snapshot,
    assignmentId: randomUUID(),
  };
  active.set(worker.executionId, worker);
  const directory = await mkdtemp(join(tmpdir(), 'vio-sast-keys-'));
  const redis = process.env.VIO_SAST_RESULTS_REDIS_PORT
    ? {
        host: '127.0.0.1',
        port: Number(process.env.VIO_SAST_RESULTS_REDIS_PORT),
      }
    : undefined;
  const queue =
    redis &&
    createResultQueue({
      ...redis,
      username: 'sast-results',
      password: process.env.VIO_SAST_RESULTS_REDIS_PASSWORD ?? '',
    });
  const inspector =
    redis &&
    new Queue('results', {
      prefix: 'vio',
      connection: {
        ...redis,
        username: 'default',
        password: process.env.VIO_SAST_RESULTS_REDIS_ADMIN ?? '',
        connectTimeout: 2000,
        commandTimeout: 2000,
        maxRetriesPerRequest: 0,
      },
    });
  inspector?.on('error', () => undefined);
  try {
    const filename = join(directory, 'issuer.pem');
    const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    await writeFile(filename, key.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    const keys = await loadSigningKeys({
      JWT_ALGORITHM: 'RS256',
      JWT_SIGNING_KEY_FILE: filename,
      JWT_VERIFICATION_KEY_FILES: [],
    });
    const lookup = async (id: string) => active.get(id) ?? null;
    const auditIssuance = vi.fn(async () => undefined);
    const review = vi.fn(async () => ({
      apiVersion: 'authentication.k8s.io/v1',
      kind: 'TokenReview',
      status: {
        authenticated: true,
        audiences: ['vio-workload-identity-issuer'],
        user: {
          username: 'system:serviceaccount:vio-workers:sast-worker',
          uid: randomUUID(),
          groups: [
            'system:authenticated',
            'system:serviceaccounts',
            'system:serviceaccounts:vio-workers',
          ],
          extra: { 'authentication.kubernetes.io/pod-uid': [worker.podUid] },
        },
      },
    }));
    const issue = createSastIssuer(
      keys,
      lookup,
      async ({ audience, action, execution }) =>
        audience === WORKER_TOKEN_AUDIENCE && sastPolicy('credential_issuance', action, execution),
      auditIssuance,
      review,
    );
    const request = {
      scanId: worker.scanId,
      executionId: worker.executionId,
      attempt: worker.attempt,
      jobUid: worker.jobUid,
    };
    expect(
      await issue('fixture.bound.token', {
        ...request,
        action: 'snapshot:read',
        audience: 'wrong',
      }),
    ).toBeNull();
    expect(
      await issue('fixture.bound.token', {
        ...request,
        jobUid: randomUUID(),
        action: 'snapshot:read',
      }),
    ).toBeNull();
    auditIssuance.mockRejectedValueOnce(new Error('Fixture audit unavailable'));
    expect(await issue('fixture.bound.token', { ...request, action: 'snapshot:read' })).toBeNull();
    auditIssuance.mockClear();
    const fetchToken = await issue('fixture.bound.token', { ...request, action: 'snapshot:read' });
    const submitToken = await issue('fixture.bound.token', { ...request, action: 'result:submit' });
    expect(fetchToken).toBeTruthy();
    expect(submitToken).toBeTruthy();
    expect(auditIssuance).toHaveBeenCalledTimes(2);
    const verifier = createSastWorkerAuthorizer(
      createPublicKey(keys.activeKey),
      keys.active.kid,
      lookup,
      async (action, execution) => sastPolicy('api', action, execution),
    );
    const publish = vi.fn<(artifactId: string) => Promise<void>>(async (artifactId) =>
      queue?.publish(artifactId),
    );
    const intake = createSastIntake(
      owner,
      async (execution) => isDeepStrictEqual(await lookup(execution.executionId), execution),
      publish,
    );
    const audit = vi.fn(async () => undefined);
    const app = createSastWorkerApp(verifier, audit, streams, intake);
    const listener = app.listen(0, '127.0.0.1');
    const issuerListener = createSastIssuerApp(issue).listen(0, '127.0.0.1');
    try {
      await Promise.all(
        [listener, issuerListener].map(
          (server) => new Promise<void>((resolve) => server.once('listening', resolve)),
        ),
      );
      const address = listener.address();
      if (!address || typeof address !== 'object') throw new Error('Test listener unavailable');
      const url = `http://127.0.0.1:${address.port}`;
      const download = async (id: string, token: string | null) =>
        fetch(`${url}/internal/v1/snapshots/${id}/content`, {
          headers: { authorization: `Bearer ${token}` },
        });
      const got = await download(snapshot.artifactId, fetchToken);
      expect(got.status).toBe(200);
      expect(got.headers.get('x-vio-sha256')).toBe(manifest.digest);
      expect(Buffer.from(await got.arrayBuffer())).toEqual(bytes);
      expect((await download(snapshot.artifactId, submitToken)).status).toBe(403);
      expect((await download(randomUUID(), fetchToken)).status).toBe(403);
      const report = {
        schemaVersion: 1,
        tool: 'semgrep',
        toolVersion: SAST_VERSION,
        ruleset: SAST_RULESET,
        executionId: worker.executionId,
        scanId: worker.scanId,
        attempt: worker.attempt,
        ...snapshot,
        startedAt: new Date().toISOString(),
        finishedAt: new Date().toISOString(),
        outcome: 'scanned',
        scannedFiles: 1,
        omittedFiles: 0,
        findings: [],
      };
      const submit = async (value: unknown, token = submitToken) =>
        fetch(`${url}/internal/v1/results`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify(value),
        });
      expect((await submit(report, fetchToken)).status).toBe(403);
      expect((await submit({ ...report, scanId: randomUUID() })).status).toBe(403);
      expect((await submit({ ...report, raw: 'Synthetic source never stored' })).status).toBe(400);
      expect(publish).not.toHaveBeenCalled();
      publish.mockRejectedValueOnce(new Error('Fixture queue unavailable'));
      expect((await submit(report)).status).toBe(503);
      const result = await submit(report);
      expect(result.status).toBe(202);
      const body: unknown = await result.json();
      expect(body).toEqual({ artifactId: expect.any(String) });
      expect(publish.mock.calls[0]).toEqual(publish.mock.calls[1]);
      const [artifactId] = publish.mock.calls[0];
      const stored = await createArtifactRepository(owner).findById(worker.scanId, artifactId);
      expect(stored).toMatchObject({
        type: 'scanner-report',
        status: 'AVAILABLE',
        executionId: worker.executionId,
      });
      expect((await submit({ ...report, omittedFiles: 1 })).status).toBe(409);
      if (inspector) {
        expect((await inspector.getJob(artifactId))?.data).toEqual({ artifactId });
        expect((await submit(report)).status).toBe(202);
        expect(await inspector.getWaitingCount()).toBe(1);
      }
      const secondWorker = { ...worker, executionId: randomUUID() };
      active.set(secondWorker.executionId, secondWorker);
      const issuerAddress = issuerListener.address();
      if (!issuerAddress || typeof issuerAddress !== 'object')
        throw new Error('Test issuer unavailable');
      const transport: typeof fetch = (target, options) => {
        // Map only the two approved names to this test's loopback private listeners.
        const remote = new URL(String(target));
        if (remote.hostname === 'vio-sast-issuer.vio-platform.svc.cluster.local')
          return fetch(`http://127.0.0.1:${issuerAddress.port}${remote.pathname}`, options);
        if (remote.hostname === 'vio-sast-results.vio-platform.svc.cluster.local')
          return fetch(`${url}${remote.pathname}`, options);
        throw new Error('Unexpected test destination');
      };
      const completed = await runAuthorizedSast(
        {
          ...request,
          executionId: secondWorker.executionId,
          ...snapshot,
        },
        async () => 'fixture.bound.token',
        directory,
        transport,
      );
      expect(
        await createArtifactRepository(owner).findById(worker.scanId, completed.artifactId),
      ).toMatchObject({
        executionId: secondWorker.executionId,
        status: 'AVAILABLE',
        type: 'scanner-report',
      });
      active.delete(secondWorker.executionId);
      active.delete(worker.executionId);
      expect((await submit(report)).status).toBe(403);
      expect((await download(snapshot.artifactId, fetchToken)).status).toBe(403);
    } finally {
      await Promise.all(
        [listener, issuerListener].map((server) => {
          server.closeAllConnections();
          return new Promise<void>((resolve) => server.close(() => resolve()));
        }),
      );
    }
  } finally {
    await Promise.all([queue?.close(), inspector?.close()]);
    await rm(directory, { recursive: true, force: true });
  }
}, 20000);

it('reconciles terminal attempts, keeps exact-source provenance across retries and retains coverage after cleanup', async () => {
  const checkout: ActiveWorkerExecution = {
    scanId: randomUUID(),
    executionId: randomUUID(),
    attempt: 1,
    action: 'repository-checkout',
    serviceAccount: 'repository-checkout-worker',
    jobUid: randomUUID(),
    podUid: randomUUID(),
    expiresAt: new Date(Date.now() + 120_000).toISOString(),
  };
  active.set(checkout.executionId, checkout);
  const sink = output();
  async function* entries() {
    yield { path: 'app.py', content: Buffer.from('# synthetic input\n# second line\n') };
  }
  const manifest = await writeSnapshotArchive(entries(), sink.stream);
  const snapshot = await streams.upload(
    checkout,
    { digest: manifest.digest, storedBytes: manifest.storedBytes, commitSha: 'b'.repeat(40) },
    Readable.from([sink.bytes()]),
  );
  const publish = vi.fn<(id: string) => Promise<void>>().mockResolvedValue(undefined);
  const intake = createSastIntake(
    owner,
    async (worker) => isDeepStrictEqual(active.get(worker.executionId), worker),
    publish,
  );
  const authority = new Map<string, unknown>();
  const audit = vi.fn<(event: unknown) => Promise<void>>().mockResolvedValue(undefined);
  const collector = createSastCollector(owner, async (id) => authority.get(id), audit);
  async function submit(
    findings: { ruleId: string; path: string; startLine: number; endLine: number }[],
    outcome = 'scanned',
  ) {
    const worker: SastWorkerAuthority = {
      ...checkout,
      executionId: randomUUID(),
      jobUid: randomUUID(),
      podUid: randomUUID(),
      action: 'sast',
      serviceAccount: 'sast-worker',
      snapshot,
      assignmentId: randomUUID(),
    };
    active.set(worker.executionId, worker);
    const startedAt = new Date().toISOString();
    const report = {
      schemaVersion: 1,
      tool: 'semgrep',
      toolVersion: SAST_VERSION,
      ruleset: SAST_RULESET,
      executionId: worker.executionId,
      scanId: worker.scanId,
      attempt: worker.attempt,
      ...snapshot,
      startedAt,
      finishedAt: new Date().toISOString(),
      outcome,
      scannedFiles: 1,
      omittedFiles: 0,
      findings,
    };
    const artifactId = await intake(worker, report);
    const terminal = {
      ...worker,
      startedAt,
      completedAt: new Date().toISOString(),
      status: 'COMPLETED',
    };
    authority.set(worker.executionId, terminal);
    return { artifactId, worker, terminal };
  }
  const match = { ruleId: 'vio-python-shell-enabled', path: 'app.py', startLine: 1, endLine: 1 };
  const first = await submit([match]);
  const running = { ...first.worker, startedAt: first.terminal.startedAt, status: 'RUNNING' };
  authority.set(first.worker.executionId, running);
  await expect(collector({ artifactId: first.artifactId })).rejects.toMatchObject({
    code: 'unavailable',
  });
  const recovery = createResultRecovery(owner, publish);
  await expect(recovery.republish(first.worker.scanId, first.artifactId)).resolves.toBe(true);
  authority.set(first.worker.executionId, { ...first.terminal, scanId: randomUUID() });
  await expect(collector({ artifactId: first.artifactId })).rejects.toMatchObject({
    code: 'denied',
  });
  authority.set(first.worker.executionId, first.terminal);
  audit.mockRejectedValueOnce(new Error('Audit unavailable'));
  await expect(collector({ artifactId: first.artifactId })).rejects.toThrow();
  expect(await createFindingRepository(owner).listFindings(checkout.scanId)).toEqual([]);
  const duplicateSource = await submit([match, { ...match, startLine: 2, endLine: 2 }]);
  const [one, two] = await Promise.all([
    collector({ artifactId: first.artifactId }),
    collector({ artifactId: duplicateSource.artifactId }),
  ]);
  expect(one).toMatchObject({ outcome: 'processed', findingCount: 1 });
  expect(two).toMatchObject({ outcome: 'processed', findingCount: 2 });
  expect(await collector({ artifactId: first.artifactId })).toEqual(one);
  const records = await createFindingRepository(owner).listFindings(checkout.scanId);
  expect(records).toHaveLength(2);
  expect(records.find((row) => row.evidence.length === 2)?.evidence).toEqual(
    expect.arrayContaining(
      [first.artifactId, duplicateSource.artifactId].map((artifactId) => ({
        kind: 'artifact',
        artifactId,
      })),
    ),
  );
  expect(records[0].risk).toMatchObject({
    priority: 'high',
    evaluationVersion: 'severity-ordinal-v1',
  });
  const clean = await submit([]);
  expect(await collector({ artifactId: clean.artifactId })).toMatchObject({
    outcome: 'processed',
    findingCount: 0,
  });
  const partial = await submit([], 'partial');
  expect(await collector({ artifactId: partial.artifactId })).toMatchObject({
    outcome: 'partial',
    findingCount: 0,
  });
  const invalid = await submit([{ ...match, startLine: 3, endLine: 3 }]);
  await expect(collector({ artifactId: invalid.artifactId })).rejects.toMatchObject({
    code: 'denied',
  });
  await expect(collector({ artifactId: invalid.artifactId, raw: 'forbidden' })).rejects.toThrow();

  const artifact = await createArtifactRepository(owner).findById(
    checkout.scanId,
    first.artifactId,
  );
  if (!artifact?.validatedAt || !artifact.validated) throw new Error('Fixture artifact missing');
  // Advance only this fixture's retention clock by updating server-controlled test metadata.
  await owner.db
    ?.collection<{ _id: string; expiresAt: Date }>('artifacts')
    .updateOne(
      { _id: { $eq: first.artifactId } },
      { $set: { expiresAt: new Date(+artifact.validatedAt + 1) } },
    );
  await new Promise((resolve) => setTimeout(resolve, 4));
  expect(await recovery.clean(checkout.scanId, first.artifactId)).toBe(true);
  expect(
    await createArtifactRepository(owner).findById(checkout.scanId, first.artifactId),
  ).toMatchObject({ status: 'DELETED', summary: one });
  expect(await collector({ artifactId: first.artifactId })).toEqual(one);
  const api = createPublicFindings(gateway);
  const page = await api.list({ page: 1, limit: 1 }, checkout.scanId);
  expect(page).toMatchObject({
    hasNextPage: true,
    data: [{ scanId: checkout.scanId, severity: 'high' }],
  });
  expect(JSON.stringify(page)).not.toContain(first.artifactId);
  expect((await api.list({ page: 1, limit: 1 }, randomUUID())).data).toEqual([]);
}, 15_000);
