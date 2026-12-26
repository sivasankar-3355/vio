import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable, Writable } from 'node:stream';
import { gzipSync } from 'node:zlib';
import { writeSnapshotArchive } from '@vio/repository-utils';
import {
  ASSIGNED_SCAN_WORKLOAD,
  type ActiveWorkerExecution,
  type ExecutionAuthorization,
} from '@vio/shared-types';
import dotenv from 'dotenv';
import mongoose, { type Connection } from 'mongoose';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { createScanRepository } from '../../../apps/api/src/scans/scan-repository';
import { buildScanScope } from '../../../apps/api/src/scans/scan-policy';
import { createSnapshotStreams } from '../../../apps/finding-processing/src/persistence/snapshot-streams';
import { createArtifactRepository } from '../../../apps/finding-processing/src/persistence/artifact-repository';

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
