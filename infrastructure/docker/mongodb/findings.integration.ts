import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import dotenv from 'dotenv';
import mongoose, { type Connection } from 'mongoose';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { createArtifactRepository } from '../../../apps/finding-processing/src/persistence/artifact-repository';
import { artifactFixtures } from '../../../apps/finding-processing/test/artifact-fixtures';
import { createFindingRepository } from '../../../apps/finding-processing/src/persistence/finding-repository';
import {
  findingFixture,
  recommendationFixture,
} from '../../../apps/finding-processing/test/fixtures';

const scanId = randomUUID();
const otherScanId = randomUUID();
const fixture = findingFixture(scanId, randomUUID());
const testUser = `test_findings_${scanId}`;
const role = 'vio_finding_processing';
const endpoint = 'mongodb://127.0.0.1:27017/vio';
const timeouts = { serverSelectionTimeoutMS: 5000, connectTimeoutMS: 5000, socketTimeoutMS: 5000 };
type FixtureDocument = {
  _id: string;
  scanId?: string;
  fingerprint?: string;
  [field: string]: unknown;
};
const connections: Connection[] = [];
let admin: Connection | undefined;
let processor: Connection;
let userCreated = false;

async function connect(user: string, pass: string, authSource: string): Promise<Connection> {
  const connection = mongoose.createConnection(endpoint, { ...timeouts, user, pass, authSource });
  connections.push(connection);
  return connection.asPromise();
}

beforeAll(async () => {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  const { MONGO_INITDB_ROOT_USERNAME: username, MONGO_INITDB_ROOT_PASSWORD: password } = env;
  if (!username || !password)
    throw new Error('Local MongoDB administrative configuration is missing');
  try {
    admin = await connect(username, password, 'admin');
    const pwd = randomBytes(32).toString('hex');
    await admin
      .getClient()
      .db()
      .command({ createUser: testUser, pwd, roles: [{ role, db: 'vio' }] });
    userCreated = true;
    processor = await connect(testUser, pwd, 'vio');
  } catch {
    throw new Error(
      'Finding integration setup failed. Start local MongoDB and run provision-database.mjs first.',
    );
  }
});

afterAll(async () => {
  try {
    if (admin) {
      const db = admin.getClient().db();
      const filter = { scanId: { $in: [scanId, otherScanId] } };
      const results = await Promise.allSettled([
        db.collection('findings').deleteMany(filter),
        db.collection('artifacts').deleteMany(filter),
        db.collection('remediation_recommendations').deleteMany(filter),
        ...(userCreated ? [db.command({ dropUser: testUser })] : []),
      ]);
      if (results.some(({ status }) => status === 'rejected')) {
        throw new Error('Could not remove every temporary finding fixture or test user');
      }
    }
  } finally {
    await Promise.all(connections.map((connection) => connection.destroy()));
  }
});

it('persists findings, isolates scan reads and enforces both UUID and per-scan fingerprint uniqueness', async () => {
  const repository = createFindingRepository(processor);
  const finding = await repository.createFinding(fixture);
  expect(finding).toMatchObject(fixture);
  expect(finding.findingId).toMatch(/^[0-9a-f-]{36}$/);
  expect(finding.updatedAt).toEqual(finding.createdAt);
  expect(finding.risk).toBeUndefined();
  await expect(repository.findById(scanId, finding.findingId)).resolves.toEqual(finding);
  await expect(repository.findById(otherScanId, finding.findingId)).resolves.toBeNull();

  const db = processor.getClient().db();
  await expect(
    db.collection<FixtureDocument>('findings').insertOne({
      ...fixture,
      _id: finding.findingId,
      createdAt: finding.createdAt,
      updatedAt: finding.updatedAt,
      fingerprint: 'c'.repeat(64),
    }),
  ).rejects.toMatchObject({ code: 11000 });
  await expect(
    repository.createFinding({ ...fixture, executionId: randomUUID() }),
  ).rejects.toMatchObject({
    code: 'DUPLICATE_FINDING_FINGERPRINT',
  });
  const other = await repository.createFinding({
    ...fixture,
    scanId: otherScanId,
    executionId: randomUUID(),
  });
  expect(other.findingId).not.toBe(finding.findingId);
  await expect(repository.listFindings(otherScanId)).resolves.toEqual([other]);

  const next = await repository.createFinding({ ...fixture, fingerprint: 'c'.repeat(64) });
  await expect(repository.listFindings(scanId, finding.fingerprint)).resolves.toEqual([next]);
});

it('ties a recommendation to an existing finding in its scan and leaves the finding intact', async () => {
  const repository = createFindingRepository(processor);
  const finding = await repository.createFinding({ ...fixture, fingerprint: 'd'.repeat(64) });
  const input = recommendationFixture(scanId, finding.findingId);
  for (const association of [{ scanId: otherScanId }, { findingId: randomUUID() }]) {
    await expect(
      repository.createRecommendation({ ...input, ...association }),
    ).rejects.toMatchObject({
      code: 'FINDING_ASSOCIATION_NOT_FOUND',
    });
  }
  const recommendation = await repository.createRecommendation(input);
  expect(recommendation).toMatchObject(input);
  expect(recommendation.createdAt).toEqual(recommendation.updatedAt);
  await expect(repository.listRecommendations(scanId, finding.findingId)).resolves.toEqual([
    recommendation,
  ]);
  await expect(repository.listRecommendations(otherScanId, finding.findingId)).resolves.toEqual([]);
  await expect(
    repository.listRecommendations(scanId, finding.findingId, recommendation.remediationId),
  ).resolves.toEqual([]);
  await expect(repository.findById(scanId, finding.findingId)).resolves.toEqual(finding);

  const docs = processor
    .getClient()
    .db()
    .collection<FixtureDocument>('remediation_recommendations');
  await expect(
    docs.insertOne({
      ...input,
      _id: recommendation.remediationId,
      createdAt: recommendation.createdAt,
      updatedAt: recommendation.updatedAt,
    }),
  ).rejects.toMatchObject({ code: 11000 });
});

it('rejects Mongo operators in read inputs and sanitizes database failures', async () => {
  const repository = createFindingRepository(processor);
  // Reflect.apply simulates an untyped call across a runtime boundary.
  const unsafe = Reflect.apply(repository.findById, repository, [
    scanId,
    { $ne: null },
  ]) as Promise<unknown>;
  await expect(unsafe).rejects.toMatchObject({ code: 'INVALID_FINDING_ID' });

  if (!admin) throw new Error('Integration admin unavailable');
  const malformedId = randomUUID();
  await admin
    .getClient()
    .db()
    .collection<FixtureDocument>('findings')
    .insertOne({
      ...fixture,
      _id: malformedId,
      fingerprint: 'e'.repeat(64),
      createdAt: new Date(),
      updatedAt: new Date(),
      location: { kind: 'source', file: { path: 'src/example.ts', startLine: 3, endLine: 2 } },
    });
  const read = repository.findById(scanId, malformedId);
  await expect(read).rejects.toMatchObject({
    code: 'FINDING_STORAGE_ERROR',
    message: 'Finding storage unavailable',
  });
  await expect(read).rejects.not.toThrow(/startLine|endLine/);
});

it('permits only collection-scoped operations and denies scan, approval and administrative writes', async () => {
  const denied = { code: 13 };
  const db = processor.getClient().db();
  const repository = createFindingRepository(processor);
  const finding = await repository.createFinding({ ...fixture, fingerprint: 'f'.repeat(64) });
  const recommendation = await repository.createRecommendation(
    recommendationFixture(scanId, finding.findingId),
  );
  for (const [collection, id] of [
    ['findings', finding.findingId],
    ['remediation_recommendations', recommendation.remediationId],
  ]) {
    const docs = db.collection<FixtureDocument>(collection);
    await expect(
      docs.updateOne({ _id: id }, { $set: { updatedAt: new Date() } }),
    ).resolves.toMatchObject({ matchedCount: 1 });
    await expect(docs.deleteOne({ _id: id })).rejects.toMatchObject(denied);
    await expect(docs.createIndex({ never_created: 1 })).rejects.toMatchObject(denied);
  }
  const scan = db.collection<FixtureDocument>('scans');
  await expect(
    scan.updateOne({ _id: scanId }, { $set: { allowedActions: [] } }),
  ).rejects.toMatchObject(denied);
  await expect(scan.findOne({ _id: scanId })).rejects.toMatchObject(denied);
  await expect(
    db
      .collection('execution_authorizations')
      .updateOne({ scanId }, { $set: { requestingWorkload: 'unauthorized' } }),
  ).rejects.toMatchObject(denied);
  await expect(db.command({ usersInfo: 1 })).rejects.toMatchObject(denied);
});

it('provisions the primary, scan, execution and recommendation lookup indexes', async () => {
  if (!admin) throw new Error('Integration admin unavailable');
  const db = admin.getClient().db();
  await expect(db.collection('findings').indexes()).resolves.toEqual([
    expect.objectContaining({ name: '_id_', key: { _id: 1 } }),
    expect.objectContaining({
      name: 'scan_fingerprint_unique',
      key: { scanId: 1, fingerprint: 1 },
      unique: true,
    }),
    expect.objectContaining({ name: 'finding_execution', key: { executionId: 1 } }),
    expect.objectContaining({ name: 'finding_history_order', key: { createdAt: -1, _id: -1 } }),
    expect.objectContaining({
      name: 'finding_scan_history_order',
      key: { scanId: 1, createdAt: -1, _id: -1 },
    }),
  ]);
  await expect(db.collection('remediation_recommendations').indexes()).resolves.toEqual([
    expect.objectContaining({ name: '_id_', key: { _id: 1 } }),
    expect.objectContaining({
      name: 'recommendation_finding_scan',
      key: { findingId: 1, scanId: 1, _id: 1 },
    }),
  ]);
});

it('persists both artifact types and enforces scan-scoped lookup, cursors and UUID uniqueness', async () => {
  const repository = createArtifactRepository(processor);
  const { snapshot, report, archive } = artifactFixtures(scanId);
  const uploading = await repository.create(snapshot);
  const other = await repository.create({ ...report, scanId: otherScanId });
  expect(uploading).toMatchObject({ ...snapshot, status: 'UPLOADING' });
  expect(uploading.validated).toBeUndefined();
  expect(await repository.findById(scanId, uploading.artifactId)).toEqual(uploading);
  expect(await repository.findById(scanId, other.artifactId)).toBeNull();
  const scoped = await repository.listByExecution(scanId, snapshot.executionId);
  expect(scoped).toEqual([uploading]);
  expect(
    await repository.listByExecution(scanId, snapshot.executionId, uploading.artifactId),
  ).toEqual([]);
  expect(await repository.listByScan(otherScanId)).toEqual([other]);
  await expect(
    repository.transition(otherScanId, uploading.artifactId, {
      expected: 'UPLOADING',
      next: 'VALIDATING',
    }),
  ).rejects.toMatchObject({ code: 'ARTIFACT_STATE_CONFLICT' });
  await expect(repository.create({ ...report, executionId: { $ne: null } })).rejects.toMatchObject({
    code: 'INVALID_ARTIFACT',
  });

  const db = processor.getClient().db();
  const docs = db.collection<FixtureDocument>('artifacts');
  await expect(
    docs.insertOne({
      ...snapshot,
      _id: uploading.artifactId,
      status: 'UPLOADING',
      createdAt: uploading.createdAt,
      updatedAt: uploading.updatedAt,
    }),
  ).rejects.toMatchObject({
    code: 11000,
  });

  await repository.transition(scanId, uploading.artifactId, {
    expected: 'UPLOADING',
    next: 'VALIDATING',
  });
  const available = await repository.transition(scanId, uploading.artifactId, {
    expected: 'VALIDATING',
    next: 'AVAILABLE',
    validated: archive,
  });
  expect(available).toMatchObject({
    status: 'AVAILABLE',
    validated: archive,
    createdAt: uploading.createdAt,
  });
  await expect(
    repository.transition(scanId, uploading.artifactId, {
      expected: 'AVAILABLE',
      next: 'EXPIRED',
    }),
  ).rejects.toMatchObject({ code: 'ARTIFACT_STATE_CONFLICT' });

  await repository.transition(otherScanId, other.artifactId, {
    expected: 'UPLOADING',
    next: 'VALIDATING',
  });
  const { json } = artifactFixtures();
  await expect(
    repository.transition(otherScanId, other.artifactId, {
      expected: 'VALIDATING',
      next: 'AVAILABLE',
      validated: { ...json, storage: archive.storage },
    }),
  ).rejects.toMatchObject({ code: 'DUPLICATE_ARTIFACT_STORAGE' });
  await expect(
    repository.transition(otherScanId, other.artifactId, {
      expected: 'VALIDATING',
      next: 'AVAILABLE',
      validated: json,
    }),
  ).resolves.toMatchObject({ status: 'AVAILABLE', validated: json });
  expect(await repository.findById(scanId, uploading.artifactId)).toEqual(available);
});

it('applies exactly one competing artifact transition and requires cleanup confirmation', async () => {
  const repository = createArtifactRepository(processor);
  const { report, json } = artifactFixtures(scanId);
  const { artifactId } = await repository.create(report);
  await repository.transition(scanId, artifactId, { expected: 'UPLOADING', next: 'VALIDATING' });
  const results = await Promise.allSettled([
    repository.transition(scanId, artifactId, {
      expected: 'VALIDATING',
      next: 'AVAILABLE',
      validated: json,
    }),
    repository.transition(scanId, artifactId, {
      expected: 'VALIDATING',
      next: 'REJECTED',
      failureCode: 'INVALID_CONTENT',
    }),
  ]);
  const committed = results.filter((result) => result.status === 'fulfilled');
  expect(committed).toHaveLength(1);
  expect(results.filter((result) => result.status === 'rejected')).toEqual([
    expect.objectContaining({
      reason: expect.objectContaining({ code: 'ARTIFACT_STATE_CONFLICT' }),
    }),
  ]);
  expect(await repository.findById(scanId, artifactId)).toEqual(committed[0].value);

  const interrupted = await repository.create(report);
  await repository.transition(scanId, interrupted.artifactId, {
    expected: 'UPLOADING',
    next: 'REJECTED',
    failureCode: 'UPLOAD_INTERRUPTED',
  });
  await expect(
    repository.transition(scanId, interrupted.artifactId, {
      expected: 'REJECTED',
      next: 'DELETED',
    }),
  ).rejects.toMatchObject({ code: 'INVALID_ARTIFACT_TRANSITION' });
  const deleted = await repository.transition(scanId, interrupted.artifactId, {
    expected: 'REJECTED',
    next: 'DELETED',
    binaryCleanupConfirmed: true,
  });
  expect(deleted.deletedAt).toEqual(deleted.updatedAt);
  await expect(
    repository.transition(scanId, interrupted.artifactId, {
      expected: 'DELETED',
      next: 'VALIDATING',
    }),
  ).rejects.toMatchObject({ code: 'INVALID_ARTIFACT_TRANSITION' });
});

it('expires due metadata and preserves snapshot provenance after confirmed cleanup', async () => {
  if (!admin) throw new Error('Integration admin unavailable');
  const { snapshot, archive } = artifactFixtures(scanId);
  const _id = randomUUID();
  const createdAt = new Date('2025-01-01');
  const validatedAt = new Date('2025-01-02');
  const expiresAt = new Date('2025-01-03');
  const fixture = {
    ...snapshot,
    _id,
    status: 'AVAILABLE',
    validated: archive,
    createdAt,
    updatedAt: validatedAt,
    validatedAt,
    expiresAt,
  };
  await admin.getClient().db().collection<typeof fixture>('artifacts').insertOne(fixture);
  const repository = createArtifactRepository(processor);
  const expired = await repository.transition(scanId, _id, {
    expected: 'AVAILABLE',
    next: 'EXPIRED',
  });
  expect(expired).toMatchObject({ status: 'EXPIRED', validated: archive, expiresAt });
  await expect(
    repository.transition(scanId, _id, {
      expected: 'EXPIRED',
      next: 'DELETED',
      binaryCleanupConfirmed: true,
    }),
  ).resolves.toMatchObject({ status: 'DELETED', validated: archive, validatedAt, expiresAt });
});

it('provisions artifact indexes and restricts the role to owned metadata collections', async () => {
  if (!admin) throw new Error('Integration admin unavailable');
  const db = processor.getClient().db();
  const docs = db.collection('artifacts');
  const { snapshot } = artifactFixtures(scanId);
  const { artifactId } = await createArtifactRepository(processor).create(snapshot);
  const filter = { scanId };
  const denied = { code: 13 };
  await expect(docs.deleteOne(filter)).rejects.toMatchObject(denied);
  await expect(docs.createIndex({ never_created: 1 })).rejects.toMatchObject(denied);
  await expect(
    db.collection('scans').updateOne(filter, { $set: { snapshot: { artifactId } } }),
  ).rejects.toMatchObject(denied);
  for (const collection of ['artifacts.files', 'artifacts.chunks', 'execution_authorizations']) {
    const forbidden = db.collection(collection);
    await expect(forbidden.findOne(filter)).rejects.toMatchObject(denied);
    await expect(forbidden.insertOne(filter)).rejects.toMatchObject(denied);
  }
  await expect(db.command({ usersInfo: 1 })).rejects.toMatchObject(denied);
  await expect(admin.getClient().db().collection('artifacts').indexes()).resolves.toEqual([
    expect.objectContaining({ name: '_id_', key: { _id: 1 } }),
    expect.objectContaining({ name: 'artifact_scan', key: { scanId: 1, _id: 1 } }),
    expect.objectContaining({
      name: 'artifact_scan_execution',
      key: { scanId: 1, executionId: 1, _id: 1 },
    }),
    expect.objectContaining({
      name: 'artifact_gridfs_file_unique',
      key: { 'validated.storage.fileId': 1 },
      unique: true,
      partialFilterExpression: { 'validated.storage.fileId': { $exists: true } },
    }),
  ]);
});
