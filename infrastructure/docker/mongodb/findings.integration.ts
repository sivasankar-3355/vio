import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import dotenv from 'dotenv';
import mongoose, { type Connection } from 'mongoose';
import { afterAll, beforeAll, expect, it } from 'vitest';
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
  diagnostic?: string;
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
      'Finding integration setup failed. Start local MongoDB and run provision-findings.mjs first.',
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
      _id: finding.findingId,
      scanId,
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
  await expect(docs.insertOne({ _id: recommendation.remediationId, scanId })).rejects.toMatchObject(
    { code: 11000 },
  );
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
      _id: malformedId,
      scanId,
      fingerprint: 'e'.repeat(64),
      diagnostic: 'synthetic internal detail',
    });
  const read = repository.findById(scanId, malformedId);
  await expect(read).rejects.toMatchObject({
    code: 'FINDING_STORAGE_ERROR',
    message: 'Finding storage unavailable',
  });
  await expect(read).rejects.not.toThrow(/synthetic internal detail|diagnostic/);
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
  ]);
  await expect(db.collection('remediation_recommendations').indexes()).resolves.toEqual([
    expect.objectContaining({ name: '_id_', key: { _id: 1 } }),
    expect.objectContaining({
      name: 'recommendation_finding_scan',
      key: { findingId: 1, scanId: 1, _id: 1 },
    }),
  ]);
});
