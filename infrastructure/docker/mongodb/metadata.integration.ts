import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import dotenv from 'dotenv';
import { mongo } from 'mongoose';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { createAuditEventWriter } from '../../../apps/audit-service/src/persistence/audit-events';
import { createMemoryRepository } from '../../../apps/memory-service/src/persistence/memory-repository';

const scanId = randomUUID();
const otherScanId = randomUUID();
const traceId = randomBytes(16).toString('hex');
const clients: mongo.MongoClient[] = [];
const users: string[] = [];
let admin: mongo.Db | undefined;
let audit: mongo.Db;
let memory: mongo.Db;

async function connect(username: string, password: string, authSource: string): Promise<mongo.Db> {
  const client = new mongo.MongoClient('mongodb://127.0.0.1:27017', {
    auth: { username, password },
    authSource,
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
    socketTimeoutMS: 5000,
  });
  clients.push(client);
  await client.connect();
  return client.db('vio');
}

async function createTestIdentity(db: mongo.Db, role: string): Promise<mongo.Db> {
  const username = `test_${role}_${scanId}`;
  const pwd = randomBytes(32).toString('hex');
  await db.command({ createUser: username, pwd, roles: [{ role, db: 'vio' }] });
  users.push(username);
  return connect(username, pwd, 'vio');
}

beforeAll(async () => {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  const { MONGO_INITDB_ROOT_USERNAME: username, MONGO_INITDB_ROOT_PASSWORD: password } = env;
  if (!username || !password) throw new Error('Local admin settings are missing');
  try {
    admin = await connect(username, password, 'admin');
    audit = await createTestIdentity(admin, 'vio_audit_writer');
    memory = await createTestIdentity(admin, 'vio_memory_metadata');
  } catch {
    throw new Error(
      'Metadata integration setup failed. Start local MongoDB and run provision-database.mjs.',
    );
  }
});

afterAll(async () => {
  try {
    if (!admin) return;
    const db = admin;
    const results = await Promise.allSettled([
      db.collection('audit_events').deleteMany({ 'correlation.traceId': traceId }),
      db.collection('memory_metadata').deleteMany({ scanId: { $in: [scanId, otherScanId] } }),
      ...users.map((username) => db.command({ dropUser: username })),
    ]);
    if (results.some(({ status }) => status === 'rejected')) {
      throw new Error('Could not remove every temporary metadata fixture or test identity');
    }
  } finally {
    await Promise.all(clients.map((client) => client.close()));
  }
});

type Fixture = { _id: string; scanId?: string; expiresAt?: Date };
const producer = { workloadId: 'tool-gateway', component: 'tool-gateway' };
const event = {
  type: 'operation.authorization',
  action: 'sast',
  decision: 'ALLOW',
  scanId,
  executionId: randomUUID(),
  correlation: { traceId },
  occurredAt: new Date(),
};
const provenance = { type: 'agent-summary', workloadId: 'orchestrator' };

it('persists audit events, supports events without scan scope and keeps audit credentials insert-only', async () => {
  const writer = createAuditEventWriter({ db: audit });
  const scoped = await writer.append({ producer }, event);
  const unscoped = await writer.append(
    { producer, actor: { verification: 'unverified' } },
    {
      type: 'workload.authentication',
      action: 'authenticate-workload',
      decision: 'DENY',
      reasonCode: 'AUTHENTICATION_FAILED',
      correlation: { traceId },
      occurredAt: event.occurredAt,
    },
  );
  const collection = audit.collection<Fixture>('audit_events');
  const docs = admin?.collection<Fixture>('audit_events');
  const persisted = await docs?.findOne({ _id: scoped.eventId });
  expect(persisted).toMatchObject({
    _id: scoped.eventId,
    scanId,
    category: 'authorization',
    recordedAt: scoped.recordedAt,
    producer,
  });
  expect(await docs?.findOne({ _id: unscoped.eventId })).not.toHaveProperty('scanId');
  if (!persisted) throw new Error('Audit fixture was not persisted');
  await expect(collection.insertOne(persisted)).rejects.toMatchObject({
    code: 11000,
  });
  await expect(collection.findOne({ _id: scoped.eventId })).rejects.toMatchObject({ code: 13 });
  await expect(
    collection.updateOne({ _id: scoped.eventId }, { $unset: { scanId: '' } }),
  ).rejects.toMatchObject({ code: 13 });
  await expect(collection.replaceOne({ _id: scoped.eventId }, { scanId })).rejects.toMatchObject({
    code: 13,
  });
  await expect(collection.deleteOne({ _id: scoped.eventId })).rejects.toMatchObject({ code: 13 });
  await expect(audit.collection('memory_metadata').insertOne({ scanId })).rejects.toMatchObject({
    code: 13,
  });
});

it('persists untrusted memory, excludes other scans and verifies derived metadata stays in its scan', async () => {
  const repository = createMemoryRepository({ db: memory });
  const record = await repository.create({ scanId, provenance });
  const other = await repository.create({ scanId: otherScanId, provenance });
  expect(record).toMatchObject({ scanId, provenance, status: 'ACTIVE', trust: 'UNTRUSTED' });
  await expect(repository.findById(scanId, record.memoryId)).resolves.toEqual(record);
  await expect(repository.findById(otherScanId, record.memoryId)).resolves.toBeNull();
  await expect(repository.listEligible(otherScanId)).resolves.toEqual([other]);
  await expect(repository.listEligible(otherScanId, other.memoryId)).resolves.toEqual([]);
  await expect(
    repository.create({
      scanId: otherScanId,
      provenance: { ...provenance, derivedFrom: record.memoryId },
    }),
  ).rejects.toMatchObject({ code: 'INVALID_MEMORY_ASSOCIATION' });
  await expect(
    repository.create({
      scanId,
      provenance: { ...provenance, derivedFrom: record.memoryId },
    }),
  ).resolves.toMatchObject({ provenance: { derivedFrom: record.memoryId } });
  const collection = memory.collection<Fixture>('memory_metadata');
  const persisted = await collection.findOne({ _id: record.memoryId });
  if (!persisted) throw new Error('Memory fixture was not persisted');
  await expect(collection.insertOne(persisted)).rejects.toMatchObject({ code: 11000 });
});

it('allows only one concurrent state change and keeps quarantined, expired and deleted metadata outside eligible results', async () => {
  const repository = createMemoryRepository({ db: memory });
  const record = await repository.create({ scanId, provenance });
  const outcomes = await Promise.allSettled(
    (['UNSAFE_CONTENT', 'INVALID_PROVENANCE'] as const).map((quarantineReason) =>
      repository.transition(scanId, record.memoryId, {
        expected: 'ACTIVE',
        next: 'QUARANTINED',
        quarantineReason,
      }),
    ),
  );
  expect(outcomes.filter(({ status }) => status === 'fulfilled')).toHaveLength(1);
  expect(outcomes).toContainEqual(
    expect.objectContaining({
      status: 'rejected',
      reason: expect.objectContaining({ code: 'MEMORY_STATE_CONFLICT' }),
    }),
  );
  const expiring = await repository.create({
    scanId,
    provenance,
    expiresAt: new Date(Date.now() + 60_000),
  });
  // Advance only this fixture's deadline to avoid a wall-clock sleep in the integration test.
  await admin
    ?.collection<Fixture>('memory_metadata')
    .updateOne(
      { _id: expiring.memoryId },
      { $set: { expiresAt: new Date(expiring.createdAt.getTime() + 1) } },
    );
  const excluded = [record.memoryId, expiring.memoryId];
  const eligible = await repository.listEligible(scanId);
  expect(excluded.some((id) => eligible.some(({ memoryId }) => memoryId === id))).toBe(false);
  await expect(
    repository.transition(scanId, expiring.memoryId, {
      expected: 'ACTIVE',
      next: 'EXPIRED',
    }),
  ).resolves.toMatchObject({ status: 'EXPIRED' });
  await expect(
    repository.transition(scanId, record.memoryId, {
      expected: 'QUARANTINED',
      next: 'DELETED',
      contentCleanupConfirmed: false,
    }),
  ).rejects.toMatchObject({ code: 'INVALID_MEMORY_TRANSITION' });
  await expect(
    repository.transition(scanId, record.memoryId, {
      expected: 'QUARANTINED',
      next: 'DELETED',
      contentCleanupConfirmed: true,
    }),
  ).resolves.toMatchObject({ status: 'DELETED', deletedAt: expect.any(Date) });
  await expect(
    repository.attachStorage(scanId, record.memoryId, {
      provider: 'qdrant',
      pointId: randomUUID(),
    }),
  ).rejects.toMatchObject({ code: 'MEMORY_STATE_CONFLICT' });
});

it('attaches a unique semantic reference once without touching semantic storage', async () => {
  const repository = createMemoryRepository({ db: memory });
  const first = await repository.create({ scanId, provenance });
  const second = await repository.create({ scanId: otherScanId, provenance });
  const reference = { provider: 'qdrant', pointId: randomUUID() };
  await expect(
    repository.attachStorage(otherScanId, first.memoryId, reference),
  ).rejects.toMatchObject({ code: 'MEMORY_STATE_CONFLICT' });
  await expect(repository.attachStorage(scanId, first.memoryId, reference)).resolves.toMatchObject({
    semanticStorage: reference,
    provenance,
  });
  await expect(
    repository.attachStorage(scanId, first.memoryId, { ...reference, pointId: randomUUID() }),
  ).rejects.toMatchObject({ code: 'MEMORY_STATE_CONFLICT' });
  await expect(
    repository.attachStorage(otherScanId, second.memoryId, reference),
  ).rejects.toMatchObject({ code: 'DUPLICATE_MEMORY_STORAGE' });
});

it('denies memory writes outside its collection, administrative operations and ordinary deletion', async () => {
  await expect(
    memory.collection<Fixture>('audit_events').updateOne({ scanId }, { $unset: { scanId: '' } }),
  ).rejects.toMatchObject({ code: 13 });
  await expect(
    memory.collection<Fixture>('scans').updateOne({ _id: scanId }, { $set: { scanId } }),
  ).rejects.toMatchObject({ code: 13 });
  await expect(
    memory
      .collection<Fixture>('execution_authorizations')
      .updateOne({ scanId }, { $unset: { scanId: '' } }),
  ).rejects.toMatchObject({ code: 13 });
  await expect(memory.collection('memory_metadata').deleteMany({ scanId })).rejects.toMatchObject({
    code: 13,
  });
  await expect(memory.command({ usersInfo: 1 })).rejects.toMatchObject({ code: 13 });
  await expect(audit.command({ usersInfo: 1 })).rejects.toMatchObject({ code: 13 });
});

it('provisions correlation and eligible listing indexes without automatic deletion', async () => {
  expect(await admin?.collection('audit_events').indexes()).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ name: '_id_' }),
      expect.objectContaining({ name: 'audit_scan_recording', key: { scanId: 1, recordedAt: -1 } }),
      expect.objectContaining({ name: 'audit_execution_recording' }),
      expect.objectContaining({ name: 'audit_trace' }),
      expect.objectContaining({ name: 'audit_request' }),
    ]),
  );
  const indexes = await admin?.collection('memory_metadata').indexes();
  expect(indexes).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ name: '_id_' }),
      expect.objectContaining({
        name: 'memory_scan_status',
        key: { scanId: 1, status: 1, _id: 1 },
      }),
      expect.objectContaining({ name: 'memory_point_unique', unique: true }),
    ]),
  );
  expect(indexes?.some((index) => Object.hasOwn(index, 'expireAfterSeconds'))).toBe(false);
});
