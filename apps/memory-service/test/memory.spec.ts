import { randomUUID } from 'node:crypto';
import { mongo } from 'mongoose';
import { describe, expect, it, vi } from 'vitest';
import { createMemoryRepository } from '../src/persistence/memory-repository';
import { memoryChange, memoryDocument, memoryInput } from '../src/persistence/memory-schemas';

const scanId = randomUUID();
const memoryId = randomUUID();
const fixture = {
  scanId,
  provenance: {
    type: 'scanner-observation',
    workloadId: 'finding-processing',
    executionId: randomUUID(),
  },
  contentHash: { algorithm: 'sha256', digest: 'a'.repeat(64) },
};
const now = new Date('2025-01-01T00:00:00Z');
const base = {
  ...fixture,
  _id: memoryId,
  trust: 'UNTRUSTED',
  status: 'ACTIVE',
  createdAt: now,
  updatedAt: now,
};

describe('memory metadata contracts', () => {
  it.each([
    {
      type: 'repository-intelligence',
      workloadId: 'repository-intelligence',
      snapshot: { commitSha: 'a'.repeat(40), artifactId: randomUUID() },
    },
    fixture.provenance,
    { type: 'normalized-finding', workloadId: 'finding-processing', findingId: randomUUID() },
    { type: 'agent-summary', workloadId: 'orchestrator', derivedFrom: randomUUID() },
  ])('accepts scan-associated provenance for $type', (provenance) => {
    expect(memoryInput.safeParse({ ...fixture, provenance }).success).toBe(true);
  });

  it.each([
    ['invalid scan ID', { scanId: 'example' }],
    ['MongoDB operator', { scanId: { $ne: null } }],
    ['uppercase scan ID', { scanId: scanId.toUpperCase() }],
    [
      'mismatched source reference',
      { provenance: { ...fixture.provenance, findingId: randomUUID() } },
    ],
    ['invalid source reference', { provenance: { ...fixture.provenance, executionId: 'wrong' } }],
    ['raw source text', { provenance: { ...fixture.provenance, raw: 'synthetic' } }],
    ['caller-controlled trust', { trust: 'UNTRUSTED' }],
    ['invalid content hash', { contentHash: { algorithm: 'sha256', digest: 'not-a-digest' } }],
    ['raw memory', { content: 'synthetic' }],
    [
      'alternative semantic store',
      { semanticStorage: { provider: 'external', pointId: memoryId } },
    ],
  ])('rejects %s', (_name, patch) => {
    expect(memoryInput.safeParse({ ...fixture, ...patch }).success).toBe(false);
  });

  it.each([
    { trust: 'TRUSTED' },
    { status: 'QUARANTINED' },
    { status: 'EXPIRED' },
    { status: 'DELETED', deletedAt: now },
  ])('rejects inconsistent persisted state', (patch) => {
    expect(memoryDocument.safeParse({ ...base, ...patch }).success).toBe(false);
  });

  it.each([
    { expected: 'QUARANTINED', next: 'ACTIVE' },
    { expected: 'DELETED', next: 'QUARANTINED', quarantineReason: 'INVALID_PROVENANCE' },
    { expected: 'EXPIRED', next: 'DELETED', contentCleanupConfirmed: false },
    { expected: 'ACTIVE', next: 'DELETED', contentCleanupConfirmed: true },
    { expected: 'ACTIVE', next: 'EXPIRED', scanId: randomUUID() },
  ])('rejects invalid state changes or scope overrides', (transition) => {
    expect(memoryChange.safeParse(transition).success).toBe(false);
  });

  it('constructs scan-scoped queries and rejects attempts to overwrite identity and provenance', async () => {
    const client = new mongo.MongoClient('mongodb://127.0.0.1:27017');
    const db = client.db('offline');
    const collection = db.collection('memory_metadata');
    vi.spyOn(db, 'collection').mockReturnValue(collection);
    const findOne = vi.spyOn(collection, 'findOne').mockResolvedValue(null);
    const find = vi.spyOn(collection, 'find');
    const cursor = collection.find();
    vi.spyOn(cursor, 'toArray').mockResolvedValue([]);
    find.mockReturnValue(cursor).mockClear();
    const update = vi.spyOn(collection, 'findOneAndUpdate').mockResolvedValue(null);
    const repository = createMemoryRepository({ db });
    await expect(repository.findById(scanId, memoryId)).resolves.toBeNull();
    expect(findOne).toHaveBeenCalledWith({ scanId, _id: memoryId });

    await expect(repository.listEligible(scanId)).resolves.toEqual([]);
    const dateMatcher: unknown = expect.any(Date);
    expect(find).toHaveBeenCalledWith(
      {
        scanId,
        status: 'ACTIVE',
        $or: [{ expiresAt: { $exists: false } }, { expiresAt: { $gt: dateMatcher } }],
      },
      { maxTimeMS: 5000 },
    );
    await expect(
      repository.attachStorage(scanId, memoryId, {
        provider: 'qdrant',
        pointId: randomUUID(),
        provenance: fixture.provenance,
      }),
    ).rejects.toMatchObject({ code: 'INVALID_MEMORY_STORAGE' });
    await expect(
      repository.transition(scanId, memoryId, {
        expected: 'ACTIVE',
        next: 'QUARANTINED',
        quarantineReason: 'INVALID_PROVENANCE',
        scanId: randomUUID(),
      }),
    ).rejects.toMatchObject({ code: 'INVALID_MEMORY_TRANSITION' });
    expect(update).not.toHaveBeenCalled();
  });
});
