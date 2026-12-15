import { randomUUID } from 'node:crypto';
import type { MemoryId, MemoryMetadata, ScanId, SemanticStorageReference } from '@vio/shared-types';
import { mongo, type Connection } from 'mongoose';
import type { z } from 'zod';
import {
  memoryChange,
  memoryDocument,
  memoryInput,
  storageReference,
  uuid,
} from './memory-schemas';

type MemoryDocument = z.output<typeof memoryDocument>;

interface MemoryRecord extends MemoryMetadata {
  readonly semanticStorage?: SemanticStorageReference;
}

class MemoryStoreError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

function storageError(): MemoryStoreError {
  return new MemoryStoreError('MEMORY_STORAGE_ERROR', 'Memory metadata storage unavailable');
}

function requireIds(...ids: string[]): void {
  if (ids.some((id) => !uuid.safeParse(id).success)) {
    throw new MemoryStoreError('INVALID_MEMORY_ASSOCIATION', 'Invalid memory association');
  }
}

function toRecord(document: MemoryDocument): MemoryRecord {
  const { _id, ...data } = memoryDocument.parse(document);
  return { ...data, memoryId: _id };
}

function activeAt(now: Date): mongo.Filter<MemoryDocument> {
  return {
    status: 'ACTIVE',
    $or: [{ expiresAt: { $exists: false } }, { expiresAt: { $gt: now } }],
  };
}

export function createMemoryRepository(connection: Pick<Connection, 'db'>) {
  if (!connection.db) throw storageError();
  const records = connection.db.collection<MemoryDocument>('memory_metadata', {
    ignoreUndefined: true,
  });

  async function update(
    filter: mongo.Filter<MemoryDocument>,
    patch: Partial<MemoryDocument>,
  ): Promise<MemoryRecord> {
    try {
      const result = await records.findOneAndUpdate(
        filter,
        { $set: patch },
        { returnDocument: 'after' },
      );
      if (result) return toRecord(result);
    } catch (error) {
      if (error instanceof mongo.MongoServerError && error.code === 11000) {
        throw new MemoryStoreError(
          'DUPLICATE_MEMORY_STORAGE',
          'Storage reference is already associated',
        );
      }
      throw storageError();
    }
    throw new MemoryStoreError(
      'MEMORY_STATE_CONFLICT',
      'Memory metadata change could not be applied',
    );
  }

  return {
    // The caller independently verifies source identity, source associations and scan authorization.
    async create(input: unknown): Promise<MemoryRecord> {
      const parsed = memoryInput.safeParse(input);
      const now = new Date();
      if (!parsed.success || (parsed.data.expiresAt && parsed.data.expiresAt <= now)) {
        throw new MemoryStoreError('INVALID_MEMORY', 'Invalid memory metadata');
      }
      const { scanId, provenance } = parsed.data;
      if (provenance.derivedFrom) {
        let source: MemoryDocument | null;
        try {
          source = await records.findOne({ scanId, _id: provenance.derivedFrom });
        } catch {
          throw storageError();
        }
        if (!source)
          throw new MemoryStoreError('INVALID_MEMORY_ASSOCIATION', 'Invalid memory association');
      }

      const document: MemoryDocument = {
        ...parsed.data,
        _id: randomUUID(),
        trust: 'UNTRUSTED',
        status: 'ACTIVE',
        createdAt: now,
        updatedAt: now,
      };
      try {
        await records.insertOne(document);
        return toRecord(document);
      } catch (error) {
        if (error instanceof mongo.MongoServerError && error.code === 11000) {
          throw new MemoryStoreError('DUPLICATE_MEMORY_ID', 'Memory identifier already exists');
        }
        throw storageError();
      }
    },

    // Internal metadata inspection, including ineligible records for lifecycle coordination.
    async findById(scanId: ScanId, memoryId: MemoryId): Promise<MemoryRecord | null> {
      requireIds(scanId, memoryId);
      try {
        const record = await records.findOne({ scanId, _id: memoryId });
        return record ? toRecord(record) : null;
      } catch {
        throw storageError();
      }
    },

    async listEligible(scanId: ScanId, after?: MemoryId): Promise<MemoryRecord[]> {
      requireIds(scanId);
      if (after !== undefined) requireIds(after);
      const filter: mongo.Filter<MemoryDocument> = { scanId, ...activeAt(new Date()) };
      if (after !== undefined) filter._id = { $gt: after };
      try {
        return (
          await records.find(filter, { maxTimeMS: 5000 }).sort({ _id: 1 }).limit(50).toArray()
        ).map(toRecord);
      } catch {
        throw storageError();
      }
    },

    async attachStorage(scanId: ScanId, memoryId: MemoryId, input: unknown): Promise<MemoryRecord> {
      requireIds(scanId, memoryId);
      const parsed = storageReference.safeParse(input);
      if (!parsed.success) {
        throw new MemoryStoreError('INVALID_MEMORY_STORAGE', 'Invalid semantic storage reference');
      }
      const now = new Date();
      return update(
        {
          scanId,
          _id: memoryId,
          ...activeAt(now),
          semanticStorage: { $exists: false },
          updatedAt: { $lte: now },
        },
        { semanticStorage: parsed.data, updatedAt: now },
      );
    },

    async transition(scanId: ScanId, memoryId: MemoryId, input: unknown): Promise<MemoryRecord> {
      requireIds(scanId, memoryId);
      const parsed = memoryChange.safeParse(input);
      if (!parsed.success) {
        throw new MemoryStoreError('INVALID_MEMORY_TRANSITION', 'Invalid memory state change');
      }
      const change = parsed.data;
      const now = new Date();
      const filter: mongo.Filter<MemoryDocument> = {
        scanId,
        _id: memoryId,
        status: change.expected,
        updatedAt: { $lte: now },
      };
      const patch: Partial<MemoryDocument> = { status: change.next, updatedAt: now };

      if (change.next === 'QUARANTINED') {
        patch.quarantineReason = change.quarantineReason;
      } else if (change.next === 'EXPIRED') {
        filter.expiresAt = { $lte: now };
      } else {
        // The future cleanup caller must confirm that any associated content has been removed.
        patch.deletedAt = now;
      }

      return update(filter, patch);
    },
  };
}
