import { randomUUID } from 'node:crypto';
import {
  PROTECTED_SCANNERS,
  type ProtectedScanner,
  type ArtifactId,
  type ExecutionId,
  type ScanId,
} from '@vio/shared-types';
import { mongo, type Connection } from 'mongoose';
import type { z } from 'zod';
import { artifactChange, artifactDocument, artifactInput } from './artifact-schemas';
import { resultReceipt, resultSummary } from './result-contracts';
import { uuid } from './schemas';

type ArtifactDocument = z.output<typeof artifactDocument>;

// Internal persistence record. Storage identifiers stay inside Finding Processing.
type ArtifactRecord = Omit<ArtifactDocument, '_id'> & { artifactId: ArtifactId };

class ArtifactStoreError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

function storageError(): ArtifactStoreError {
  return new ArtifactStoreError('ARTIFACT_STORAGE_ERROR', 'Artifact metadata storage unavailable');
}

function toArtifact(document: ArtifactDocument): ArtifactRecord {
  const { _id, ...fields } = artifactDocument.parse(document);
  return { artifactId: _id, ...fields };
}

function requireIds(...ids: string[]): void {
  if (ids.some((id) => !uuid.safeParse(id).success)) {
    throw new ArtifactStoreError('INVALID_ARTIFACT_ASSOCIATION', 'Invalid artifact association');
  }
}

export function createArtifactRepository(connection: Pick<Connection, 'db'>) {
  if (!connection.db) throw storageError();
  const artifacts = connection.db.collection<ArtifactDocument>('artifacts', {
    ignoreUndefined: true,
    writeConcern: { w: 'majority', journal: true },
  });

  async function list(
    association: { scanId: ScanId; executionId?: ExecutionId },
    after: ArtifactId | undefined,
  ): Promise<ArtifactRecord[]> {
    if (after !== undefined) requireIds(after);
    try {
      const filter = after === undefined ? association : { ...association, _id: { $gt: after } };
      return (
        await artifacts.find(filter, { maxTimeMS: 5000 }).sort({ _id: 1 }).limit(50).toArray()
      ).map(toArtifact);
    } catch {
      throw storageError();
    }
  }

  async function reserve(
    scanId: ScanId,
    executionId: ExecutionId,
    artifactId: ArtifactId,
    workerType: 'repository-checkout' | ProtectedScanner,
    stagedFileId?: string,
  ) {
    requireIds(scanId, executionId, artifactId);
    const now = new Date();
    try {
      await artifacts.insertOne({
        _id: artifactId,
        scanId,
        executionId,
        type: workerType === 'repository-checkout' ? 'repository-snapshot' : 'scanner-report',
        workerType,
        status: 'UPLOADING',
        stagedFileId,
        createdAt: now,
        updatedAt: now,
      });
      return true;
    } catch (error) {
      if (error instanceof mongo.MongoServerError && error.code === 11000) return false;
      throw storageError();
    }
  }

  return {
    reserveCheckoutSnapshot(scanId: ScanId, executionId: ExecutionId): Promise<boolean> {
      return reserve(scanId, executionId, executionId, 'repository-checkout');
    },

    reserveScannerReport(
      scanId: ScanId,
      executionId: ExecutionId,
      artifactId: ArtifactId,
      scanner: ProtectedScanner,
      stagedFileId: string,
    ): Promise<boolean> {
      if (!/^[0-9a-f]{24}$/.test(stagedFileId)) throw storageError();
      return reserve(scanId, executionId, artifactId, scanner, stagedFileId);
    },

    // This metadata-only API is for trusted callers after independently verifying the approved job.
    async create(input: unknown): Promise<ArtifactRecord> {
      const parsed = artifactInput.safeParse(input);
      if (!parsed.success) {
        throw new ArtifactStoreError('INVALID_ARTIFACT', 'Invalid artifact metadata');
      }
      const now = new Date();
      const document: ArtifactDocument = {
        ...parsed.data,
        _id: randomUUID(),
        status: 'UPLOADING',
        createdAt: now,
        updatedAt: now,
      };
      try {
        await artifacts.insertOne(document);
        return toArtifact(document);
      } catch (error) {
        if (error instanceof mongo.MongoServerError && error.code === 11000) {
          throw new ArtifactStoreError(
            'DUPLICATE_ARTIFACT_ID',
            'Artifact identifier already exists',
          );
        }
        throw storageError();
      }
    },

    async findScannerReport(artifactId: ArtifactId): Promise<ArtifactRecord | null> {
      requireIds(artifactId);
      const item = await artifacts.findOne(
        { _id: artifactId, workerType: { $in: [...PROTECTED_SCANNERS] }, type: 'scanner-report' },
        { timeoutMS: 5000 },
      );
      return item && toArtifact(item);
    },

    async recordScannerSummary(
      scanId: ScanId,
      artifactId: ArtifactId,
      scanner: ProtectedScanner,
      value: unknown,
    ) {
      requireIds(scanId, artifactId);
      const summary = resultSummary.parse(value);
      const updated = await artifacts.findOneAndUpdate(
        {
          _id: artifactId,
          scanId,
          workerType: scanner,
          type: 'scanner-report',
          status: 'AVAILABLE',
          expiresAt: { $gt: new Date() },
          receipt: { $exists: true },
          summary: { $exists: false },
        },
        { $set: { summary, updatedAt: new Date() } },
        { returnDocument: 'after', timeoutMS: 5000 },
      );
      return updated && toArtifact(updated);
    },

    async findById(scanId: ScanId, artifactId: ArtifactId): Promise<ArtifactRecord | null> {
      requireIds(scanId, artifactId);
      try {
        const document = await artifacts.findOne({ _id: artifactId, scanId });
        return document ? toArtifact(document) : null;
      } catch {
        throw storageError();
      }
    },

    listByScan(scanId: ScanId, after?: ArtifactId): Promise<ArtifactRecord[]> {
      requireIds(scanId);
      return list({ scanId }, after);
    },

    listByExecution(
      scanId: ScanId,
      executionId: ExecutionId,
      after?: ArtifactId,
    ): Promise<ArtifactRecord[]> {
      requireIds(scanId, executionId);
      return list({ scanId, executionId }, after);
    },

    async transition(
      scanId: ScanId,
      artifactId: ArtifactId,
      input: unknown,
    ): Promise<ArtifactRecord> {
      requireIds(scanId, artifactId);
      const parsed = artifactChange.safeParse(input);
      if (!parsed.success) {
        throw new ArtifactStoreError(
          'INVALID_ARTIFACT_TRANSITION',
          'Invalid artifact state change',
        );
      }

      // Callers must actually verify binary integrity and content before AVAILABLE, and confirm
      // cleanup (and coordinate in-flight uploads/readers) before requesting DELETED.
      const change = parsed.data;
      const now = new Date();
      const patch: Partial<ArtifactDocument> = { status: change.next, updatedAt: now };
      const filter: mongo.Filter<ArtifactDocument> = {
        _id: artifactId,
        scanId,
        status: change.expected,
        updatedAt: { $lte: now },
      };

      if (change.next === 'AVAILABLE') {
        if (change.expiresAt && change.expiresAt <= now) {
          throw new ArtifactStoreError(
            'INVALID_ARTIFACT_EXPIRATION',
            'Invalid artifact expiration',
          );
        }
        filter.type = change.validated.type;
        patch.validated = change.validated;
        patch.validatedAt = now;
        if (change.receipt) {
          filter.workerType = change.workerType ?? 'sast';
          if (change.validated.type !== 'scanner-report') throw storageError();
          patch.receipt = resultReceipt.parse({ ...change.receipt, acceptedAt: now });
        }
        patch.expiresAt = change.expiresAt;
      } else if (change.next === 'REJECTED') {
        patch.failureCode = change.failureCode;
      } else if (change.next === 'EXPIRED') {
        filter.expiresAt = { $lte: now };
      } else if (change.next === 'DELETED') {
        patch.deletedAt = now;
      }

      let updated: ArtifactDocument | null;
      try {
        updated = await artifacts.findOneAndUpdate(
          filter,
          { $set: patch },
          { returnDocument: 'after' },
        );
        if (updated) return toArtifact(updated);
      } catch (error) {
        if (error instanceof mongo.MongoServerError && error.code === 11000) {
          throw new ArtifactStoreError(
            'DUPLICATE_ARTIFACT_STORAGE',
            'Artifact storage reference is already in use',
          );
        }
        throw storageError();
      }
      throw new ArtifactStoreError(
        'ARTIFACT_STATE_CONFLICT',
        'Artifact state change could not be applied',
      );
    },
  };
}
