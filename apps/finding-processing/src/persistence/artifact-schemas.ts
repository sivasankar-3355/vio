import {
  ARTIFACT_FAILURE_CODES,
  ARTIFACT_STATUSES,
  ARTIFACT_TYPES,
  SCAN_ACTION_IDS,
  PROTECTED_SCANNERS,
  isProtectedScanner,
  type ArtifactChecksum,
  type ArtifactSize,
  type ArtifactStatus,
} from '@vio/shared-types';
import { z } from 'zod';
import { receiptBinding, resultReceipt, resultSummary } from './result-contracts';
import { uuid } from './schemas';

const status = z.enum(ARTIFACT_STATUSES);
const failureCode = z.enum(ARTIFACT_FAILURE_CODES);
const byteCount = z.int().nonnegative();
const hex = (length: number) =>
  z
    .string()
    .length(length)
    .refine((value) => !/[^0-9a-f]/.test(value));

const association = z.strictObject({
  scanId: uuid,
  executionId: uuid,
  workerType: z.enum(SCAN_ACTION_IDS),
  type: z.enum(ARTIFACT_TYPES),
});

function matchesWorker({ type, workerType }: z.output<typeof association>): boolean {
  return (type === 'repository-snapshot') === (workerType === 'repository-checkout');
}

export const artifactInput = association.refine(matchesWorker);

const integrity = {
  storage: z.strictObject({ bucket: z.literal('artifacts'), fileId: hex(24) }),
  checksum: z.strictObject({
    algorithm: z.literal('sha256'),
    digest: hex(64),
  }) satisfies z.ZodType<ArtifactChecksum>,
};

const archiveSize = z.strictObject({
  storedBytes: byteCount,
  expandedBytes: byteCount.optional(),
  fileCount: byteCount.optional(),
}) satisfies z.ZodType<ArtifactSize>;

const snapshotMetadata = z.strictObject({
  type: z.literal('repository-snapshot'),
  ...integrity,
  commitSha: hex(40),
  contentType: z.literal('application/gzip'),
  archiveFormat: z.literal('tar.gz'),
  size: archiveSize,
});

const reportMetadata = z.strictObject({
  type: z.literal('scanner-report'),
  ...integrity,
  contentType: z.literal('application/json'),
  size: z.strictObject({ storedBytes: byteCount }) satisfies z.ZodType<ArtifactSize>,
});

const validatedMetadata = z.discriminatedUnion('type', [snapshotMetadata, reportMetadata]);

export const artifactDocument = association
  .extend({
    _id: uuid,
    status,
    createdAt: z.date(),
    updatedAt: z.date(),
    validatedAt: z.date().optional(),
    expiresAt: z.date().optional(),
    deletedAt: z.date().optional(),
    failureCode: failureCode.optional(),
    validated: validatedMetadata.optional(),
    stagedFileId: hex(24).optional(),
    receipt: resultReceipt.optional(),
    summary: resultSummary.optional(),
  })
  .refine(matchesWorker)
  .refine((record) => {
    const {
      status,
      createdAt,
      updatedAt,
      validatedAt,
      expiresAt,
      deletedAt,
      failureCode,
      validated,
      stagedFileId,
      receipt,
      summary,
    } = record;
    const wasValidated = !!validated;
    return (
      (!stagedFileId ||
        (isProtectedScanner(record.workerType) &&
          (!validated || stagedFileId === validated.storage.fileId))) &&
      (!receipt ||
        (isProtectedScanner(record.workerType) &&
          wasValidated &&
          +receipt.acceptedAt === Number(validatedAt))) &&
      (!summary || !!receipt) &&
      updatedAt >= createdAt &&
      (!validated || validated.type === record.type) &&
      wasValidated === !!validatedAt &&
      (!validatedAt || (validatedAt >= createdAt && validatedAt <= updatedAt)) &&
      (!expiresAt || (!!validatedAt && expiresAt > validatedAt)) &&
      (status === 'DELETED') === !!deletedAt &&
      (!deletedAt || deletedAt.getTime() === updatedAt.getTime()) &&
      (!failureCode || status === 'REJECTED' || status === 'DELETED') &&
      (!failureCode || !wasValidated) &&
      (status !== 'REJECTED' || !!failureCode) &&
      (status !== 'DELETED' || wasValidated || !!failureCode) &&
      ((status !== 'EXPIRED' && !(status === 'DELETED' && wasValidated)) ||
        (!!expiresAt && expiresAt <= updatedAt)) &&
      (status === 'AVAILABLE' || status === 'EXPIRED' || (status === 'DELETED' && !failureCode)) ===
        wasValidated
    );
  });

const transitions: Readonly<Record<ArtifactStatus, readonly ArtifactStatus[]>> = {
  UPLOADING: ['VALIDATING', 'REJECTED'],
  VALIDATING: ['AVAILABLE', 'REJECTED'],
  AVAILABLE: ['EXPIRED'],
  REJECTED: ['DELETED'],
  EXPIRED: ['DELETED'],
  DELETED: [],
};

export function canTransitionArtifact(from: ArtifactStatus, to: ArtifactStatus): boolean {
  return transitions[from].includes(to);
}

export const artifactChange = z
  .discriminatedUnion('next', [
    z.strictObject({ expected: status, next: z.literal('VALIDATING') }),
    z.strictObject({
      expected: status,
      next: z.literal('AVAILABLE'),
      validated: validatedMetadata,
      expiresAt: z.date().optional(),
      receipt: receiptBinding.optional(),
      workerType: z.enum(PROTECTED_SCANNERS).optional(),
    }),
    z.strictObject({ expected: status, next: z.literal('REJECTED'), failureCode }),
    z.strictObject({ expected: status, next: z.literal('EXPIRED') }),
    z.strictObject({
      expected: status,
      next: z.literal('DELETED'),
      binaryCleanupConfirmed: z.literal(true),
    }),
  ])
  .refine(
    (change) =>
      canTransitionArtifact(change.expected, change.next) &&
      (change.next !== 'AVAILABLE' || !change.workerType || !!change.receipt),
  );
