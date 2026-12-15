import { MEMORY_QUARANTINE_REASONS, MEMORY_STATUSES } from '@vio/shared-types';
import { z } from 'zod';

export const uuid = z.uuidv4().lowercase();
const provenanceFields = {
  workloadId: z
    .string()
    .max(256)
    .regex(/^[A-Za-z0-9][A-Za-z0-9._:/-]*$/)
    .refine(
      (id) => !/[\r\n]/.test(id) && !/^eyJ[\w-]*\.[\w-]*\.[\w-]+(?:\.[\w-]*\.[\w-]+)?$/.test(id),
    ),
  derivedFrom: uuid.optional(),
};
const provenance = z.discriminatedUnion('type', [
  z.strictObject({
    ...provenanceFields,
    type: z.literal('repository-intelligence'),
    snapshot: z
      .strictObject({
        commitSha: z
          .string()
          .length(40)
          .regex(/^[0-9a-f]+$/),
        artifactId: uuid,
      })
      .optional(),
  }),
  z.strictObject({
    ...provenanceFields,
    type: z.literal('scanner-observation'),
    executionId: uuid.optional(),
  }),
  z.strictObject({
    ...provenanceFields,
    type: z.literal('normalized-finding'),
    findingId: uuid.optional(),
  }),
  z.strictObject({ ...provenanceFields, type: z.literal('agent-summary') }),
]);

export const memoryInput = z.strictObject({
  scanId: uuid,
  provenance,
  contentHash: z
    .strictObject({
      algorithm: z.literal('sha256'),
      digest: z
        .string()
        .length(64)
        .regex(/^[0-9a-f]+$/),
    })
    .optional(),
  expiresAt: z.date().optional(),
});

export const storageReference = z.strictObject({
  provider: z.literal('qdrant'),
  pointId: uuid,
});

export const memoryDocument = memoryInput
  .extend({
    _id: uuid,
    trust: z.literal('UNTRUSTED'),
    status: z.enum(MEMORY_STATUSES),
    createdAt: z.date(),
    updatedAt: z.date(),
    quarantineReason: z.enum(MEMORY_QUARANTINE_REASONS).optional(),
    deletedAt: z.date().optional(),
    semanticStorage: storageReference.optional(),
  })
  .refine(
    (record) =>
      record.createdAt <= record.updatedAt &&
      (record.expiresAt === undefined || record.expiresAt > record.createdAt) &&
      (record.status !== 'EXPIRED' ||
        (record.expiresAt !== undefined && record.expiresAt <= record.updatedAt)) &&
      (record.status !== 'ACTIVE' || record.quarantineReason === undefined) &&
      (record.status !== 'QUARANTINED' || record.quarantineReason !== undefined) &&
      (record.status === 'DELETED'
        ? record.deletedAt !== undefined &&
          record.deletedAt.getTime() === record.updatedAt.getTime() &&
          (record.quarantineReason !== undefined ||
            (record.expiresAt !== undefined && record.expiresAt <= record.deletedAt))
        : record.deletedAt === undefined),
  );

export const memoryChange = z.discriminatedUnion('next', [
  z.strictObject({
    expected: z.literal('ACTIVE'),
    next: z.literal('QUARANTINED'),
    quarantineReason: z.enum(MEMORY_QUARANTINE_REASONS),
  }),
  z.strictObject({ expected: z.enum(['ACTIVE', 'QUARANTINED']), next: z.literal('EXPIRED') }),
  z.strictObject({
    expected: z.enum(['QUARANTINED', 'EXPIRED']),
    next: z.literal('DELETED'),
    contentCleanupConfirmed: z.literal(true),
  }),
]);
