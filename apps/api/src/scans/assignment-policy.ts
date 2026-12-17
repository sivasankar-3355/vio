import { ASSIGNED_SCAN_WORKLOAD, ASSIGNMENT_STATUSES } from '@vio/shared-types';
import { z } from 'zod';
import { credentialHash } from './assignment-credentials';
import { scanIdentifier } from './scan-policy';

export const assignmentLifetime = z.number().int().min(60).max(3600);
export const assignmentSeed = z.strictObject({
  assignmentId: scanIdentifier,
  credentialHash,
  lifetimeSeconds: assignmentLifetime,
});

export const assignmentExpiryProjection = z.object({
  assignment: z.object({ expiresAt: z.date() }),
});

export const assignmentMetadata = z
  .strictObject({
    assignmentId: scanIdentifier,
    workloadId: z.literal(ASSIGNED_SCAN_WORKLOAD),
    credentialHash,
    status: z.enum(ASSIGNMENT_STATUSES),
    assignedAt: z.date(),
    expiresAt: z.date(),
    revokedAt: z.date().optional(),
  })
  .refine(
    ({ assignedAt, expiresAt, status, revokedAt }) =>
      expiresAt > assignedAt &&
      (status === 'REVOKED' ? revokedAt !== undefined && revokedAt >= assignedAt : !revokedAt),
  );

export type AssignmentMetadata = z.infer<typeof assignmentMetadata>;
