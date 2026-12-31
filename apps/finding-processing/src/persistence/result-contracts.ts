import { SCA_OUTCOMES } from '@vio/scanner-sdk';
import { z } from 'zod';
import { scannerWorkerAuthority } from '../scanner-worker-auth';

export const receiptBinding = scannerWorkerAuthority.pick({
  assignmentId: true,
  attempt: true,
  jobUid: true,
  podUid: true,
  snapshot: true,
  expiresAt: true,
});

export const resultReceipt = receiptBinding
  .extend({ acceptedAt: z.date() })
  .refine(({ acceptedAt, expiresAt }) => +acceptedAt < Date.parse(expiresAt));

export const resultSummary = z.strictObject({
  outcome: z.enum(['processed', 'partial', 'unsupported', 'failed']),
  scannedFiles: z.int().min(0).max(2000),
  omittedFiles: z.int().min(0).max(2000),
  findingCount: z.int().min(0).max(250),
  scannerOutcome: z.enum(SCA_OUTCOMES).optional(),
});

export const resultAuthority = scannerWorkerAuthority
  .safeExtend({
    status: z.enum(['RUNNING', 'COMPLETED', 'FAILED', 'TIMED_OUT']),
    startedAt: z.iso.datetime({ precision: 3 }),
    completedAt: z.iso.datetime({ precision: 3 }).optional(),
  })
  .refine((execution) =>
    execution.status === 'RUNNING'
      ? !execution.completedAt
      : !!execution.completedAt && execution.startedAt <= execution.completedAt,
  );
