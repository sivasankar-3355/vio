import {
  ASSIGNED_SCAN_WORKLOAD,
  ASSIGNMENT_SCAN_STATUSES,
  INTERNAL_API_ERRORS,
  SCAN_ACTION_IDS,
  type OperationScopeRequest,
  type AuthoritativeScanScopeResponse,
  type InternalApiErrorResponse,
  type ScanInitiationRequest,
  type ScanTransitionResponse,
  type SnapshotBindingRequest,
  type SnapshotBindingResponse,
  type VerifiedScanAssignment,
  type VerifyScanAssignmentRequest,
} from '@vio/shared-types';
import { z } from 'zod';
import { assignmentCredential } from '../scans/assignment-credentials';
import { gitCommitSha, scanIdentifier, scanScopeSchema, scanStatus } from '../scans/scan-policy';

const scanTarget = z.strictObject({ scanId: scanIdentifier });
const snapshotReference = z.strictObject({
  commitSha: gitCommitSha,
  artifactId: z
    .string()
    .min(1)
    .max(256)
    .refine((value) => !/[^!-~]/.test(value)),
});
const bindingReference = snapshotReference.extend({ artifactId: scanIdentifier });

export const authoritativeScanScopeResponse = scanScopeSchema.extend({
  ...scanTarget.shape,
  status: scanStatus,
  snapshot: snapshotReference.optional(),
}) satisfies z.ZodType<AuthoritativeScanScopeResponse>;

export { scanTransitionRequest } from '../scans/scan-policy';

export const scanTransitionResponse = scanTarget.extend({
  status: scanStatus,
}) satisfies z.ZodType<ScanTransitionResponse>;

export const snapshotBindingRequest = bindingReference.extend({
  checkoutExecutionId: scanIdentifier,
}) satisfies z.ZodType<SnapshotBindingRequest>;

export const snapshotBindingResponse = scanTarget.extend({
  snapshot: bindingReference,
}) satisfies z.ZodType<SnapshotBindingResponse>;

export const scanInitiationRequest = scanTarget satisfies z.ZodType<ScanInitiationRequest>;

export const internalApiErrorResponse = z.strictObject({
  error: z
    .strictObject({
      code: z.custom<keyof typeof INTERNAL_API_ERRORS>(
        (value) => typeof value === 'string' && Object.hasOwn(INTERNAL_API_ERRORS, value),
      ),
      message: z.literal(Object.values(INTERNAL_API_ERRORS)),
      requestId: scanIdentifier,
    })
    .refine(({ code, message }) => INTERNAL_API_ERRORS[code] === message),
}) satisfies z.ZodType<InternalApiErrorResponse>;

export const verifyScanAssignmentRequest = z.strictObject({
  workloadId: z.literal(ASSIGNED_SCAN_WORKLOAD),
  assignmentCredential,
}) satisfies z.ZodType<VerifyScanAssignmentRequest>;

export const verifiedScanAssignment = authoritativeScanScopeResponse.extend({
  assignmentId: scanIdentifier,
  workloadId: z.literal(ASSIGNED_SCAN_WORKLOAD),
  assignmentExpiresAt: z.iso.datetime({ precision: 3 }),
  status: z.enum(ASSIGNMENT_SCAN_STATUSES),
}) satisfies z.ZodType<VerifiedScanAssignment>;

export const operationScopeRequest = z.strictObject({
  assignmentId: scanIdentifier,
  workloadId: z.literal(ASSIGNED_SCAN_WORKLOAD),
  action: z.enum(SCAN_ACTION_IDS),
}) satisfies z.ZodType<OperationScopeRequest>;
