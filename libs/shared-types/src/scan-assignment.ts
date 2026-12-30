import type { AuthoritativeScanScopeResponse, ExecutionId, ScanActionId, ScanId } from './index';

export const ASSIGNED_SCAN_WORKLOAD = 'orchestrator';
export const ASSIGNMENT_SCAN_STATUSES = Object.freeze(['INITIALIZING', 'RUNNING'] as const);
export const ASSIGNMENT_STATUSES = Object.freeze(['ACTIVE', 'REVOKED', 'EXPIRED'] as const);

// 32 bytes encoded without padding. Base64URL's final sextet has two zero bits.
export const ASSIGNMENT_CREDENTIAL_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

export interface ScanAssignmentHandoff {
  readonly scanId: ScanId;
  readonly assignmentCredential: string;
  readonly assignmentExpiresAt: string;
}

export interface VerifyScanAssignmentRequest {
  readonly workloadId: typeof ASSIGNED_SCAN_WORKLOAD;
  readonly assignmentCredential: string;
}

export interface VerifiedScanAssignment extends AuthoritativeScanScopeResponse {
  readonly assignmentId: string;
  readonly workloadId: typeof ASSIGNED_SCAN_WORKLOAD;
  readonly assignmentExpiresAt: string;
  readonly status: (typeof ASSIGNMENT_SCAN_STATUSES)[number];
}

export const OPERATION_SCOPE_ROUTE = '/internal/v1/scans/:scanId/assignment/scope';
export const GATEWAY_BOOTSTRAP_REVIEW_ROUTE = '/internal/v1/bootstrap/gateway/review';
export const SCAN_INITIATION_ROUTE = '/internal/v1/scans/initiate';

export interface OperationScopeRequest {
  readonly assignmentId: string;
  readonly workloadId: typeof ASSIGNED_SCAN_WORKLOAD;
  readonly action: ScanActionId;
}

export const DISPATCHER_SCOPE_ROUTE = '/internal/v1/scans/:scanId/execution/scope';

export interface DispatcherScopeRequest extends OperationScopeRequest {
  readonly executionId: ExecutionId;
}

export interface DispatcherScopeResponse extends Omit<VerifiedScanAssignment, 'allowedActions'> {
  readonly executionId: ExecutionId;
  readonly action: ScanActionId;
}

export const ASSIGNMENT_HANDOFF_VERIFY_ROUTE =
  '/internal/v1/scans/:scanId/assignment/handoff/verify';
