import type { ExecutionId, ScanId, ScanScope, ScanStatus, SnapshotReference } from './index';

export interface AuthoritativeScanScopeResponse extends ScanScope {
  readonly scanId: ScanId;
  readonly status: ScanStatus;
  readonly snapshot?: SnapshotReference;
}

export interface ScanTransitionRequest {
  readonly expected: ScanStatus;
  readonly next: ScanStatus;
}

export interface ScanTransitionResponse {
  readonly scanId: ScanId;
  readonly status: ScanStatus;
}

export interface SnapshotBindingRequest extends SnapshotReference {
  readonly checkoutExecutionId: ExecutionId;
}

export interface SnapshotBindingResponse {
  readonly scanId: ScanId;
  readonly snapshot: SnapshotReference;
}

export interface ScanInitiationRequest {
  readonly scanId: ScanId;
}

/** Receivers select these literals and generate their own request correlation ID. */
export const INTERNAL_API_ERRORS = Object.freeze({
  VALIDATION_ERROR: 'Invalid request',
  UNAUTHENTICATED: 'Workload authentication required',
  FORBIDDEN: 'Operation not permitted',
  SCAN_NOT_FOUND: 'Scan not found',
  SCAN_STATE_CONFLICT: 'Scan state has changed',
  SNAPSHOT_CONFLICT: 'Snapshot binding conflict',
  SERVICE_UNAVAILABLE: 'Required service unavailable',
  INTERNAL_ERROR: 'Internal server error',
} as const);

export interface InternalApiErrorResponse {
  readonly error: {
    readonly code: keyof typeof INTERNAL_API_ERRORS;
    readonly message: (typeof INTERNAL_API_ERRORS)[keyof typeof INTERNAL_API_ERRORS];
    readonly requestId: string;
  };
}
