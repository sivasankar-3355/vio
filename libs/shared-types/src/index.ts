/** Worker operation identifiers used by the API-owned assessment scope. */
export const SCAN_ACTION_IDS = Object.freeze([
  'repository-checkout',
  'sast',
  'sca',
  'secrets',
  'api-security',
  'container',
  'iac',
  'ai-security',
] as const);

export type ScanActionId = (typeof SCAN_ACTION_IDS)[number];
export type WorkerId = ScanActionId;

/** Checkout produces a repository snapshot and has no vulnerability findings. */
export type RepositoryCheckoutWorkerId = (typeof SCAN_ACTION_IDS)[0];
export type ScannerId = Exclude<WorkerId, RepositoryCheckoutWorkerId>;

export type ScanId = string;

export interface RepositoryIdentity {
  readonly canonicalUrl: string;
  readonly owner: string;
  readonly repository: string;
}

export interface ScanScope {
  readonly repository: RepositoryIdentity;
  readonly allowedActions: readonly ScanActionId[];
}

export const SCAN_STATUSES = Object.freeze([
  'ACCEPTED',
  'INITIALIZING',
  'RUNNING',
  'CANCELLING',
  'CANCELLED',
  'COMPLETED',
  'PARTIALLY_COMPLETED',
  'FAILED',
] as const);

export type ScanStatus = (typeof SCAN_STATUSES)[number];

export interface SnapshotReference {
  readonly commitSha: string;
  readonly artifactId: string;
}

/** Common severity vocabulary, independent of any scanner's original severity. */
export type VulnerabilitySeverity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export type ExecutionId = string;

/** A reference to load and independently verify before dispatch. */
export interface ApprovedOperationReference {
  readonly executionId: ExecutionId;
}

export interface ExecutionAuthorization extends ApprovedOperationReference {
  readonly scanId: ScanId;
  readonly action: ScanActionId;
  readonly workerType: WorkerId;
  readonly repository: RepositoryIdentity;
  readonly snapshot?: SnapshotReference;
  readonly requestingWorkload: string;
  readonly authorizedAt: Date;
  readonly expiresAt: Date;
  readonly idempotencyKey: string;
}

export const EXECUTION_STATUSES = Object.freeze([
  'QUEUED',
  'DISPATCHING',
  'RUNNING',
  'COMPLETED',
  'FAILED',
  'TIMED_OUT',
  'CANCELLED',
] as const);

export type ExecutionStatus = (typeof EXECUTION_STATUSES)[number];

export const EXECUTION_FAILURE_CODES = Object.freeze([
  'DISPATCH_FAILED',
  'WORKER_FAILED',
  'DEADLINE_EXCEEDED',
] as const);

export type ExecutionFailureCode = (typeof EXECUTION_FAILURE_CODES)[number];

export interface WorkerJobReference {
  readonly namespace: string;
  readonly name: string;
  readonly uid: string;
}

export interface ExecutionState extends ApprovedOperationReference {
  readonly status: ExecutionStatus;
  readonly attemptCount: number;
  readonly claimedAt?: Date;
  readonly job?: WorkerJobReference;
  readonly startedAt?: Date;
  readonly completedAt?: Date;
  readonly updatedAt: Date;
  readonly failureCode?: ExecutionFailureCode;
}
