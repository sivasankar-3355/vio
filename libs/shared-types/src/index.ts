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
