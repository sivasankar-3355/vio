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

export type ArtifactId = string;

export interface SnapshotReference {
  readonly commitSha: string;
  readonly artifactId: ArtifactId;
}

/** Checkout association prepared for the API Gateway's future scan binding. */
export interface RepositorySnapshot extends SnapshotReference {
  readonly scanId: ScanId;
  readonly checkoutExecutionId: ExecutionId;
  readonly repository: RepositoryIdentity;
  readonly createdAt: Date;
}

export const ARTIFACT_TYPES = Object.freeze(['repository-snapshot', 'scanner-report'] as const);
export type ArtifactType = (typeof ARTIFACT_TYPES)[number];

export const ARTIFACT_STATUSES = Object.freeze([
  'UPLOADING',
  'VALIDATING',
  'AVAILABLE',
  'REJECTED',
  'EXPIRED',
  'DELETED',
] as const);
export type ArtifactStatus = (typeof ARTIFACT_STATUSES)[number];

export const ARTIFACT_FAILURE_CODES = Object.freeze([
  'UPLOAD_INTERRUPTED',
  'INTEGRITY_MISMATCH',
  'INVALID_CONTENT',
  'SIZE_LIMIT_EXCEEDED',
] as const);
export type ArtifactFailureCode = (typeof ARTIFACT_FAILURE_CODES)[number];

export interface ArtifactChecksum {
  readonly algorithm: 'sha256';
  readonly digest: string;
}

export interface ArtifactSize {
  readonly storedBytes: number;
  readonly expandedBytes?: number;
  readonly fileCount?: number;
}

/** Common severity vocabulary, independent of any scanner's original severity. */
export const VULNERABILITY_SEVERITIES = Object.freeze([
  'critical',
  'high',
  'medium',
  'low',
  'informational',
] as const);
export type VulnerabilitySeverity = (typeof VULNERABILITY_SEVERITIES)[number];

export type ExecutionId = string;
export type WorkloadIdentity = string;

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
  readonly requestingWorkload: WorkloadIdentity;
  readonly authorizedAt: Date;
  readonly expiresAt: Date;
  readonly idempotencyKey: string;
  /** Present on grants submitted through the assignment-aware operation receiver. */
  readonly approval?: Readonly<{
    assignmentId: string;
    requestHash: string;
    decisionRequestId: string;
  }>;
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
  readonly podUid?: string;
}

export interface ExecutionState extends ApprovedOperationReference {
  readonly status: ExecutionStatus;
  readonly attemptCount: number;
  readonly claimedAt?: Date;
  readonly deadlineAt?: Date;
  readonly job?: WorkerJobReference;
  readonly startedAt?: Date;
  readonly completedAt?: Date;
  readonly updatedAt: Date;
  readonly failureCode?: ExecutionFailureCode;
}

export type FindingId = string;
export type RemediationId = string;
export type FindingCategory = ScannerId;
export type FindingFingerprint = string;

/** Null represents a finding for which normalized severity is unavailable. */
export type FindingSeverity = VulnerabilitySeverity | null;

export const FINDING_CONFIDENCES = Object.freeze(['high', 'medium', 'low', 'unknown'] as const);
export type FindingConfidence = (typeof FINDING_CONFIDENCES)[number];

export interface ScannerProvenance {
  readonly scannerId: ScannerId;
  readonly scannerVersion?: string;
  readonly ruleId?: string;
  readonly rulesetVersion?: string;
  readonly vulnerabilityDatabaseVersion?: string;
  readonly detectedAt?: Date;
}

export interface VulnerabilityClassification {
  readonly cve?: readonly string[];
  readonly cwe?: readonly string[];
  readonly ghsa?: readonly string[];
  readonly osv?: readonly string[];
  readonly owasp?: readonly string[];
  readonly cvss?: {
    readonly version: '2.0' | '3.0' | '3.1' | '4.0';
    readonly score: number;
    readonly vector: string;
  };
}

export interface FileLocation {
  readonly path: string;
  readonly startLine?: number;
  readonly endLine?: number;
  readonly startColumn?: number;
  readonly endColumn?: number;
}

export type SourceLocation = FileLocation & { readonly startLine: number };
export type FindingLocation =
  | { readonly kind: 'source'; readonly file: SourceLocation }
  | {
      readonly kind: 'dependency';
      readonly ecosystem: string;
      readonly packageName: string;
      readonly installedVersion: string;
      readonly manifest: FileLocation;
      readonly fixedVersion?: string;
    }
  | {
      readonly kind: 'secret';
      readonly secretType: string;
      readonly file: SourceLocation;
      readonly scannerFingerprint?: string;
    }
  | {
      readonly kind: 'api';
      readonly endpoint: string;
      readonly method:
        | 'GET'
        | 'HEAD'
        | 'POST'
        | 'PUT'
        | 'PATCH'
        | 'DELETE'
        | 'OPTIONS'
        | 'TRACE'
        | 'CONNECT';
      readonly file: FileLocation;
    }
  | {
      readonly kind: 'container';
      readonly file: FileLocation;
      readonly image?: string;
      readonly imageDigest?: string;
      readonly package?: { readonly name: string; readonly version: string };
    }
  | {
      readonly kind: 'iac';
      readonly file: FileLocation;
      readonly resourceType: string;
      readonly resourceId: string;
      readonly policyId: string;
    }
  | {
      readonly kind: 'ai';
      readonly componentId: string;
      readonly ruleId: string;
      readonly file: FileLocation;
    };

export type FindingEvidence =
  | { readonly kind: 'source-snippet' | 'configuration'; readonly text: string }
  | { readonly kind: 'vulnerability'; readonly classification: VulnerabilityClassification }
  | { readonly kind: 'artifact'; readonly artifactId: ArtifactId }
  | { readonly kind: 'redacted-secret'; readonly text: '[REDACTED]' };

export interface RiskAssessment {
  readonly priority: VulnerabilitySeverity;
  readonly score?: number;
  readonly evaluationVersion: string;
  readonly evaluatedAt: Date;
  readonly factors?: {
    readonly cvssScore?: number;
    readonly confidence?: FindingConfidence;
    readonly exploitability?: 'confirmed' | 'unverified';
    readonly exposure?: 'confirmed' | 'unverified';
    readonly assetImportance?: 'high' | 'medium' | 'low';
  };
}

export interface SecurityFinding {
  readonly findingId: FindingId;
  readonly scanId: ScanId;
  readonly executionId: ExecutionId;
  readonly snapshot: SnapshotReference;
  readonly category: FindingCategory;
  readonly title: string;
  readonly description: string;
  readonly severity: FindingSeverity;
  readonly originalSeverity?: string;
  readonly confidence?: FindingConfidence;
  readonly provenance: ScannerProvenance;
  readonly classification?: VulnerabilityClassification;
  readonly location: FindingLocation;
  readonly evidence: readonly FindingEvidence[];
  readonly fingerprint: FindingFingerprint;
  readonly risk?: RiskAssessment;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface RemediationRecommendation {
  readonly remediationId: RemediationId;
  readonly scanId: ScanId;
  readonly findingId: FindingId;
  readonly summary: string;
  readonly recommendation: string;
  readonly location?: FileLocation;
  readonly codeExample?: { readonly language?: string; readonly text: string };
  readonly source: 'remediation-agent';
  readonly model?: { readonly provider: string; readonly name: string; readonly version?: string };
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export * from './audit';
export * from './memory';
export * from './internal-scan-api';
export * from './workload-token';
export * from './scan-assignment';

export const WORKER_SERVICE_ACCOUNTS = Object.freeze({
  'repository-checkout': 'repository-checkout-worker',
  sast: 'sast-worker',
  sca: 'sca-worker',
  secrets: 'secrets-worker',
  'api-security': 'api-security-worker',
  container: 'container-worker',
  iac: 'iac-worker',
  'ai-security': 'ai-security-worker',
} satisfies Record<WorkerId, WorkloadIdentity>);

export interface WorkerExecutionBinding extends ApprovedOperationReference {
  readonly scanId: ScanId;
  readonly attempt: number;
  readonly serviceAccount: WorkloadIdentity;
  readonly jobUid: string;
  readonly podUid: string;
}

/** Current execution facts obtained independently by trusted service code. */
export interface ActiveWorkerExecution extends WorkerExecutionBinding {
  readonly action: ScanActionId;
  readonly expiresAt: string;
  readonly snapshot?: SnapshotReference;
}

export const PROTECTED_SCANNERS = Object.freeze(['sast', 'sca'] as const);
export type ProtectedScanner = (typeof PROTECTED_SCANNERS)[number];

export function isProtectedScanner(action: ScanActionId): action is ProtectedScanner {
  return action === 'sast' || action === 'sca';
}

/** Read-only authority for isolated scanner executions. */
export interface ScannerWorkerAuthority extends ActiveWorkerExecution {
  readonly assignmentId: string;
  readonly action: ProtectedScanner;
  readonly serviceAccount: (typeof WORKER_SERVICE_ACCOUNTS)[ProtectedScanner];
  readonly snapshot: SnapshotReference;
}

// URL-safe identifiers supplied by the offline OSV advisory source.
export const OSV_ADVISORY_ID =
  /^(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}|(?:OSV|MAL)-[A-Z0-9]+(?:-[A-Z0-9]+)*)$/;
