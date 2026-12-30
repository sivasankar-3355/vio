import type { ArtifactId, ExecutionId, ScanActionId, ScanId, WorkloadIdentity } from './index';
import type { MemoryId } from './memory';

export type AuditEventId = string;

/** Event types map to one category for stable classification and indexing. */
export const AUDIT_EVENT_CATEGORIES = Object.freeze({
  'scan.lifecycle': 'scan-lifecycle',
  'workload.authentication': 'workload-authentication',
  'token.issuance': 'workload-token-issuance',
  'api.authorization': 'authorization',
  'operation.authorization': 'authorization',
  'agent.invocation': 'agent-to-agent',
  'worker.lifecycle': 'worker-execution',
  'artifact.access': 'artifact',
  'artifact.validation': 'artifact',
  'scanner.result-validation': 'scanner-result',
  'memory.access': 'memory',
  'memory.mutation': 'memory',
  'policy.failure': 'security-policy',
} as const);

export type AuditEventType = keyof typeof AUDIT_EVENT_CATEGORIES;
export type AuditEventCategory = (typeof AUDIT_EVENT_CATEGORIES)[AuditEventType];

export type AuditProducer = Readonly<{ workloadId: WorkloadIdentity; component: string }>;
/** Failed authentication can be recorded without retaining a caller-supplied identity string. */
export type AuditActor =
  | Readonly<{ verification: 'verified'; workloadId: WorkloadIdentity }>
  | Readonly<{ verification: 'unverified' }>;

export type AuditResourceReference =
  | Readonly<{ kind: 'scan'; scanId: ScanId }>
  | Readonly<{ kind: 'execution'; executionId: ExecutionId }>
  | Readonly<{ kind: 'artifact'; artifactId: ArtifactId }>
  | Readonly<{ kind: 'memory'; memoryId: MemoryId }>;

export interface AuditCorrelation {
  readonly eventId?: AuditEventId;
  readonly requestId?: string;
  readonly traceId?: string;
}

export const AUDIT_ATTEMPTED_ACTIONS = Object.freeze([
  'transition-scan',
  'authenticate-workload',
  'issue-token',
  'call-api',
  'invoke-agent',
  'transition-execution',
  'read-artifact',
  'validate-artifact',
  'validate-result',
  'read-memory',
  'mutate-memory',
  'evaluate-policy',
] as const);
export type AuditAttemptedAction = ScanActionId | (typeof AUDIT_ATTEMPTED_ACTIONS)[number];
export const AUDIT_DECISIONS = Object.freeze(['ALLOW', 'DENY'] as const);
export type AuditDecision = (typeof AUDIT_DECISIONS)[number];
export const AUDIT_REASON_CODES = Object.freeze([
  'AUTHENTICATION_FAILED',
  'INVALID_INPUT',
  'NOT_AUTHORIZED',
  'OUT_OF_SCOPE',
  'POLICY_UNAVAILABLE',
  'INTEGRITY_FAILURE',
  'INVALID_STATE',
] as const);
export type AuditReasonCode = (typeof AUDIT_REASON_CODES)[number];

export interface SecurityAuditEvent {
  readonly eventId: AuditEventId;
  readonly schemaVersion: 1;
  readonly type: AuditEventType;
  readonly category: AuditEventCategory;
  readonly producer: AuditProducer;
  readonly actor?: AuditActor;
  readonly scanId?: ScanId;
  readonly executionId?: ExecutionId;
  readonly correlation?: AuditCorrelation;
  readonly action: AuditAttemptedAction;
  readonly resource?: AuditResourceReference;
  readonly decision?: AuditDecision;
  readonly reasonCode?: AuditReasonCode;
  readonly occurredAt: Date;
  readonly recordedAt: Date;
}
