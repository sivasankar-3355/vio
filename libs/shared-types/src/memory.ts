import type {
  ArtifactChecksum,
  ExecutionId,
  FindingId,
  ScanId,
  SnapshotReference,
  WorkloadIdentity,
} from './index';

export type MemoryId = string;
export const MEMORY_SOURCE_TYPES = Object.freeze([
  'repository-intelligence',
  'scanner-observation',
  'normalized-finding',
  'agent-summary',
] as const);
export type MemorySourceType = (typeof MEMORY_SOURCE_TYPES)[number];

export type MemoryProvenance = Readonly<{ workloadId: WorkloadIdentity; derivedFrom?: MemoryId }> &
  (
    | Readonly<{ type: 'repository-intelligence'; snapshot?: SnapshotReference }>
    | Readonly<{ type: 'scanner-observation'; executionId?: ExecutionId }>
    | Readonly<{ type: 'normalized-finding'; findingId?: FindingId }>
    | Readonly<{ type: 'agent-summary' }>
  );

export type MemoryTrustClassification = 'UNTRUSTED';
export const MEMORY_STATUSES = Object.freeze([
  'ACTIVE',
  'QUARANTINED',
  'EXPIRED',
  'DELETED',
] as const);
export type MemoryStatus = (typeof MEMORY_STATUSES)[number];
export type MemoryContentIntegrity = ArtifactChecksum;
export const MEMORY_QUARANTINE_REASONS = Object.freeze([
  'INTEGRITY_FAILURE',
  'UNSAFE_CONTENT',
  'INVALID_PROVENANCE',
] as const);
export type MemoryQuarantineReason = (typeof MEMORY_QUARANTINE_REASONS)[number];

/** Internal service contract. Dataset configuration and credentials are supplied separately. */
export interface SemanticStorageReference {
  readonly provider: 'qdrant';
  readonly pointId: string;
}

export interface MemoryMetadata {
  readonly memoryId: MemoryId;
  readonly scanId: ScanId;
  readonly provenance: MemoryProvenance;
  readonly trust: MemoryTrustClassification;
  readonly contentHash?: MemoryContentIntegrity;
  readonly status: MemoryStatus;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly expiresAt?: Date;
  readonly quarantineReason?: MemoryQuarantineReason;
  readonly deletedAt?: Date;
}
