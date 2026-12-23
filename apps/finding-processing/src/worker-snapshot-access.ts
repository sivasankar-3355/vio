import type { ActiveWorkerExecution, WorkerExecutionBinding } from '@vio/shared-types';

interface VerifiedSnapshotArtifact {
  readonly scanId: string;
  readonly artifactId: string;
  readonly commitSha: string;
  readonly type: 'repository-snapshot';
  readonly status: 'AVAILABLE';
}

/** Apply only after credential validation and an independent current execution and artifact lookup. */
export function matchesWorkerSnapshot(
  claims: WorkerExecutionBinding,
  active: ActiveWorkerExecution | null,
  artifact: VerifiedSnapshotArtifact,
): boolean {
  return Boolean(
    active?.snapshot &&
    Date.parse(active.expiresAt) > Date.now() &&
    claims.executionId === active.executionId &&
    claims.scanId === active.scanId &&
    claims.attempt === active.attempt &&
    claims.serviceAccount === active.serviceAccount &&
    claims.jobUid === active.jobUid &&
    claims.podUid === active.podUid &&
    active.action !== 'repository-checkout' &&
    artifact.status === 'AVAILABLE' &&
    artifact.type === 'repository-snapshot' &&
    artifact.scanId === active.scanId &&
    artifact.artifactId === active.snapshot.artifactId &&
    artifact.commitSha === active.snapshot.commitSha,
  );
}
