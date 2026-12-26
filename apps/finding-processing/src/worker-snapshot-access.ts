import type { ActiveWorkerExecution, WorkerExecutionBinding } from '@vio/shared-types';

interface VerifiedSnapshotArtifact {
  readonly scanId: string;
  readonly artifactId: string;
  readonly commitSha: string;
  readonly type: 'repository-snapshot';
  readonly status: 'AVAILABLE';
}

export function matchesCurrentWorker(
  claims: WorkerExecutionBinding,
  active: ActiveWorkerExecution | null,
): active is ActiveWorkerExecution {
  return Boolean(
    active &&
    Date.parse(active.expiresAt) > Date.now() &&
    claims.executionId === active.executionId &&
    claims.scanId === active.scanId &&
    claims.attempt === active.attempt &&
    claims.serviceAccount === active.serviceAccount &&
    claims.jobUid === active.jobUid &&
    claims.podUid === active.podUid,
  );
}

/** Apply only after credential validation and an independent current execution and artifact lookup. */
export function matchesWorkerSnapshot(
  claims: WorkerExecutionBinding,
  active: ActiveWorkerExecution | null,
  artifact: VerifiedSnapshotArtifact,
): boolean {
  return Boolean(
    matchesCurrentWorker(claims, active) &&
    active.snapshot &&
    active.action !== 'repository-checkout' &&
    artifact.status === 'AVAILABLE' &&
    artifact.type === 'repository-snapshot' &&
    artifact.scanId === active.scanId &&
    artifact.artifactId === active.snapshot.artifactId &&
    artifact.commitSha === active.snapshot.commitSha,
  );
}
