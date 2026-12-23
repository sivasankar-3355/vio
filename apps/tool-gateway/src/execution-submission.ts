import { createHash } from 'node:crypto';
import type { PublishExecution } from '@vio/queue';
import { SCAN_ACTION_IDS, type ScanActionId, type VerifiedScanAssignment } from '@vio/shared-types';
import {
  AuthorizationStoreError,
  type createExecutionAuthorizationRepository,
} from './persistence/execution-authorizations';

const dispatchWindowMs = 120_000;
const maxConcurrentSubmissions = 4;

export const registeredOperations = Object.freeze(
  SCAN_ACTION_IDS.map((action) =>
    Object.freeze({
      action,
      workerType: action,
      requiresSnapshot: action !== 'repository-checkout',
    }),
  ),
);

export type ApprovedSubmission = Readonly<{
  current: VerifiedScanAssignment;
  action: ScanActionId;
  idempotencyKey: string;
  decisionRequestId: string;
  credentialExpiresAt: number;
}>;

export function createExecutionSubmission(
  repository: Pick<ReturnType<typeof createExecutionAuthorizationRepository>, 'recordApproved'>,
  publish: PublishExecution,
  availableWorkers: ReadonlySet<ScanActionId>,
) {
  const available = new Set(availableWorkers);
  let inFlight = 0;
  return async ({
    current,
    action,
    idempotencyKey,
    decisionRequestId,
    credentialExpiresAt,
  }: ApprovedSubmission) => {
    const registration = registeredOperations.find((entry) => entry.action === action);
    // Terraform remains denied until verified inventory can reach the existing policy.
    if (!registration || action === 'iac' || !available.has(registration.workerType))
      return { outcome: 'unavailable' } as const;
    if (inFlight >= maxConcurrentSubmissions) return { outcome: 'busy' } as const;
    inFlight++;
    try {
      const authorizedAt = new Date();
      const assignmentExpiry = Date.parse(current.assignmentExpiresAt);
      const expiresAt = new Date(Math.min(+authorizedAt + dispatchWindowMs, assignmentExpiry));
      const snapshot = registration.requiresSnapshot ? current.snapshot : undefined;
      if (
        +expiresAt <= +authorizedAt ||
        credentialExpiresAt * 1000 <= +authorizedAt ||
        Boolean(snapshot) !== registration.requiresSnapshot
      )
        return { outcome: 'expired' } as const;

      const requestHash = createHash('sha256')
        .update(
          JSON.stringify([
            current.scanId,
            current.assignmentId,
            current.workloadId,
            action,
            current.repository.canonicalUrl,
            snapshot?.commitSha ?? null,
            snapshot?.artifactId ?? null,
          ]),
        )
        .digest('hex');
      const grant = await repository.recordApproved({
        scanId: current.scanId,
        action,
        workerType: registration.workerType,
        repository: current.repository,
        ...(snapshot && { snapshot }),
        requestingWorkload: current.workloadId,
        authorizedAt,
        expiresAt,
        idempotencyKey,
        approval: { assignmentId: current.assignmentId, decisionRequestId, requestHash },
      });
      if (+grant.expiresAt <= Date.now() || credentialExpiresAt * 1000 <= Date.now())
        return { outcome: 'expired' } as const;
      try {
        await publish(grant.executionId);
      } catch {
        return { outcome: 'publish-failed', executionId: grant.executionId } as const;
      }
      return { outcome: 'accepted', executionId: grant.executionId } as const;
    } catch (error) {
      if (
        error instanceof AuthorizationStoreError &&
        error.code === 'EXECUTION_IDEMPOTENCY_CONFLICT'
      )
        return { outcome: 'conflict' } as const;
      return { outcome: 'unavailable' } as const;
    } finally {
      inFlight--;
    }
  };
}
