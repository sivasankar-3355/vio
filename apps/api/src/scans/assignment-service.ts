import { randomUUID } from 'node:crypto';
import type { ScanAssignmentHandoff, VerifiedScanAssignment } from '@vio/shared-types';
import { AppError } from '../errors/app-error';
import {
  operationScopeRequest,
  verifiedScanAssignment,
  verifyScanAssignmentRequest,
} from '../internal/scan-contracts';
import {
  generateAssignmentCredential,
  matchesAssignmentCredential,
} from './assignment-credentials';
import { assignmentLifetime, assignmentMetadata } from './assignment-policy';
import { scanIdentifier } from './scan-policy';
import type { ScanAssignmentRepository } from './scan-repository';

function denied(): AppError {
  return new AppError(403, 'FORBIDDEN', 'Operation not permitted');
}

/** Internal only. Transport must independently authenticate and authorize the issuer. */
export function createScanAssignmentService(
  scans: ScanAssignmentRepository,
  lifetimeSeconds: number,
) {
  const lifetime = assignmentLifetime.safeParse(lifetimeSeconds);
  if (!lifetime.success) throw new Error('Invalid scan assignment lifetime');

  async function readActive(scanId: string) {
    const stored = await scans.findForAssignment(scanId);
    const assignment = assignmentMetadata.safeParse(stored?.assignment);
    if (
      !stored ||
      stored.scan.scanId !== scanId ||
      !assignment.success ||
      assignment.data.status !== 'ACTIVE' ||
      assignment.data.expiresAt.getTime() <= Date.now()
    )
      throw denied();

    const { repository, allowedActions, status, snapshot } = stored.scan;
    const scope = verifiedScanAssignment.safeParse({
      scanId,
      repository,
      allowedActions,
      status,
      ...(snapshot && { snapshot }),
      assignmentId: assignment.data.assignmentId,
      workloadId: assignment.data.workloadId,
      assignmentExpiresAt: assignment.data.expiresAt.toISOString(),
    });
    if (!scope.success) throw denied();
    return { scope: scope.data, credentialHash: assignment.data.credentialHash };
  }

  return {
    async establish(scanId: string): Promise<ScanAssignmentHandoff> {
      const id = scanIdentifier.safeParse(scanId);
      if (!id.success) throw new AppError(400, 'INVALID_SCAN_ID', 'Invalid scan identifier');
      const { credential, hash } = generateAssignmentCredential();
      const expiresAt = await scans.establishAssignment(id.data, {
        assignmentId: randomUUID(),
        credentialHash: hash,
        lifetimeSeconds: lifetime.data,
      });
      return {
        scanId: id.data,
        assignmentCredential: credential,
        assignmentExpiresAt: expiresAt.toISOString(),
      };
    },
    async verify(scanId: unknown, input: unknown): Promise<VerifiedScanAssignment> {
      const id = scanIdentifier.safeParse(scanId);
      const request = verifyScanAssignmentRequest.safeParse(input);
      if (!id.success || !request.success) throw denied();

      const { scope, credentialHash } = await readActive(id.data);
      if (
        scope.workloadId !== request.data.workloadId ||
        !matchesAssignmentCredential(request.data.assignmentCredential, credentialHash)
      )
        throw denied();
      return scope;
    },
    async scopeForOperation(scanId: unknown, input: unknown): Promise<VerifiedScanAssignment> {
      const id = scanIdentifier.safeParse(scanId);
      const request = operationScopeRequest.safeParse(input);
      if (!id.success || !request.success) throw denied();

      const { scope } = await readActive(id.data);
      if (
        scope.assignmentId !== request.data.assignmentId ||
        scope.workloadId !== request.data.workloadId ||
        !scope.allowedActions.includes(request.data.action)
      )
        throw denied();
      return scope;
    },
    revoke(scanId: string, assignmentId: string) {
      return scans.revokeAssignment(scanId, assignmentId);
    },
  };
}
