import {
  ASSIGNED_SCAN_WORKLOAD,
  ASSIGNMENT_SCAN_STATUSES,
  SCAN_ACTION_IDS,
  type VerifiedScanAssignment,
} from '@vio/shared-types';
import { z } from 'zod';
import type { BootstrapAuthenticationResult } from './bootstrap/authenticate';
import { operationTokenRequest, scanIdentifier } from './token-request';

export const assignmentResponse = z.strictObject({
  scanId: scanIdentifier,
  assignmentId: scanIdentifier,
  workloadId: z.literal(ASSIGNED_SCAN_WORKLOAD),
  status: z.enum(ASSIGNMENT_SCAN_STATUSES),
  assignmentExpiresAt: z.iso.datetime({ precision: 3 }),
  repository: z
    .strictObject({
      canonicalUrl: z.string().max(200),
      owner: z
        .string()
        .max(39)
        .regex(/^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$/),
      repository: z
        .string()
        .min(1)
        .max(100)
        .regex(/^[A-Za-z0-9_.-]+$/),
    })
    .refine(
      ({ canonicalUrl, owner, repository }) =>
        !/[^A-Za-z0-9_.-]/.test(repository) &&
        !repository.toLowerCase().endsWith('.git') &&
        canonicalUrl === `https://github.com/${owner}/${repository}` &&
        URL.parse(canonicalUrl)?.href === canonicalUrl,
    ),
  allowedActions: z
    .array(z.enum(SCAN_ACTION_IDS))
    .length(SCAN_ACTION_IDS.length)
    .refine((actions) => actions.every((action, index) => action === SCAN_ACTION_IDS[index])),
  snapshot: z
    .strictObject({
      commitSha: z
        .string()
        .length(40)
        .regex(/^[0-9a-f]{40}$/),
      artifactId: z
        .string()
        .min(1)
        .max(256)
        .refine((value) => !/[^!-~]/.test(value)),
    })
    .optional(),
}) satisfies z.ZodType<VerifiedScanAssignment>;

/** Call only with TokenReview output and the response to verification of this exact request. */
export function prepareCredentialIssuance(
  identity: BootstrapAuthenticationResult,
  request: unknown,
  verifiedAssignment: unknown,
) {
  const operation = operationTokenRequest.safeParse(request);
  const verified = assignmentResponse.safeParse(verifiedAssignment);
  if (
    identity.outcome !== 'authenticated' ||
    !operation.success ||
    !verified.success ||
    verified.data.workloadId !== identity.workloadId ||
    verified.data.scanId !== operation.data.scanId ||
    Date.parse(verified.data.assignmentExpiresAt) <= Date.now() ||
    !verified.data.allowedActions.includes(operation.data.action) ||
    (operation.data.action !== 'repository-checkout' && !verified.data.snapshot)
  ) {
    throw new Error('Operation issuance prerequisites not satisfied');
  }

  return {
    workloadId: identity.workloadId,
    assignmentStatus: 'ACTIVE' as const,
    assignment: verified.data,
    scanId: operation.data.scanId,
    audience: operation.data.audience,
    action: operation.data.action,
  };
}
