import { isDeepStrictEqual } from 'node:util';
import { parseGitHubRepositoryUrl } from '@vio/repository-utils';
import {
  ASSIGNED_SCAN_WORKLOAD,
  ASSIGNMENT_SCAN_STATUSES,
  SCAN_ACTION_IDS,
} from '@vio/shared-types';
import { z } from 'zod';

export const executionId = z.uuidv4().refine((id) => id === id.toLowerCase());
const action = z.enum(SCAN_ACTION_IDS);
const repository = z
  .strictObject({
    canonicalUrl: z.string().max(200),
    owner: z.string(),
    repository: z.string(),
  })
  .refine((input) => isDeepStrictEqual(parseGitHubRepositoryUrl(input.canonicalUrl), input));
const snapshot = z.strictObject({
  commitSha: z.string().regex(/^[a-f0-9]{40}$/),
  artifactId: executionId,
});

export const grantFields = z.strictObject({
  scanId: executionId,
  action,
  workerType: action,
  repository,
  snapshot: snapshot.optional(),
  authorizedAt: z.date(),
  expiresAt: z.date(),
  requestingWorkload: z.literal(ASSIGNED_SCAN_WORKLOAD),
  approval: z.strictObject({ assignmentId: executionId }),
});
export const dispatchGrant = grantFields
  .extend({ executionId })
  .refine(
    (grant) =>
      grant.action === grant.workerType &&
      (grant.action === 'repository-checkout') === (grant.snapshot === undefined) &&
      grant.expiresAt > grant.authorizedAt,
  );
export type DispatchGrant = z.infer<typeof dispatchGrant>;

export const currentScope = z.strictObject({
  executionId,
  scanId: executionId,
  assignmentId: executionId,
  action,
  workloadId: z.literal(ASSIGNED_SCAN_WORKLOAD),
  status: z.enum(ASSIGNMENT_SCAN_STATUSES),
  assignmentExpiresAt: z.iso.datetime({ precision: 3 }),
  repository,
  snapshot: snapshot.optional(),
});
