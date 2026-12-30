import {
  SCAN_ACTION_IDS,
  WORKER_SERVICE_ACCOUNTS,
  type ActiveWorkerExecution,
} from '@vio/shared-types';
import { z } from 'zod';
import { isServiceAccountToken } from './authenticate';
import { reviewServiceAccountToken } from './token-review';

const audience = 'vio-workload-identity-issuer';
const workerUsernames = new Set(
  Object.values(WORKER_SERVICE_ACCOUNTS).map(
    (account) => `system:serviceaccount:vio-workers:${account}`,
  ),
);
const uuid = z.uuidv4().refine((id) => id === id.toLowerCase());
export const workerBindingRequest = z.strictObject({
  executionId: uuid,
  scanId: uuid,
  attempt: z.number().int().min(1).max(9),
  jobUid: z.uuid(),
});
export const activeWorkerExecution = workerBindingRequest.extend({
  action: z.enum(SCAN_ACTION_IDS),
  serviceAccount: z.string(),
  podUid: z.uuid(),
  expiresAt: z.iso.datetime({ precision: 3 }),
  snapshot: z
    .strictObject({ commitSha: z.string().regex(/^[a-f0-9]{40}$/), artifactId: uuid })
    .optional(),
});
const reviewResponse = z.object({
  apiVersion: z.literal('authentication.k8s.io/v1'),
  kind: z.literal('TokenReview'),
  status: z.object({
    authenticated: z.literal(true),
    audiences: z.tuple([z.literal(audience)]),
    error: z.literal('').optional(),
    user: z.object({
      username: z.string(),
      uid: z.uuid(),
      groups: z
        .array(z.string())
        .refine((groups) =>
          [
            'system:authenticated',
            'system:serviceaccounts',
            'system:serviceaccounts:vio-workers',
          ].every((group) => groups.includes(group)),
        ),
      extra: z.object({ 'authentication.kubernetes.io/pod-uid': z.tuple([z.uuid()]) }),
    }),
  }),
});

/** Checks an execution binding only. This function has no credential issuance capability. */
export function createWorkerBindingVerifier(
  readActiveExecution: (id: string) => Promise<unknown>,
  review = reviewServiceAccountToken,
) {
  return async (token: unknown, input: unknown): Promise<ActiveWorkerExecution | null> => {
    const parsed = workerBindingRequest.safeParse(input);
    if (!parsed.success || !isServiceAccountToken(token)) return null;
    try {
      const identity = reviewResponse.safeParse(await review(token, audience));
      if (!identity.success) return null;
      const user = identity.data.status.user;
      if (!workerUsernames.has(user.username)) return null;
      const result = activeWorkerExecution.safeParse(
        await readActiveExecution(parsed.data.executionId),
      );
      if (!result.success) return null;
      const current = result.data;
      if (
        current.serviceAccount !== WORKER_SERVICE_ACCOUNTS[current.action] ||
        (current.action === 'repository-checkout') !== (current.snapshot === undefined) ||
        user.username !== `system:serviceaccount:vio-workers:${current.serviceAccount}` ||
        user.extra['authentication.kubernetes.io/pod-uid'][0] !== current.podUid ||
        current.executionId !== parsed.data.executionId ||
        current.scanId !== parsed.data.scanId ||
        current.jobUid !== parsed.data.jobUid ||
        current.attempt !== parsed.data.attempt ||
        Date.parse(current.expiresAt) <= Date.now()
      )
        return null;
      return current;
    } catch {
      return null;
    }
  };
}
