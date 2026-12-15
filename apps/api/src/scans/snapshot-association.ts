import type { ExecutionAuthorization, RepositorySnapshot } from '@vio/shared-types';
import { z } from 'zod';
import { parseGitHubRepositoryUrl } from '../validators/repository-url';

const uuid = z.uuidv4().refine((value) => value === value.toLowerCase());
const snapshotArtifact = z.strictObject({
  artifactId: uuid,
  scanId: uuid,
  executionId: uuid,
  type: z.literal('repository-snapshot'),
  status: z.literal('AVAILABLE'),
  commitSha: z
    .string()
    .length(40)
    .refine((value) => !/[^0-9a-f]/.test(value)),
  createdAt: z.date(),
  expiresAt: z.date().optional(),
});

type Checkout = Pick<
  ExecutionAuthorization,
  'scanId' | 'executionId' | 'action' | 'workerType' | 'repository' | 'snapshot'
>;

/** Prepares metadata for a future binding. The caller must independently authorize and verify
 * the checkout, the artifact source, and the current scan state before attempting any write. */
export function describeRepositorySnapshot(
  artifact: unknown,
  checkout: Checkout,
  now = new Date(),
): RepositorySnapshot | null {
  const parsed = snapshotArtifact.safeParse(artifact);
  if (!parsed.success) return null;
  const { scanId, executionId, artifactId, commitSha, createdAt, expiresAt } = parsed.data;
  const repository = parseGitHubRepositoryUrl(checkout.repository.canonicalUrl);
  if (
    !repository ||
    repository.canonicalUrl !== checkout.repository.canonicalUrl ||
    repository.owner !== checkout.repository.owner ||
    repository.repository !== checkout.repository.repository ||
    checkout.action !== 'repository-checkout' ||
    checkout.workerType !== 'repository-checkout' ||
    checkout.snapshot !== undefined ||
    checkout.scanId !== scanId ||
    checkout.executionId !== executionId ||
    (expiresAt && (expiresAt <= now || expiresAt <= createdAt))
  ) {
    return null;
  }
  return { scanId, checkoutExecutionId: executionId, repository, commitSha, artifactId, createdAt };
}
