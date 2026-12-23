import { parseGitHubRepositoryUrl } from '@vio/repository-utils';
import { SCAN_ACTION_IDS } from '@vio/shared-types';
import { z } from 'zod';

export const uuid = z.uuidv4().refine((id) => id === id.toLowerCase());
export const action = z.enum(SCAN_ACTION_IDS);

export const snapshot = z.strictObject({
  commitSha: z
    .string()
    .length(40)
    .regex(/^[0-9a-f]+$/),
  artifactId: z
    .string()
    .min(1)
    .max(256)
    .refine((value) => !/[^!-~]/.test(value)),
});

export const target = z.strictObject({
  repositoryUrl: z
    .string()
    .max(200)
    .refine((url) => parseGitHubRepositoryUrl(url)?.canonicalUrl === url),
  snapshot: snapshot.optional(),
});

export function hasOperationSnapshot(
  actionId: z.infer<typeof action>,
  reference: z.infer<typeof snapshot> | undefined,
): boolean {
  return (actionId === 'repository-checkout') === (reference === undefined);
}

export const idempotencyKey = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/)
  .refine((value) => !/[^A-Za-z0-9._:-]/.test(value));
