import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { ASSIGNMENT_CREDENTIAL_PATTERN } from '@vio/shared-types';
import { z } from 'zod';

export const assignmentCredential = z.string().length(43).regex(ASSIGNMENT_CREDENTIAL_PATTERN);
export const credentialHash = z
  .string()
  .length(64)
  .regex(/^[a-f0-9]{64}$/);

function digest(credential: string): Buffer {
  return createHash('sha256').update(credential, 'ascii').digest();
}

export function generateAssignmentCredential() {
  const credential = randomBytes(32).toString('base64url');
  return { credential, hash: digest(credential).toString('hex') };
}

export function matchesAssignmentCredential(credential: unknown, hash: unknown): boolean {
  const parsedCredential = assignmentCredential.safeParse(credential);
  const parsedHash = credentialHash.safeParse(hash);
  return (
    parsedCredential.success &&
    parsedHash.success &&
    timingSafeEqual(digest(parsedCredential.data), Buffer.from(parsedHash.data, 'hex'))
  );
}
