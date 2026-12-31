import { isDeepStrictEqual } from 'node:util';
import type { KeyObject } from 'node:crypto';
import {
  OPERATION_TOKEN_ISSUER,
  PROTECTED_SCANNERS,
  WORKER_SERVICE_ACCOUNTS,
  WORKER_TOKEN_ACTIONS,
  WORKER_TOKEN_AUDIENCE,
  WORKER_TOKEN_TYPE,
  type ScannerWorkerAuthority,
  type WorkerTokenAction,
} from '@vio/shared-types';
import { jwtVerify } from 'jose';
import { z } from 'zod';

const id = z.uuidv4().refine((value) => value === value.toLowerCase());
export const scannerWorkerAuthority = z
  .strictObject({
    scanId: id,
    executionId: id,
    assignmentId: id,
    attempt: z.int().min(1).max(9),
    jobUid: z.uuid(),
    podUid: z.uuid(),
    expiresAt: z.iso.datetime({ precision: 3 }),
    action: z.enum(PROTECTED_SCANNERS),
    serviceAccount: z.enum(['sast-worker', 'sca-worker']),
    snapshot: z.strictObject({
      artifactId: id,
      commitSha: z
        .string()
        .length(40)
        .regex(/^[a-f0-9]+$/),
    }),
  })
  .refine(({ action, serviceAccount }) => serviceAccount === WORKER_SERVICE_ACCOUNTS[action]);
const claims = z.strictObject({
  iss: z.literal(OPERATION_TOKEN_ISSUER),
  aud: z.literal(WORKER_TOKEN_AUDIENCE),
  sub: scannerWorkerAuthority.shape.serviceAccount,
  iat: z.int().positive(),
  exp: z.int().positive(),
  jti: id,
  action: z.enum(WORKER_TOKEN_ACTIONS),
  binding: scannerWorkerAuthority,
});
const header = z.strictObject({
  alg: z.literal('RS256'),
  typ: z.literal(WORKER_TOKEN_TYPE),
  kid: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});

export function createScannerWorkerAuthorizer(
  key: KeyObject,
  kid: string,
  read: (executionId: string) => Promise<unknown>,
  policy: (action: WorkerTokenAction, execution: ScannerWorkerAuthority) => Promise<boolean>,
) {
  if (
    key.type !== 'public' ||
    key.asymmetricKeyType !== 'rsa' ||
    (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048
  )
    throw new Error('Invalid worker credential verification key');
  return async (
    token: unknown,
    action: WorkerTokenAction,
  ): Promise<ScannerWorkerAuthority | null> => {
    if (typeof token !== 'string' || token.length > 8192 || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token))
      return null;
    try {
      const verified = await jwtVerify(
        token,
        (metadata) => {
          if (header.parse(metadata).kid !== kid) throw new Error('Invalid worker credential key');
          return key;
        },
        {
          algorithms: ['RS256'],
          typ: WORKER_TOKEN_TYPE,
          issuer: OPERATION_TOKEN_ISSUER,
          audience: WORKER_TOKEN_AUDIENCE,
          maxTokenAge: 60,
        },
      );
      const accepted = claims.parse(verified.payload);
      if (
        accepted.action !== action ||
        accepted.sub !== accepted.binding.serviceAccount ||
        accepted.exp <= accepted.iat ||
        accepted.exp - accepted.iat > 60 ||
        accepted.exp > Math.floor(Date.parse(accepted.binding.expiresAt) / 1000)
      )
        return null;
      const current = scannerWorkerAuthority.parse(await read(accepted.binding.executionId));
      if (
        Date.parse(current.expiresAt) <= Date.now() ||
        !isDeepStrictEqual(current, accepted.binding)
      )
        return null;
      if ((await policy(action, current)) !== true) return null;
      if (accepted.exp <= Math.floor(Date.now() / 1000)) return null;
      return current;
    } catch {
      return null;
    }
  };
}
