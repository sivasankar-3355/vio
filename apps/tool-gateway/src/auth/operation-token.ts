import {
  ASSIGNED_SCAN_WORKLOAD,
  OPERATION_TOKEN_ALGORITHM,
  OPERATION_TOKEN_AUDIENCE,
  OPERATION_TOKEN_ISSUER,
  OPERATION_TOKEN_MAX_TTL_SECONDS,
  OPERATION_TOKEN_TYPE,
  type OperationTokenClaims,
} from '@vio/shared-types';
import { errors, jwtVerify, type JWTVerifyGetKey } from 'jose';
import { z } from 'zod';
import { action, hasOperationSnapshot, target, uuid } from '../operation-contracts';
import { keyId } from './verification-keys';

const tokenLimit = 4096;
const compactJwt = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const bearerHeader = /^Bearer ([A-Za-z0-9_.-]+)$/i;
const header = z.strictObject({
  alg: z.literal(OPERATION_TOKEN_ALGORITHM),
  typ: z.literal(OPERATION_TOKEN_TYPE),
  kid: keyId,
});

const claims = z.strictObject({
  iss: z.literal(OPERATION_TOKEN_ISSUER),
  aud: z.literal(OPERATION_TOKEN_AUDIENCE),
  sub: z.literal(ASSIGNED_SCAN_WORKLOAD),
  actor: z.literal(ASSIGNED_SCAN_WORKLOAD),
  iat: z.int().nonnegative(),
  exp: z.int().nonnegative(),
  jti: uuid,
  reg: z.strictObject({
    runId: uuid,
    assignmentId: uuid,
    targets: z.tuple([target]),
    actions: z.tuple([action]),
  }),
}) satisfies z.ZodType<OperationTokenClaims>;

export interface AuthenticatedWorkload {
  readonly workloadId: typeof ASSIGNED_SCAN_WORKLOAD;
  readonly actor: typeof ASSIGNED_SCAN_WORKLOAD;
  readonly audience: OperationTokenClaims['aud'];
  readonly tokenId: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly scanId: OperationTokenClaims['reg']['runId'];
  readonly assignmentId: string;
  readonly targets: OperationTokenClaims['reg']['targets'];
  readonly actions: OperationTokenClaims['reg']['actions'];
}

type VerificationResult =
  | { readonly outcome: 'authenticated'; readonly context: AuthenticatedWorkload }
  | { readonly outcome: 'invalid' | 'unavailable' };

export function extractBearerToken(headers: readonly string[]): string | undefined {
  let value: string | undefined;
  for (let index = 0; index < headers.length; index += 2) {
    if (headers[index].toLowerCase() !== 'authorization') continue;
    if (value !== undefined) return undefined;
    value = headers[index + 1] ?? '';
  }
  if (!value || value.length > tokenLimit + 'Bearer '.length) return undefined;
  const match = bearerHeader.exec(value);
  return match?.[0] === value ? match[1] : undefined;
}

export function createOperationTokenVerifier(resolveKey: JWTVerifyGetKey, toleranceSeconds = 5) {
  if (!z.int().min(0).max(5).safeParse(toleranceSeconds).success) {
    throw new Error('Invalid operation JWT clock tolerance');
  }

  return async (token: string): Promise<VerificationResult> => {
    if (
      token.length > tokenLimit ||
      !compactJwt.test(token) ||
      token.split('.').some((part) => Buffer.from(part, 'base64url').toString('base64url') !== part)
    ) {
      return { outcome: 'invalid' };
    }
    try {
      const { payload } = await jwtVerify(
        token,
        (untrustedHeader, jws) => resolveKey(header.parse(untrustedHeader), jws),
        {
          algorithms: [OPERATION_TOKEN_ALGORITHM],
          issuer: OPERATION_TOKEN_ISSUER,
          audience: OPERATION_TOKEN_AUDIENCE,
          clockTolerance: toleranceSeconds,
        },
      );
      const { sub, actor, aud, jti, iat, exp, reg } = claims.parse(payload);
      if (
        iat > Math.floor(Date.now() / 1000) + toleranceSeconds ||
        exp <= iat ||
        exp - iat > OPERATION_TOKEN_MAX_TTL_SECONDS ||
        !hasOperationSnapshot(reg.actions[0], reg.targets[0].snapshot)
      ) {
        return { outcome: 'invalid' };
      }
      const { repositoryUrl, snapshot } = reg.targets[0];
      const verifiedTarget = Object.freeze({
        repositoryUrl,
        ...(snapshot && { snapshot: Object.freeze(snapshot) }),
      });
      return {
        outcome: 'authenticated',
        context: Object.freeze({
          workloadId: sub,
          actor,
          audience: aud,
          tokenId: jti,
          issuedAt: iat,
          expiresAt: exp,
          scanId: reg.runId,
          assignmentId: reg.assignmentId,
          targets: Object.freeze([verifiedTarget] as const),
          actions: Object.freeze(reg.actions),
        }),
      };
    } catch (error) {
      if (error instanceof z.ZodError || error instanceof errors.JOSEError) {
        return { outcome: 'invalid' };
      }
      return { outcome: 'unavailable' };
    }
  };
}
