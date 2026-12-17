import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import type {
  VerifiedScanAssignment,
  OperationTokenClaims,
  OperationTokenRequest,
} from '@vio/shared-types';
import { OPERATION_TOKEN_ISSUER, OPERATION_TOKEN_TYPE } from '@vio/shared-types';
import { SignJWT } from 'jose';
import type { BootstrapAuthenticationResult } from './bootstrap/authenticate';
import { operationTokenLifetime } from './config';
import { prepareCredentialIssuance } from './issuance-context';
import type { loadSigningKeys } from './signing-keys';

/** Construct only after verified bootstrap, assignment, current API scope and an OPA allow decision. */
interface AuthorizedOperation {
  readonly identity: BootstrapAuthenticationResult;
  readonly request: OperationTokenRequest;
  readonly assignment: VerifiedScanAssignment;
  /** Internal result of binding a validated OPA decision to the exact evaluated input. */
  readonly decision?: {
    readonly allow: boolean;
    readonly input: ReturnType<typeof prepareCredentialIssuance>;
  };
}

export function createOperationSigner(
  { active, activeKey }: Awaited<ReturnType<typeof loadSigningKeys>>,
  tokenLifetimeSeconds: number,
) {
  const lifetime = operationTokenLifetime.safeParse(tokenLifetimeSeconds);
  if (!lifetime.success) throw new Error('Invalid operation token lifetime');
  const ttl = lifetime.data;

  return async ({
    request,
    assignment,
    identity,
    decision,
  }: AuthorizedOperation): Promise<string> => {
    const input = prepareCredentialIssuance(identity, request, assignment);
    if (decision?.allow !== true || !isDeepStrictEqual(decision.input, input)) {
      throw new Error('Credential issuance authorization required');
    }
    const scope = input.assignment;
    const snapshot = input.action === 'repository-checkout' ? undefined : scope.snapshot;
    const iat = Math.floor(Date.now() / 1000);
    const exp = Math.min(iat + ttl, Math.floor(Date.parse(scope.assignmentExpiresAt) / 1000));
    if (exp <= iat) throw new Error('Operation issuance prerequisites not satisfied');
    const claims: OperationTokenClaims = {
      iss: OPERATION_TOKEN_ISSUER,
      sub: input.workloadId,
      actor: input.workloadId,
      aud: input.audience,
      iat,
      exp,
      jti: randomUUID(),
      reg: {
        runId: scope.scanId,
        assignmentId: scope.assignmentId,
        targets: [
          {
            repositoryUrl: scope.repository.canonicalUrl,
            ...(snapshot && {
              snapshot: { commitSha: snapshot.commitSha, artifactId: snapshot.artifactId },
            }),
          },
        ],
        actions: [input.action],
      },
    };

    try {
      return await new SignJWT({ ...claims })
        .setProtectedHeader({ alg: active.alg, kid: active.kid, typ: OPERATION_TOKEN_TYPE })
        .sign(activeKey);
    } catch {
      throw new Error('Operation signing unavailable');
    }
  };
}
