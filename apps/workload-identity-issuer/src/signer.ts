import { randomUUID } from 'node:crypto';
import type {
  AuthoritativeScanScopeResponse,
  OperationTokenClaims,
  OperationTokenRequest,
} from '@vio/shared-types';
import { OPERATION_TOKEN_TYPE } from '@vio/shared-types';
import { SignJWT } from 'jose';
import type { BootstrapAuthenticationResult } from './bootstrap/authenticate';
import { operationTokenLifetime } from './config';
import type { loadSigningKeys } from './signing-keys';
import { operationTokenRequest } from './token-request';

/** Construct only after verified bootstrap, assignment, current API scope and an OPA allow decision. */
interface AuthorizedOperation {
  readonly identity: BootstrapAuthenticationResult;
  readonly request: OperationTokenRequest;
  readonly scope: AuthoritativeScanScopeResponse;
}

export function createOperationSigner(
  { active, activeKey }: Awaited<ReturnType<typeof loadSigningKeys>>,
  tokenLifetimeSeconds: number,
) {
  const lifetime = operationTokenLifetime.safeParse(tokenLifetimeSeconds);
  if (!lifetime.success) throw new Error('Invalid operation token lifetime');
  const ttl = lifetime.data;

  return async ({ request: input, scope, identity }: AuthorizedOperation): Promise<string> => {
    if (identity.outcome !== 'authenticated') throw new Error('Authenticated workload required');
    const parsed = operationTokenRequest.safeParse(input);
    if (!parsed.success) throw new Error('Invalid operation request');
    const request = parsed.data;
    const snapshot = request.action === 'repository-checkout' ? undefined : scope.snapshot;
    if (
      request.scanId !== scope.scanId ||
      !scope.allowedActions.includes(request.action) ||
      (request.action !== 'repository-checkout' && !snapshot)
    ) {
      throw new Error('Operation grant does not match scan scope');
    }

    const iat = Math.floor(Date.now() / 1000);
    const claims: OperationTokenClaims = {
      iss: 'vio-workload-identity-issuer',
      sub: identity.workloadId,
      actor: identity.workloadId,
      aud: request.audience,
      iat,
      exp: iat + ttl,
      jti: randomUUID(),
      reg: {
        runId: scope.scanId,
        targets: [
          {
            repositoryUrl: scope.repository.canonicalUrl,
            ...(snapshot && {
              snapshot: { commitSha: snapshot.commitSha, artifactId: snapshot.artifactId },
            }),
          },
        ],
        actions: [request.action],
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
