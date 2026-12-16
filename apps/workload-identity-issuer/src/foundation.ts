import { createBootstrapAuthenticator } from './bootstrap/authenticate';
import { reviewServiceAccountToken } from './bootstrap/token-review';
import type { IssuerConfig } from './config';
import { createOperationSigner } from './signer';
import { loadSigningKeys } from './signing-keys';

export async function createIssuerFoundation(config: IssuerConfig) {
  const keys = await loadSigningKeys(config);
  return {
    jwks: keys.jwks,
    authenticateBootstrap: createBootstrapAuthenticator(
      'vio-workload-identity-issuer',
      reviewServiceAccountToken,
    ),
    signAuthorizedOperation: createOperationSigner(keys, config.JWT_TTL_SECONDS),
  };
}
