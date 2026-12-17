import type { ScanActionId, ScanId, SnapshotReference, WorkloadIdentity } from './index';

// The Tool Gateway is the existing receiver for worker operation requests.
export const OPERATION_TOKEN_AUDIENCE = 'vio-tool-gateway';
export const OPERATION_TOKEN_ISSUER = 'vio-workload-identity-issuer';
export const OPERATION_TOKEN_ALGORITHM = 'RS256';
export const OPERATION_TOKEN_MAX_TTL_SECONDS = 300;
export const OPERATION_TOKEN_MIN_RSA_BITS = 2048;
export const OPERATION_TOKEN_TYPE = 'vio-operation+jwt';

export interface OperationTokenRequest {
  readonly scanId: ScanId;
  readonly assignmentCredential: string;
  readonly audience: typeof OPERATION_TOKEN_AUDIENCE;
  readonly action: ScanActionId;
}

export interface OperationTokenClaims {
  readonly iss: typeof OPERATION_TOKEN_ISSUER;
  readonly sub: WorkloadIdentity;
  readonly actor: WorkloadIdentity;
  readonly aud: OperationTokenRequest['audience'];
  readonly iat: number;
  readonly exp: number;
  readonly jti: string;
  readonly reg: {
    readonly runId: ScanId;
    readonly assignmentId: string;
    readonly targets: readonly [
      { readonly repositoryUrl: string; readonly snapshot?: SnapshotReference },
    ];
    readonly actions: readonly [ScanActionId];
  };
}
