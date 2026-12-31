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

export const WORKER_TOKEN_AUDIENCE = 'vio-finding-processing';
export const WORKER_TOKEN_TYPE = 'vio-worker+jwt';
export const WORKER_TOKEN_ACTIONS = Object.freeze(['snapshot:read', 'result:submit'] as const);
export const WORKER_EXECUTION_READER_AUDIENCE = 'vio-worker-execution-reader';
export const WORKER_PEER_REVIEW_ROUTE = '/internal/v1/bootstrap/worker-peer/review';
export const WORKER_EXECUTION_READ_ROUTE = '/internal/v1/executions/:executionId/worker/scope';
export const WORKER_ISSUANCE_ROUTE = '/internal/v1/worker-credentials';
export const WORKER_SNAPSHOT_ROUTE = '/internal/v1/snapshots/:artifactId/content';
export const WORKER_RESULT_ROUTE = '/internal/v1/results';
export type WorkerTokenAction = (typeof WORKER_TOKEN_ACTIONS)[number];

export const RESULT_RECONCILIATION_ROUTE = '/internal/v1/executions/:executionId/result/scope';
export const PROCESSED_RESULT_ROUTE = '/internal/v1/scans/:scanId/executions/:executionId/result';
export const PROCESSED_RESULT_AUDIENCE = 'vio-finding-processing';
