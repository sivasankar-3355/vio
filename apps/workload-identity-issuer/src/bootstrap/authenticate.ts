import type { WorkloadIdentity } from '@vio/shared-types';

const serviceAccounts = {
  'vio-app': {
    dashboard: 'dashboard',
    'api-gateway': 'api',
    'orchestrator-agent': 'orchestrator',
    'repository-intelligence-agent': 'repository-intelligence',
    'remediation-agent': 'remediation',
  },
  'vio-platform': {
    'tool-gateway': 'tool-gateway',
    opa: 'opa',
    'workload-identity-issuer': 'workload-identity-issuer',
    'worker-dispatcher': 'worker-dispatcher',
    'finding-processing': 'finding-processing',
    'memory-service': 'memory-service',
    'audit-service': 'audit-service',
  },
  'vio-workers': {
    'repository-checkout-worker': 'repository-checkout-worker',
    'sast-worker': 'sast-worker',
    'sca-worker': 'sca-worker',
    'secrets-worker': 'secrets-worker',
    'api-security-worker': 'api-security-worker',
    'container-worker': 'container-worker',
    'iac-worker': 'iac-worker',
    'ai-security-worker': 'ai-security-worker',
  },
} as const;

const workloads = new Map(
  Object.entries(serviceAccounts).flatMap(([namespace, accounts]) =>
    Object.entries(accounts).map(([account, workloadId]) => [
      `system:serviceaccount:${namespace}:${account}`,
      { namespace, workloadId },
    ]),
  ),
);

// Bootstrap callers only. Operation and scan authorization run independently.
const receiverCallers = {
  'vio-orchestrator': new Set<WorkloadIdentity>(['api']),
  'vio-api-gateway': new Set<WorkloadIdentity>(['workload-identity-issuer']),
  'vio-workload-identity-issuer': new Set<WorkloadIdentity>(['api', 'orchestrator']),
} as const;

type Receiver = keyof typeof receiverCallers;
type ReviewToken = (token: string, audience: Receiver) => Promise<unknown>;
export type BootstrapAuthenticationResult =
  | { outcome: 'authenticated'; workloadId: WorkloadIdentity }
  | { outcome: 'rejected' | 'unavailable' };

export function isServiceAccountToken(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= 8192 &&
    /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value) &&
    !/\s/.test(value)
  );
}

function record(value: unknown): Record<string, unknown> | undefined {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function contains(value: unknown, item: string): boolean {
  return (
    Array.isArray(value) &&
    value.every((entry) => typeof entry === 'string') &&
    value.includes(item)
  );
}

function uuid(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
}

export function createBootstrapAuthenticator(receiver: Receiver, review: ReviewToken) {
  const allowed = receiverCallers[receiver];

  return async (token: unknown): Promise<BootstrapAuthenticationResult> => {
    if (!isServiceAccountToken(token)) return { outcome: 'rejected' };

    try {
      const result = record(await review(token, receiver));
      if (result?.apiVersion !== 'authentication.k8s.io/v1' || result.kind !== 'TokenReview') {
        return { outcome: 'unavailable' };
      }
      const status = record(result.status);
      if (
        status?.authenticated !== true ||
        status.error ||
        !Array.isArray(status.audiences) ||
        status.audiences.length !== 1 ||
        status.audiences[0] !== receiver
      ) {
        return { outcome: 'rejected' };
      }

      const user = record(status.user);
      const workload =
        typeof user?.username === 'string' ? workloads.get(user.username) : undefined;
      const podUid = record(user?.extra)?.['authentication.kubernetes.io/pod-uid'];
      if (
        !workload ||
        !uuid(user?.uid) ||
        !Array.isArray(podUid) ||
        podUid.length !== 1 ||
        !uuid(podUid[0]) ||
        !contains(user?.groups, 'system:authenticated') ||
        !contains(user?.groups, 'system:serviceaccounts') ||
        !contains(user?.groups, `system:serviceaccounts:${workload.namespace}`) ||
        !allowed.has(workload.workloadId)
      ) {
        return { outcome: 'rejected' };
      }
      return { outcome: 'authenticated', workloadId: workload.workloadId };
    } catch {
      return { outcome: 'unavailable' };
    }
  };
}
