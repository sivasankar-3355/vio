import {
  ASSIGNMENT_HANDOFF_VERIFY_ROUTE,
  DISPATCHER_SCOPE_ROUTE,
  OPERATION_SCOPE_ROUTE,
  WORKER_PEER_REVIEW_ROUTE,
} from '@vio/shared-types';
import { z } from 'zod';
import { gatewayBootstrapAudience } from './issuer-bootstrap';

export const assignmentVerificationRoute = '/internal/v1/scans/:scanId/assignment/verify';
const endpoint = 'http://vio-opa.vio-platform.svc.cluster.local:8181/v1/data/vio/api/decision';
const responseSchema = z.strictObject({
  result: z.discriminatedUnion('allow', [
    z.strictObject({ allow: z.literal(true), reasonCode: z.literal('ALLOWED') }),
    z.strictObject({ allow: z.literal(false), reasonCode: z.literal('DENIED') }),
  ]),
  decision_id: z.uuid().optional(),
});

async function authorize(
  scanId: string,
  workloadId: 'workload-identity-issuer' | 'tool-gateway' | 'worker-dispatcher' | 'orchestrator',
  route:
    | typeof assignmentVerificationRoute
    | typeof OPERATION_SCOPE_ROUTE
    | typeof DISPATCHER_SCOPE_ROUTE
    | typeof ASSIGNMENT_HANDOFF_VERIFY_ROUTE,
) {
  return decide({
    category: 'api',
    context: {
      identity: { kind: 'kubernetes-tokenreview', workloadId, audience: gatewayBootstrapAudience },
      request: {
        destination: 'api',
        method: 'POST',
        path: route.replace(':scanId', scanId),
        scanId,
      },
    },
  });
}

async function decide(input: unknown) {
  const signal = AbortSignal.timeout(3000);
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ input }),
    });
    if (
      response.status !== 200 ||
      !response.body ||
      response.headers.get('content-type')?.split(';', 1)[0].trim() !== 'application/json'
    ) {
      await response.body?.cancel();
      return 'unavailable';
    }
    const reader = response.body.getReader();
    const bytes = Buffer.alloc(4096);
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (size + value.length > bytes.length) {
          await reader.cancel();
          return 'unavailable';
        }
        bytes.set(value, size);
        size += value.length;
      }
    } finally {
      reader.releaseLock();
    }
    const result = responseSchema.parse(
      JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size))),
    );
    return result.result.allow ? 'allowed' : 'denied';
  } catch {
    return 'unavailable';
  }
}

export function authorizeAssignmentVerification(scanId: string) {
  return authorize(scanId, 'workload-identity-issuer', assignmentVerificationRoute);
}

export function authorizeOperationScope(scanId: string) {
  return authorize(scanId, 'tool-gateway', OPERATION_SCOPE_ROUTE);
}

export function authorizeDispatcherScope(scanId: string) {
  return authorize(scanId, 'worker-dispatcher', DISPATCHER_SCOPE_ROUTE);
}

export function authorizeAssignmentHandoff(scanId: string) {
  return authorize(scanId, 'orchestrator', ASSIGNMENT_HANDOFF_VERIFY_ROUTE);
}

export function authorizeWorkerPeerReview() {
  return decide({
    category: 'api',
    context: {
      identity: {
        kind: 'kubernetes-tokenreview',
        workloadId: 'worker-dispatcher',
        audience: gatewayBootstrapAudience,
      },
      request: { destination: 'api', method: 'POST', path: WORKER_PEER_REVIEW_ROUTE },
    },
  });
}
