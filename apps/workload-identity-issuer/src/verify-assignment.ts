import { readFile } from 'node:fs/promises';
import {
  ASSIGNED_SCAN_WORKLOAD,
  type OperationTokenRequest,
  type VerifiedScanAssignment,
} from '@vio/shared-types';
import { isServiceAccountToken } from './bootstrap/authenticate';
import { assignmentResponse } from './issuance-context';
import { scanIdentifier } from './token-request';

const gateway = 'http://vio-api-assignment.vio-app.svc.cluster.local:3002';
const credentialFile = '/var/run/vio/bootstrap/vio-api-gateway.token';

/** Mesh-only client. The Gateway checks the verifier-specific projected bearer independently. */
export async function verifyAssignment(
  workloadId: typeof ASSIGNED_SCAN_WORKLOAD,
  request: OperationTokenRequest,
): Promise<
  | { outcome: 'verified'; assignment: VerifiedScanAssignment }
  | { outcome: 'denied' | 'unavailable' }
> {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 3000);
  try {
    const scanId = scanIdentifier.parse(request.scanId);
    const bearer = (
      await readFile(credentialFile, { encoding: 'utf8', signal: abort.signal })
    ).trim();
    if (!isServiceAccountToken(bearer)) return { outcome: 'unavailable' } as const;
    const response = await fetch(`${gateway}/internal/v1/scans/${scanId}/assignment/verify`, {
      method: 'POST',
      signal: abort.signal,
      redirect: 'error',
      headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json' },
      body: JSON.stringify({ workloadId, assignmentCredential: request.assignmentCredential }),
    });
    if (response.status === 403) return { outcome: 'denied' } as const;
    if (
      response.status !== 200 ||
      !response.body ||
      response.headers.get('content-type')?.split(';', 1)[0].trim() !== 'application/json'
    ) {
      return { outcome: 'unavailable' } as const;
    }

    const reader = response.body.getReader();
    const bytes = Buffer.alloc(4096);
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (size + value.length > bytes.length) return { outcome: 'unavailable' } as const;
        bytes.set(value, size);
        size += value.length;
      }
    } finally {
      reader.releaseLock();
    }
    const assignment = assignmentResponse.parse(
      JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size))),
    );
    if (assignment.scanId !== scanId || assignment.workloadId !== workloadId) {
      return { outcome: 'denied' } as const;
    }
    return { outcome: 'verified', assignment } as const;
  } catch {
    return { outcome: 'unavailable' } as const;
  } finally {
    clearTimeout(timer);
    abort.abort();
  }
}
