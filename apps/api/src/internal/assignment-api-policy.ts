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

export async function authorizeAssignmentVerification(scanId: string) {
  const signal = AbortSignal.timeout(3000);
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        input: {
          category: 'api',
          context: {
            identity: {
              kind: 'kubernetes-tokenreview',
              workloadId: 'workload-identity-issuer',
              audience: gatewayBootstrapAudience,
            },
            request: {
              destination: 'api',
              method: 'POST',
              path: assignmentVerificationRoute.replace(':scanId', scanId),
              scanId,
            },
          },
        },
      }),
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
