import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { prepareCredentialIssuance } from './issuance-context';

const endpoint =
  'http://vio-opa.vio-platform.svc.cluster.local:8181/v1/data/vio/credential_issuance/decision';
const timeoutMs = 3000;
const maxResponseBytes = 4096;

const responseSchema = z.strictObject({
  result: z.discriminatedUnion('allow', [
    z.strictObject({ allow: z.literal(true), reasonCode: z.literal('ALLOWED') }),
    z.strictObject({ allow: z.literal(false), reasonCode: z.literal('DENIED') }),
  ]),
  decision_id: z.uuid().optional(),
});

async function readResponse(response: Response, abort: AbortController): Promise<unknown> {
  if (
    response.status !== 200 ||
    response.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() !==
      'application/json' ||
    !response.body
  ) {
    throw new Error('OPA response rejected');
  }

  const reader = response.body.getReader();
  const bytes = new Uint8Array(maxResponseBytes);
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.byteLength > bytes.length) {
        abort.abort();
        throw new Error('OPA response exceeded limit');
      }
      bytes.set(value, size);
      size += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size)));
}

/**
 * For an enrolled issuer with a verified assignment. The fixed Service is
 * protected by Ambient STRICT, the OPA waypoint and backend policy.
 * This client is not wired to an issuance route.
 */
export async function evaluateCredentialIssuance(
  ...prerequisites: Parameters<typeof prepareCredentialIssuance>
) {
  const requestId = randomUUID();
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), timeoutMs);
  try {
    // The raw token request contains the assignment credential. Project only
    // the independently verified fields into the policy context.
    const context = prepareCredentialIssuance(...prerequisites);
    const response = await fetch(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal: abort.signal,
      headers: { 'content-type': 'application/json', 'x-request-id': requestId },
      body: JSON.stringify({ input: { category: 'credential_issuance', context } }),
    });
    const parsed = responseSchema.parse(await readResponse(response, abort));
    return {
      ...parsed.result,
      requestId,
      decisionId: parsed.decision_id,
      input: context,
    };
  } catch {
    return { allow: false, reasonCode: 'UNAVAILABLE', requestId } as const;
  } finally {
    clearTimeout(timer);
    abort.abort();
  }
}
