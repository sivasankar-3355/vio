import { Readable } from 'node:stream';
import {
  WORKER_ISSUANCE_ROUTE,
  WORKER_RESULT_ROUTE,
  WORKER_SNAPSHOT_ROUTE,
  type WorkerTokenAction,
} from '@vio/shared-types';
import { scannerExecution } from '@vio/scanner-sdk';
import { z } from 'zod';

const issuer = 'http://vio-sast-issuer.vio-platform.svc.cluster.local:3012';
const receiver = 'http://vio-sast-results.vio-platform.svc.cluster.local:3013';
const credential = z
  .string()
  .max(8192)
  .regex(/^[\w-]+\.[\w-]+\.[\w-]+$/);
const request = scannerExecution.extend({ jobUid: z.uuid() });
const verifiedSnapshot = z.strictObject({
  digest: z
    .string()
    .length(64)
    .refine((value) => !/[^0-9a-f]/.test(value)),
  storedBytes: z
    .int()
    .positive()
    .max(16 * 1024 * 1024),
});

async function* chunks(stream: ReadableStream<Uint8Array>) {
  const reader = stream.getReader();
  try {
    for (;;) {
      const result = await reader.read();
      if (result.done) return;
      yield result.value;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

async function json(response: Response, limit: number): Promise<unknown> {
  if (
    !response.body ||
    response.headers.get('content-type')?.split(';', 1)[0] !== 'application/json'
  ) {
    await response.body?.cancel();
    throw new Error('Protected scanner response unavailable');
  }
  const data: Uint8Array[] = [];
  let size = 0;
  for await (const part of chunks(response.body)) {
    size += part.byteLength;
    if (size > limit) throw new Error('Protected scanner response exceeds limit');
    data.push(part);
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(data)));
}

/** Fixture composition point. Fixed cluster destinations require separately verified mesh transport. */
export async function runAuthorizedScanner(
  input: unknown,
  readProjectedToken: () => Promise<string>,
  scratch: string,
  analyze: (
    source: Readable,
    integrity: { digest: string; storedBytes: number },
    execution: z.infer<typeof scannerExecution>,
    scratch: string,
  ) => Promise<unknown>,
  transport: typeof fetch = fetch,
) {
  const { jobUid, ...execution } = request.parse(input);
  async function issue(action: WorkerTokenAction) {
    const proof = credential.parse((await readProjectedToken()).trim());
    const response = await transport(issuer + WORKER_ISSUANCE_ROUTE, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
      headers: { authorization: `Bearer ${proof}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        scanId: execution.scanId,
        executionId: execution.executionId,
        attempt: execution.attempt,
        jobUid,
        action,
      }),
    });
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new Error('Scanner worker authorization unavailable');
    }
    return z.strictObject({ credential }).parse(await json(response, 8448)).credential;
  }

  const token = await issue('snapshot:read');
  const response = await transport(
    receiver + WORKER_SNAPSHOT_ROUTE.replace(':artifactId', execution.artifactId),
    {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: { authorization: `Bearer ${token}` },
    },
  );
  if (
    response.status !== 200 ||
    !response.body ||
    response.headers.get('content-type')?.split(';', 1)[0] !== 'application/gzip' ||
    response.headers.get('x-vio-commit') !== execution.commitSha
  ) {
    await response.body?.cancel();
    throw new Error('Scanner snapshot unavailable');
  }
  const length = response.headers.get('content-length');
  const integrity = verifiedSnapshot.safeParse({
    digest: response.headers.get('x-vio-sha256'),
    storedBytes: length && /^[0-9]+$/.test(length) ? Number(length) : undefined,
  });
  if (!integrity.success) {
    await response.body.cancel();
    throw new Error('Scanner snapshot integrity unavailable');
  }
  const downloaded = Readable.from(chunks(response.body));
  let report;
  try {
    report = await analyze(downloaded, integrity.data, execution, scratch);
  } finally {
    downloaded.destroy();
  }

  const submit = await issue('result:submit');
  const receipt = await transport(receiver + WORKER_RESULT_ROUTE, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(12000),
    headers: { authorization: `Bearer ${submit}`, 'content-type': 'application/json' },
    body: JSON.stringify(report),
  });
  if (receipt.status !== 202) {
    await receipt.body?.cancel();
    throw new Error('Scanner report could not be acknowledged');
  }
  return z
    .strictObject({ artifactId: scannerExecution.shape.artifactId })
    .parse(await json(receipt, 512));
}
