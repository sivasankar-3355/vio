import {
  RESULT_RECONCILIATION_ROUTE,
  WORKER_EXECUTION_READ_ROUTE,
  WORKER_EXECUTION_READER_AUDIENCE,
  WORKER_PEER_REVIEW_ROUTE,
  type ScannerWorkerAuthority,
} from '@vio/shared-types';
import { readFile } from 'node:fs/promises';
import express from 'express';
import { z } from 'zod';
import { executionId } from './dispatch-contracts';

const token = z
  .string()
  .max(8192)
  .regex(/^[\w-]+\.[\w-]+\.[\w-]+$/);
const peer = z.enum(['workload-identity-issuer', 'finding-processing']);
const reviewResponse = z.strictObject({ peer });
const policyResponse = z.strictObject({
  result: z.discriminatedUnion('allow', [
    z.strictObject({ allow: z.literal(true), reasonCode: z.literal('ALLOWED') }),
    z.strictObject({ allow: z.literal(false), reasonCode: z.literal('DENIED') }),
  ]),
  decision_id: z.uuid().optional(),
});

async function boundedJson(response: Response) {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Dependency unavailable');
  const buffer = new Uint8Array(4096);
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (length + value.length > buffer.length) {
        await reader.cancel();
        throw new Error('Dependency response too large');
      }
      buffer.set(value, length);
      length += value.length;
    }
  } finally {
    reader.releaseLock();
  }
  const value: unknown = JSON.parse(
    new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, length)),
  );
  return value;
}

async function reviewPeer(credential: string) {
  const signal = AbortSignal.timeout(5000);
  const caller = token.parse(
    (
      await readFile('/var/run/vio/bootstrap/vio-api-gateway.token', { encoding: 'utf8', signal })
    ).trim(),
  );
  const response = await fetch(
    'http://vio-api-worker-peer.vio-app.svc.cluster.local:3010' + WORKER_PEER_REVIEW_ROUTE,
    {
      method: 'POST',
      redirect: 'error',
      signal,
      headers: { authorization: `Bearer ${caller}`, 'content-type': 'application/json' },
      body: JSON.stringify({ token: credential }),
    },
  );
  if (response.status === 403) {
    await response.body?.cancel();
    return null;
  }
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new Error('Peer review unavailable');
  }
  return reviewResponse.parse(await boundedJson(response)).peer;
}

async function authorize(
  workloadId: z.infer<typeof peer>,
  id: string,
  route: string = WORKER_EXECUTION_READ_ROUTE,
) {
  const response = await fetch(
    'http://vio-opa.vio-platform.svc.cluster.local:8181/v1/data/vio/api/decision',
    {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(3000),
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        input: {
          category: 'api',
          context: {
            identity: {
              kind: 'kubernetes-tokenreview',
              workloadId,
              audience: WORKER_EXECUTION_READER_AUDIENCE,
            },
            request: {
              method: 'POST',
              path: route.replace(':executionId', id),
              destination: 'worker-dispatcher',
              executionId: id,
            },
          },
        },
      }),
    },
  );
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new Error('Scope policy unavailable');
  }
  return policyResponse.parse(await boundedJson(response)).result.allow;
}

export function createScannerScopeApp(
  lookup: (executionId: string) => Promise<ScannerWorkerAuthority | null>,
  review = reviewPeer,
  policy = authorize,
  reconcile?: (id: string) => Promise<{ executionId: string } | null>,
) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('trust proxy');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.post(WORKER_EXECUTION_READ_ROUTE, async (request, response) => {
    response.set('Cache-Control', 'no-store');
    const id = executionId.safeParse(request.params.executionId);
    const auth = request.headersDistinct.authorization ?? [];
    const credential = token.safeParse(
      auth.length === 1 ? /^Bearer ([^\s]+)$/.exec(auth[0])?.[1] : undefined,
    );
    if (
      !id.success ||
      !credential.success ||
      request.originalUrl !== WORKER_EXECUTION_READ_ROUTE.replace(':executionId', id.data)
    )
      return void response.sendStatus(403);
    try {
      const caller = await review(credential.data);
      if (!caller || (await policy(caller, id.data)) !== true) return void response.sendStatus(403);
      const current = await lookup(id.data);
      if (
        !current ||
        current.executionId !== id.data ||
        Date.parse(current.expiresAt) <= Date.now()
      )
        return void response.sendStatus(403);
      response.json(current);
    } catch {
      response.sendStatus(503);
    }
  });
  if (reconcile) {
    app.post(RESULT_RECONCILIATION_ROUTE, async (request, response) => {
      response.set('Cache-Control', 'no-store');
      const id = executionId.safeParse(request.params.executionId);
      const auth = request.headersDistinct.authorization ?? [];
      const credential = token.safeParse(
        auth.length === 1 ? /^Bearer ([^\s]+)$/.exec(auth[0])?.[1] : undefined,
      );
      if (
        !id.success ||
        !credential.success ||
        request.originalUrl !== RESULT_RECONCILIATION_ROUTE.replace(':executionId', id.data)
      )
        return void response.sendStatus(403);
      try {
        const caller = await review(credential.data);
        if (
          caller !== 'finding-processing' ||
          (await policy(caller, id.data, RESULT_RECONCILIATION_ROUTE)) !== true
        )
          return void response.sendStatus(403);
        const current = await reconcile(id.data);
        if (!current || current.executionId !== id.data) return void response.sendStatus(403);
        response.json(current);
      } catch {
        response.sendStatus(503);
      }
    });
  }
  app.use((_request, response) => response.sendStatus(404));
  return app;
}
