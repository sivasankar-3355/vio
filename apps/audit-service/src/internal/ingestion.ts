import express, { type ErrorRequestHandler } from 'express';
import { z } from 'zod';
import { auditEventInput, type createAuditEventWriter } from '../persistence/audit-events';
import { reviewServiceAccountToken, token } from './token-review';

const audience = 'vio-audit-service';
const path = '/internal/v1/audit/events';
const producers = new Map([
  ['system:serviceaccount:vio-platform:workload-identity-issuer', 'workload-identity-issuer'],
  ['system:serviceaccount:vio-platform:tool-gateway', 'tool-gateway'],
  ['system:serviceaccount:vio-platform:finding-processing', 'finding-processing'],
  ['system:serviceaccount:vio-app:orchestrator-agent', 'orchestrator'],
]);
const authenticatedReview = z.object({
  apiVersion: z.literal('authentication.k8s.io/v1'),
  kind: z.literal('TokenReview'),
  status: z.object({
    authenticated: z.literal(true),
    audiences: z.tuple([z.literal(audience)]),
    error: z.literal('').optional(),
    user: z.object({
      username: z.string().max(128),
      uid: z.uuid(),
      groups: z.array(z.string()).max(32),
      extra: z.object({ 'authentication.kubernetes.io/pod-uid': z.tuple([z.uuid()]) }),
    }),
  }),
});
const wire = auditEventInput.extend({
  correlation: z.strictObject({
    eventId: z.uuidv4().lowercase(),
    requestId: z.uuidv4().lowercase(),
  }),
  occurredAt: z.iso.datetime({ precision: 3 }).transform((value) => new Date(value)),
});
const decision = z.strictObject({
  result: z.discriminatedUnion('allow', [
    z.strictObject({ allow: z.literal(true), reasonCode: z.literal('ALLOWED') }),
    z.strictObject({ allow: z.literal(false), reasonCode: z.literal('DENIED') }),
  ]),
  decision_id: z.uuid().optional(),
});

async function authorize(producer: string, eventType: string) {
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
            identity: { kind: 'kubernetes-tokenreview', workloadId: producer, audience },
            request: { destination: 'audit-service', method: 'POST', path, eventType },
          },
        },
      }),
    },
  );
  if (
    response.status !== 200 ||
    !response.body ||
    response.headers.get('content-type')?.split(';', 1)[0].trim() !== 'application/json'
  ) {
    await response.body?.cancel();
    throw new Error('Audit authorization unavailable');
  }
  const bytes = new Uint8Array(4096);
  let size = 0;
  const reader = response.body.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (size + value.length > bytes.length) {
        await reader.cancel();
        throw new Error('Audit authorization unavailable');
      }
      bytes.set(value, size);
      size += value.length;
    }
  } finally {
    reader.releaseLock();
  }
  return decision.parse(
    JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size))),
  ).result.allow;
}

export function createAuditIngestion(
  writer: Pick<ReturnType<typeof createAuditEventWriter>, 'append'>,
  review = reviewServiceAccountToken,
  evaluate = authorize,
) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('trust proxy');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.post(
    path,
    async (request, response, next) => {
      response.set('Cache-Control', 'no-store');
      if (request.originalUrl !== path) return void response.sendStatus(404);
      const headers = request.headersDistinct.authorization ?? [];
      const credential = token.safeParse(
        headers.length === 1 ? /^Bearer ([^\s]+)$/i.exec(headers[0])?.[1] : undefined,
      );
      if (!credential.success) return void response.sendStatus(401);
      const checked = authenticatedReview.safeParse(await review(credential.data, audience));
      if (!checked.success) return void response.sendStatus(401);
      const user = checked.data.status.user;
      const producer = producers.get(user.username);
      const namespace = user.username.split(':')[2];
      if (
        !producer ||
        ![
          'system:authenticated',
          'system:serviceaccounts',
          `system:serviceaccounts:${namespace}`,
        ].every((group) => user.groups.includes(group))
      )
        return void response.sendStatus(403);
      if (!request.is('application/json')) return void response.sendStatus(415);
      response.locals.producer = producer;
      next();
    },
    express.json({ limit: '2kb', inflate: false }),
    async (request, response) => {
      const event = wire.safeParse(request.body);
      if (!event.success) return void response.sendStatus(400);
      const producer = z.string().parse(response.locals.producer);
      if (!(await evaluate(producer, event.data.type))) return void response.sendStatus(403);
      await writer.append({ producer: { component: producer, workloadId: producer } }, event.data);
      response.sendStatus(204);
    },
  );
  // Never audit an ingestion request or an audit dependency failure back through this route.
  const safeError: ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    const code = z
      .object({ code: z.string().optional(), status: z.number().optional() })
      .safeParse(error);
    if (code.success && code.data.status === 413) return void response.sendStatus(413);
    if (code.success && (code.data.status === 400 || code.data.code === 'INVALID_AUDIT_EVENT'))
      return void response.sendStatus(400);
    response.sendStatus(503);
  };
  app.use(safeError);
  app.use((_request, response) => response.sendStatus(404));
  return app;
}
