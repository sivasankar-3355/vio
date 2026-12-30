import {
  ASSIGNED_SCAN_WORKLOAD,
  ASSIGNMENT_HANDOFF_VERIFY_ROUTE,
  GATEWAY_BOOTSTRAP_REVIEW_ROUTE,
  SCAN_INITIATION_ROUTE,
  type ScanAssignmentHandoff,
  type SecurityAuditEvent,
} from '@vio/shared-types';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { handoffSchema } from './assignment-context';

const token = z
  .string()
  .max(8192)
  .regex(/^[\w-]+\.[\w-]+\.[\w-]+$/);

export async function verifyGatewayBootstrap(input: unknown) {
  const supplied = token.safeParse(input);
  if (!supplied.success) return 'denied';
  try {
    const signal = AbortSignal.timeout(8000);
    const credential = token.parse(
      (
        await readFile('/var/run/vio/bootstrap/vio-workload-identity-issuer.token', {
          encoding: 'utf8',
          signal,
        })
      ).trim(),
    );
    const response = await fetch(
      'http://vio-issuer-bootstrap-review.vio-platform.svc.cluster.local:3004' +
        GATEWAY_BOOTSTRAP_REVIEW_ROUTE,
      {
        method: 'POST',
        redirect: 'error',
        signal,
        headers: { 'content-type': 'application/json', authorization: `Bearer ${credential}` },
        body: JSON.stringify({ gatewayToken: supplied.data }),
      },
    );
    await response.body?.cancel();
    if (response.status === 204) return 'verified';
    return response.status === 403 ? 'denied' : 'unavailable';
  } catch {
    return 'unavailable';
  }
}

const currentAssignment = z.strictObject({
  scanId: handoffSchema.shape.scanId,
  assignmentId: handoffSchema.shape.scanId,
  workloadId: z.literal(ASSIGNED_SCAN_WORKLOAD),
  status: z.literal('ACTIVE'),
  scanStatus: z.literal('INITIALIZING'),
  expiresAt: z.iso.datetime({ precision: 3 }),
});

export async function readCurrentHandoff(handoff: ScanAssignmentHandoff): Promise<unknown> {
  const signal = AbortSignal.timeout(5000);
  const credential = token.parse(
    (
      await readFile('/var/run/vio/bootstrap/vio-api-gateway.token', { encoding: 'utf8', signal })
    ).trim(),
  );
  const response = await fetch(
    'http://vio-api-handoff.vio-app.svc.cluster.local:3007' +
      ASSIGNMENT_HANDOFF_VERIFY_ROUTE.replace(
        ':scanId',
        handoffSchema.shape.scanId.parse(handoff.scanId),
      ),
    {
      method: 'POST',
      redirect: 'error',
      signal,
      headers: { 'content-type': 'application/json', authorization: `Bearer ${credential}` },
      body: JSON.stringify({ assignmentCredential: handoff.assignmentCredential }),
    },
  );
  if (response.status !== 200 || !response.body) {
    await response.body?.cancel();
    return response.status === 403 ? null : undefined;
  }
  const bytes = new Uint8Array(2048);
  let offset = 0;
  const reader = response.body.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (offset + value.length > bytes.length) {
        await reader.cancel();
        throw new Error('Handoff response unavailable');
      }
      bytes.set(value, offset);
      offset += value.length;
    }
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, offset)));
}

type CurrentAssignment = z.infer<typeof currentAssignment>;

const decisionSchema = z.strictObject({
  result: z.discriminatedUnion('allow', [
    z.strictObject({ allow: z.literal(true), reasonCode: z.literal('ALLOWED') }),
    z.strictObject({ allow: z.literal(false), reasonCode: z.literal('DENIED') }),
  ]),
  decision_id: z.uuid().optional(),
});

async function evaluateInitiation(assignment: CurrentAssignment) {
  try {
    const { scanStatus, ...verifiedAssignment } = assignment;
    const { scanId } = verifiedAssignment;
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
                workloadId: 'api',
                kind: 'kubernetes-tokenreview',
                audience: 'vio-orchestrator',
              },
              request: {
                destination: 'orchestrator',
                method: 'POST',
                path: SCAN_INITIATION_ROUTE,
                scanId,
              },
              scan: { scanId, status: scanStatus },
              assignment: verifiedAssignment,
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
      return 'unavailable';
    }
    const reader = response.body.getReader();
    const bytes = new Uint8Array(4096);
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value.length + size > bytes.length) {
          await reader.cancel();
          return 'unavailable';
        }
        bytes.set(value, size);
        size += value.length;
      }
    } finally {
      reader.releaseLock();
    }
    const result = decisionSchema.parse(
      JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size))),
    );
    return result.result.allow ? 'allowed' : 'denied';
  } catch {
    return 'unavailable';
  }
}

interface InitiationDependencies {
  /** Must verify the raw handoff proof and current INITIALIZING state independently. */
  readCurrent: (handoff: ScanAssignmentHandoff) => Promise<unknown>;
  recordEvent: (
    event: Pick<
      SecurityAuditEvent,
      | 'type'
      | 'category'
      | 'producer'
      | 'actor'
      | 'scanId'
      | 'correlation'
      | 'action'
      | 'decision'
      | 'reasonCode'
      | 'occurredAt'
    >,
  ) => Promise<void>;
  verify?: typeof verifyGatewayBootstrap;
  evaluate?: typeof evaluateInitiation;
}

/** Dormant PEP. No approved Orchestrator transport for a live current-state resolver exists. */
export async function authorizeInitiation(
  dependencies: InitiationDependencies,
  gatewayBearer: unknown,
  body: unknown,
) {
  let authenticated = false;
  let scanId: string | undefined;
  async function decide() {
    const sender = await (dependencies.verify ?? verifyGatewayBootstrap)(gatewayBearer);
    if (sender !== 'verified') return sender;
    authenticated = true;
    const handoff = handoffSchema.safeParse(body);
    if (!handoff.success || Date.parse(handoff.data.assignmentExpiresAt) <= Date.now())
      return 'denied';
    scanId = handoff.data.scanId;

    const current = await dependencies.readCurrent(handoff.data);
    if (current === null) return 'denied';
    const assignment = currentAssignment.safeParse(current);
    if (!assignment.success) return 'unavailable';
    if (
      assignment.data.scanId !== scanId ||
      assignment.data.expiresAt !== handoff.data.assignmentExpiresAt ||
      Date.parse(assignment.data.expiresAt) <= Date.now()
    )
      return 'denied';
    return (dependencies.evaluate ?? evaluateInitiation)(assignment.data);
  }

  const outcome = await decide().catch(() => 'unavailable' as const);
  try {
    await dependencies.recordEvent({
      type: 'api.authorization',
      category: 'authorization',
      producer: { workloadId: 'orchestrator', component: 'orchestrator' },
      actor: authenticated
        ? { verification: 'verified', workloadId: 'api' }
        : { verification: 'unverified' },
      scanId,
      correlation: { requestId: randomUUID() },
      action: 'call-api',
      decision: outcome === 'allowed' ? 'ALLOW' : 'DENY',
      ...(outcome !== 'allowed' && {
        reasonCode:
          outcome === 'unavailable'
            ? 'POLICY_UNAVAILABLE'
            : authenticated
              ? 'NOT_AUTHORIZED'
              : 'AUTHENTICATION_FAILED',
      }),
      occurredAt: new Date(),
    });
    return outcome;
  } catch {
    return 'unavailable';
  }
}
