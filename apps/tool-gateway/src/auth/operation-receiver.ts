import { randomUUID } from 'node:crypto';
import type { AuditReasonCode, SecurityAuditEvent } from '@vio/shared-types';
import type { RequestHandler } from 'express';
import { idempotencyKey } from '../operation-contracts';
import { checkOperationScope, createWorkloadAuthentication } from './middleware';
import type { createOperationTokenVerifier } from './operation-token';
import {
  evaluateOperation,
  operation,
  parseOperationAuthority,
  readOperationAuthority,
} from './operation-authority';

type OperationAudit = Pick<
  SecurityAuditEvent,
  | 'type'
  | 'category'
  | 'producer'
  | 'actor'
  | 'scanId'
  | 'correlation'
  | 'action'
  | 'resource'
  | 'decision'
  | 'reasonCode'
  | 'occurredAt'
>;

const requestBody = operation.extend({
  idempotencyKey,
});

/** Authorization-only handler. No execution record or queue writes belong to this module. */
export function createOperationReceiver(
  verify: ReturnType<typeof createOperationTokenVerifier>,
  recordEvent: (event: OperationAudit) => Promise<void>,
  read = readOperationAuthority,
  evaluate = evaluateOperation,
) {
  const auth = createWorkloadAuthentication(verify, async (unavailable) => {
    await recordEvent({
      type: 'operation.authorization',
      category: 'authorization',
      producer: { workloadId: 'tool-gateway', component: 'operation-receiver' },
      actor: { verification: 'unverified' },
      correlation: { requestId: randomUUID() },
      action: 'evaluate-policy',
      decision: 'DENY',
      reasonCode: unavailable ? 'POLICY_UNAVAILABLE' : 'AUTHENTICATION_FAILED',
      occurredAt: new Date(),
    });
  });
  const authorize: RequestHandler = async (request, response) => {
    response.set('Cache-Control', 'no-store');
    const credential = auth.contextFor(request);
    const { success, data } = requestBody.safeParse(request.body);

    async function finish(status: number, reasonCode?: AuditReasonCode) {
      try {
        await recordEvent({
          type: 'operation.authorization',
          category: 'authorization',
          producer: { workloadId: 'tool-gateway', component: 'operation-receiver' },
          actor: credential
            ? { verification: 'verified', workloadId: credential.workloadId }
            : { verification: 'unverified' },
          ...(credential && {
            scanId: credential.scanId,
            resource: { kind: 'scan', scanId: credential.scanId },
          }),
          correlation: { requestId: randomUUID() },
          action: credential?.actions[0] ?? 'evaluate-policy',
          decision: reasonCode ? 'DENY' : 'ALLOW',
          reasonCode,
          occurredAt: new Date(),
        });
        response.sendStatus(status);
      } catch {
        response.sendStatus(503);
      }
    }

    try {
      if (!credential) return await finish(401, 'AUTHENTICATION_FAILED');
      if (!success) return await finish(400, 'INVALID_INPUT');
      const proposed = { scanId: data.scanId, action: data.action, target: data.target };
      if (checkOperationScope(credential, proposed) !== 'matched')
        return await finish(403, 'OUT_OF_SCOPE');

      const result = await read(credential, proposed);
      if (result.outcome === 'unavailable') return await finish(503, 'POLICY_UNAVAILABLE');
      if (result.outcome === 'denied') return await finish(403, 'OUT_OF_SCOPE');

      const parsed = parseOperationAuthority(result.data);
      if (!parsed.success) return await finish(503, 'POLICY_UNAVAILABLE');
      const current = parsed.data;
      const assignmentExpiry = Date.parse(current.assignmentExpiresAt);
      const expected = {
        scanId: current.scanId,
        action: data.action,
        target: {
          repositoryUrl: current.repository.canonicalUrl,
          ...(current.snapshot && { snapshot: current.snapshot }),
        },
      };
      if (
        current.assignmentId !== credential.assignmentId ||
        current.workloadId !== credential.workloadId ||
        !current.allowedActions.includes(data.action) ||
        current.status !== (data.action === 'repository-checkout' ? 'INITIALIZING' : 'RUNNING') ||
        checkOperationScope(credential, expected) !== 'matched' ||
        assignmentExpiry <= Date.now() ||
        credential.expiresAt > Math.floor(assignmentExpiry / 1000) ||
        credential.expiresAt <= Math.floor(Date.now() / 1000)
      )
        return await finish(403, 'OUT_OF_SCOPE');

      const decision = await evaluate(credential, proposed, current);
      if (decision === 'unavailable') return await finish(503, 'POLICY_UNAVAILABLE');
      if (decision !== 'allowed') return await finish(403, 'NOT_AUTHORIZED');
      if (assignmentExpiry <= Date.now() || credential.expiresAt <= Math.floor(Date.now() / 1000))
        return await finish(403, 'INVALID_STATE');
      return await finish(501);
    } catch {
      return await finish(503, 'POLICY_UNAVAILABLE');
    }
  };
  return { authenticate: auth.authenticate, authorize };
}
