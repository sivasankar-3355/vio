import { randomUUID } from 'node:crypto';
import type { AuditReasonCode, SecurityAuditEvent } from '@vio/shared-types';
import type { RequestHandler } from 'express';
import type { createExecutionSubmission } from '../execution-submission';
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
  | 'executionId'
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

/** Composed only in controlled fixtures until live receiving prerequisites are verified. */
export function createOperationReceiver(
  verify: ReturnType<typeof createOperationTokenVerifier>,
  recordEvent: (event: OperationAudit) => Promise<void>,
  read = readOperationAuthority,
  evaluate = evaluateOperation,
  submit?: ReturnType<typeof createExecutionSubmission>,
) {
  const auth = createWorkloadAuthentication(verify, async (unavailable) => {
    await recordEvent({
      type: 'workload.authentication',
      category: 'workload-authentication',
      producer: { workloadId: 'tool-gateway', component: 'tool-gateway' },
      actor: { verification: 'unverified' },
      correlation: { requestId: randomUUID() },
      action: 'authenticate-workload',
      decision: 'DENY',
      reasonCode: unavailable ? 'POLICY_UNAVAILABLE' : 'AUTHENTICATION_FAILED',
      occurredAt: new Date(),
    });
  });
  const authorize: RequestHandler = async (request, response) => {
    response.set('Cache-Control', 'no-store');
    const credential = auth.contextFor(request);
    const { success, data } = requestBody.safeParse(request.body);
    const requestId = randomUUID();

    function audit(reasonCode?: AuditReasonCode, executionId?: string) {
      return recordEvent({
        type: 'operation.authorization',
        category: 'authorization',
        producer: { workloadId: 'tool-gateway', component: 'tool-gateway' },
        actor: credential
          ? { verification: 'verified', workloadId: credential.workloadId }
          : { verification: 'unverified' },
        ...(credential && {
          scanId: credential.scanId,
          resource: { kind: 'scan', scanId: credential.scanId },
        }),
        ...(executionId && { executionId, resource: { kind: 'execution', executionId } }),
        correlation: { requestId },
        action: credential?.actions[0] ?? 'evaluate-policy',
        decision: reasonCode ? 'DENY' : 'ALLOW',
        reasonCode,
        occurredAt: new Date(),
      });
    }

    async function finish(status: number, reasonCode: AuditReasonCode) {
      try {
        await audit(reasonCode);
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
      try {
        await audit();
      } catch {
        return response.sendStatus(503);
      }
      if (!submit) return response.sendStatus(501);
      const resultOfSubmission = await submit({
        current,
        action: data.action,
        idempotencyKey: data.idempotencyKey,
        decisionRequestId: requestId,
        credentialExpiresAt: credential.expiresAt,
      });
      switch (resultOfSubmission.outcome) {
        case 'accepted':
          return response
            .status(202)
            .json({ executionId: resultOfSubmission.executionId, status: 'ACCEPTED' });
        case 'publish-failed':
          try {
            await audit('INVALID_STATE', resultOfSubmission.executionId);
          } catch {
            // The response remains unavailable even if failure-event delivery also failed.
          }
          return response.sendStatus(503);
        case 'conflict':
        case 'expired':
          return response.sendStatus(409);
        case 'busy':
        case 'unavailable':
          return response.sendStatus(503);
      }
    } catch {
      return await finish(503, 'POLICY_UNAVAILABLE');
    }
  };
  return { authenticate: auth.authenticate, authorize };
}
