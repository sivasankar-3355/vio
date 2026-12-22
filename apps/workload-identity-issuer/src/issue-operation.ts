import { randomUUID } from 'node:crypto';
import { ASSIGNED_SCAN_WORKLOAD, type OperationTokenRequest } from '@vio/shared-types';
import type { createIssuerFoundation } from './foundation';
import { evaluateCredentialIssuance } from './opa-decision';
import { operationTokenRequest } from './token-request';
import { verifyAssignment } from './verify-assignment';

type IssuanceReason =
  | 'INVALID_INPUT'
  | 'AUTHENTICATION_FAILED'
  | 'OUT_OF_SCOPE'
  | 'NOT_AUTHORIZED'
  | 'POLICY_UNAVAILABLE';
interface IssuanceEvent {
  type: 'token.issuance';
  decision: 'ALLOW' | 'DENY';
  requestId: string;
  occurredAt: string;
  reasonCode?: IssuanceReason;
  actor?: typeof ASSIGNED_SCAN_WORKLOAD;
  scanId?: string;
  audience?: OperationTokenRequest['audience'];
  action?: OperationTokenRequest['action'];
  decisionId?: string;
}

interface IssuanceDependencies extends Pick<
  Awaited<ReturnType<typeof createIssuerFoundation>>,
  'authenticateBootstrap' | 'signAuthorizedOperation'
> {
  // A future authenticated audit adapter must acknowledge persistence before a token can leave.
  recordEvent?: (event: IssuanceEvent) => Promise<void>;
  verify?: typeof verifyAssignment;
  evaluate?: typeof evaluateCredentialIssuance;
}

/** Deterministic composition only. The production app does not mount an issuance route. */
export function createOperationIssuance(dependencies: IssuanceDependencies) {
  const verify = dependencies.verify ?? verifyAssignment;
  const evaluate = dependencies.evaluate ?? evaluateCredentialIssuance;

  return async (bootstrapToken: unknown, input: unknown) => {
    const audit = dependencies.recordEvent;
    if (!audit) return { outcome: 'unavailable' } as const;

    const requestId = randomUUID();
    const event: Omit<IssuanceEvent, 'decision'> = {
      type: 'token.issuance',
      requestId,
      occurredAt: new Date().toISOString(),
    };
    const deny = async (
      reasonCode: IssuanceReason,
      outcome: 'denied' | 'unavailable' = 'denied',
    ) => {
      await audit({ ...event, decision: 'DENY', reasonCode });
      return { outcome, requestId } as const;
    };

    try {
      const request = operationTokenRequest.safeParse(input);
      if (!request.success) return await deny('INVALID_INPUT');
      event.scanId = request.data.scanId;
      event.audience = request.data.audience;
      event.action = request.data.action;
      const identity = await dependencies.authenticateBootstrap(bootstrapToken);
      if (identity.outcome === 'unavailable')
        return await deny('AUTHENTICATION_FAILED', 'unavailable');
      if (identity.outcome !== 'authenticated' || identity.workloadId !== ASSIGNED_SCAN_WORKLOAD) {
        return await deny('AUTHENTICATION_FAILED');
      }
      event.actor = identity.workloadId;
      const verified = await verify(identity.workloadId, request.data);
      if (verified.outcome === 'unavailable')
        return await deny('POLICY_UNAVAILABLE', 'unavailable');
      if (verified.outcome !== 'verified') return await deny('OUT_OF_SCOPE');

      const decision = await evaluate(identity, request.data, verified.assignment);
      if (decision.reasonCode === 'UNAVAILABLE')
        return await deny('POLICY_UNAVAILABLE', 'unavailable');
      event.decisionId = decision.decisionId;
      if (!decision.allow) return await deny('NOT_AUTHORIZED');

      const token = await dependencies.signAuthorizedOperation({
        identity,
        request: request.data,
        assignment: verified.assignment,
        decision,
      });
      await audit({ ...event, decision: 'ALLOW' });
      return { outcome: 'issued', token, requestId } as const;
    } catch {
      return { outcome: 'unavailable', requestId } as const;
    }
  };
}
