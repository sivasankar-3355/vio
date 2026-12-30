import { randomUUID } from 'node:crypto';
import {
  AUDIT_ATTEMPTED_ACTIONS,
  AUDIT_DECISIONS,
  AUDIT_EVENT_CATEGORIES,
  AUDIT_REASON_CODES,
  SCAN_ACTION_IDS,
  type AuditEventType,
  type SecurityAuditEvent,
} from '@vio/shared-types';
import { mongo, type Connection } from 'mongoose';
import { z } from 'zod';

const uuid = z.uuidv4().lowercase();
const workloadId = z
  .string()
  .max(256)
  .refine(
    (value) =>
      /^[A-Za-z0-9][A-Za-z0-9._:/-]*$/.test(value) &&
      !/[\r\n]/.test(value) &&
      !/^eyJ[\w-]*\.[\w-]*\.[\w-]+(?:\.[\w-]*\.[\w-]+)?$/.test(value),
  );
const components = z.enum([
  'api',
  'tool-gateway',
  'workload-identity-issuer',
  'worker-dispatcher',
  'finding-processing',
  'memory-service',
  'audit-service',
  'orchestrator',
  'repository-intelligence',
  'remediation',
]);
const producerSchema = z.strictObject({ component: components, workloadId });
const actorSchema = z.discriminatedUnion('verification', [
  z.strictObject({ verification: z.literal('verified'), workloadId }),
  z.strictObject({ verification: z.literal('unverified') }),
]);
const correlation = z
  .strictObject({
    eventId: uuid.optional(),
    requestId: uuid.optional(),
    traceId: z
      .string()
      .length(32)
      .regex(/^[0-9a-f]+$/)
      .refine((id) => !/^0+$/.test(id))
      .optional(),
  })
  .refine(
    (value) =>
      value.eventId !== undefined || value.requestId !== undefined || value.traceId !== undefined,
  );
const resource = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('scan'), scanId: uuid }),
  z.strictObject({ kind: z.literal('execution'), executionId: uuid }),
  z.strictObject({ kind: z.literal('artifact'), artifactId: uuid }),
  z.strictObject({ kind: z.literal('memory'), memoryId: uuid }),
]);

type ProducerComponent = z.infer<typeof components>;
const receiverComponents = new Set<ProducerComponent>(components.options);
const eventRules = {
  'scan.lifecycle': ['api', 'transition-scan'],
  'workload.authentication': [receiverComponents, 'authenticate-workload'],
  'token.issuance': ['workload-identity-issuer', 'issue-token'],
  'api.authorization': [receiverComponents, 'call-api'],
  'operation.authorization': ['tool-gateway', ...SCAN_ACTION_IDS],
  'agent.invocation': ['tool-gateway', 'invoke-agent'],
  'worker.lifecycle': ['worker-dispatcher', 'transition-execution'],
  'artifact.access': ['finding-processing', 'read-artifact'],
  'artifact.validation': ['finding-processing', 'validate-artifact'],
  'scanner.result-validation': ['finding-processing', 'validate-result'],
  'memory.access': ['memory-service', 'read-memory'],
  'memory.mutation': ['memory-service', 'mutate-memory'],
  'policy.failure': [receiverComponents, 'evaluate-policy'],
} as const satisfies Record<AuditEventType, readonly unknown[]>;
const requiresDecision = new Set<AuditEventType>([
  'workload.authentication',
  'token.issuance',
  'api.authorization',
  'operation.authorization',
  'agent.invocation',
  'artifact.access',
  'memory.access',
  'policy.failure',
]);

export const auditEventInput = z.strictObject({
  type: z.enum(Object.keys(AUDIT_EVENT_CATEGORIES).filter(isEventType)),
  scanId: uuid.optional(),
  executionId: uuid.optional(),
  correlation: correlation.optional(),
  action: z.enum([...AUDIT_ATTEMPTED_ACTIONS, ...SCAN_ACTION_IDS]),
  resource: resource.optional(),
  decision: z.enum(AUDIT_DECISIONS).optional(),
  reasonCode: z.enum(AUDIT_REASON_CODES).optional(),
  occurredAt: z.date(),
});

function isEventType(value: string): value is AuditEventType {
  return Object.hasOwn(AUDIT_EVENT_CATEGORIES, value);
}

type AuditDocument = Omit<SecurityAuditEvent, 'eventId'> & { readonly _id: string };

class AuditStoreError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export function createAuditEventWriter(connection: Pick<Connection, 'db'>) {
  if (!connection.db) throw new AuditStoreError('AUDIT_STORAGE_ERROR', 'Audit storage unavailable');
  const events = connection.db.collection<AuditDocument>('audit_events', { ignoreUndefined: true });

  return {
    // The caller must supply verified identities separately from producer-reported event data.
    async append(identity: unknown, input: unknown): Promise<SecurityAuditEvent> {
      const context = z
        .strictObject({
          producer: producerSchema,
          actor: actorSchema.optional(),
        })
        .safeParse(identity);
      const parsed = auditEventInput.safeParse(input);
      if (!context.success || !parsed.success) {
        throw new AuditStoreError('INVALID_AUDIT_EVENT', 'Invalid audit event');
      }
      const { producer, actor } = context.data;
      const event = parsed.data;
      const [reporter, ...actions] = eventRules[event.type];
      const allowedReporter =
        typeof reporter === 'string'
          ? producer.component === reporter
          : reporter.has(producer.component);
      if (
        !allowedReporter ||
        !actions.some((action) => action === event.action) ||
        (event.executionId !== undefined && event.scanId === undefined) ||
        (event.resource?.kind === 'scan' && event.resource.scanId !== event.scanId) ||
        (event.resource?.kind === 'execution' &&
          event.resource.executionId !== event.executionId) ||
        (requiresDecision.has(event.type) && event.decision === undefined) ||
        (event.type === 'policy.failure' && event.decision !== 'DENY') ||
        (event.decision === 'DENY' && event.reasonCode === undefined) ||
        (event.type === 'workload.authentication' &&
          ((event.decision === 'DENY' && actor?.verification === 'verified') ||
            (event.decision === 'ALLOW' && actor?.verification !== 'verified')))
      ) {
        throw new AuditStoreError('INVALID_AUDIT_EVENT', 'Invalid audit event');
      }

      const eventId = randomUUID();
      const data = {
        ...event,
        schemaVersion: 1 as const,
        category: AUDIT_EVENT_CATEGORIES[event.type],
        producer,
        actor,
        recordedAt: new Date(),
      };
      try {
        const result = await events.insertOne(
          { ...data, _id: eventId },
          { writeConcern: { w: 1, journal: true } },
        );
        if (!result.acknowledged) {
          throw new AuditStoreError('AUDIT_STORAGE_ERROR', 'Audit storage unavailable');
        }
        return { ...data, eventId };
      } catch (error) {
        if (error instanceof mongo.MongoServerError && error.code === 11000) {
          throw new AuditStoreError('DUPLICATE_AUDIT_ID', 'Audit identifier already exists');
        }
        throw new AuditStoreError('AUDIT_STORAGE_ERROR', 'Audit storage unavailable');
      }
    },
  };
}
