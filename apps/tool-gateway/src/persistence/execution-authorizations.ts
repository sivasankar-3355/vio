import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { parseGitHubRepositoryUrl } from '@vio/repository-utils';
import { SCAN_ACTION_IDS, type ExecutionAuthorization, type ExecutionId } from '@vio/shared-types';
import { mongo, Schema, type Connection } from 'mongoose';
import { z } from 'zod';

import {
  action,
  idempotencyKey,
  hasOperationSnapshot,
  snapshot,
  uuid,
} from '../operation-contracts';
const repository = z
  .strictObject({ canonicalUrl: z.string(), owner: z.string(), repository: z.string() })
  .refine((value) => isDeepStrictEqual(parseGitHubRepositoryUrl(value.canonicalUrl), value));
const authorizationInput = z.strictObject({
  scanId: uuid,
  action,
  workerType: action,
  repository,
  snapshot: snapshot.optional(),
  requestingWorkload: z
    .string()
    .min(1)
    .max(256)
    .refine((value) => !/[^!-~]/.test(value)),
  authorizedAt: z.date(),
  expiresAt: z.date(),
  idempotencyKey,
  approval: z
    .strictObject({
      assignmentId: uuid,
      requestHash: z
        .string()
        .length(64)
        .regex(/^[0-9a-f]+$/),
      decisionRequestId: uuid,
    })
    .optional(),
});

type AuthorizationDocument = Omit<ExecutionAuthorization, 'executionId'> & {
  readonly _id: ExecutionId;
};

export class AuthorizationStoreError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

function validateStructure(input: z.infer<typeof authorizationInput>): void {
  if (input.action !== input.workerType) {
    throw new AuthorizationStoreError(
      'INVALID_WORKER_MAPPING',
      'Action and worker type do not match',
    );
  }
  if (!hasOperationSnapshot(input.action, input.snapshot)) {
    throw new AuthorizationStoreError('INVALID_EXECUTION_SNAPSHOT', 'Invalid execution snapshot');
  }
  if (input.expiresAt <= input.authorizedAt) {
    throw new AuthorizationStoreError(
      'INVALID_AUTHORIZATION_EXPIRY',
      'Invalid authorization expiry',
    );
  }
}

function checkedAuthorization(input: unknown): z.infer<typeof authorizationInput> {
  const result = authorizationInput.safeParse(input);
  if (!result.success) {
    throw new AuthorizationStoreError(
      'INVALID_EXECUTION_AUTHORIZATION',
      'Invalid execution authorization record',
    );
  }
  validateStructure(result.data);
  return result.data;
}

const repositorySchema = new Schema(
  {
    canonicalUrl: { type: String, required: true, immutable: true },
    owner: { type: String, required: true, immutable: true },
    repository: { type: String, required: true, immutable: true },
  },
  { _id: false, strict: 'throw' },
);
const snapshotSchema = new Schema(
  {
    commitSha: { type: String, required: true, immutable: true },
    artifactId: { type: String, required: true, immutable: true },
  },
  { _id: false, strict: 'throw' },
);
const approvalSchema = new Schema(
  {
    assignmentId: { type: String, required: true, immutable: true },
    requestHash: { type: String, required: true, immutable: true },
    decisionRequestId: { type: String, required: true, immutable: true },
  },
  { _id: false, strict: 'throw' },
);

const schema = new Schema<AuthorizationDocument>(
  {
    _id: {
      type: String,
      required: true,
      immutable: true,
      validate: (value: string) => uuid.safeParse(value).success,
    },
    scanId: { type: String, required: true, immutable: true },
    action: { type: String, required: true, immutable: true, enum: SCAN_ACTION_IDS },
    workerType: { type: String, required: true, immutable: true, enum: SCAN_ACTION_IDS },
    repository: { type: repositorySchema, required: true, immutable: true },
    snapshot: { type: snapshotSchema, immutable: true },
    requestingWorkload: { type: String, required: true, immutable: true },
    authorizedAt: { type: Date, required: true, immutable: true },
    expiresAt: { type: Date, required: true, immutable: true },
    idempotencyKey: { type: String, required: true, immutable: true },
    approval: { type: approvalSchema, immutable: true },
  },
  {
    collection: 'execution_authorizations',
    autoCreate: false,
    autoIndex: false,
    bufferCommands: false,
    strict: 'throw',
    strictQuery: 'throw',
    id: false,
    versionKey: false,
    writeConcern: { w: 'majority', j: true, wtimeout: 3000 },
  },
);

function toAuthorization(document: AuthorizationDocument): ExecutionAuthorization {
  const { _id, ...fields } = document;
  try {
    if (!uuid.safeParse(_id).success) throw new Error();
    return { executionId: _id, ...checkedAuthorization(fields) };
  } catch {
    throw storageError();
  }
}

function storageError(): AuthorizationStoreError {
  return new AuthorizationStoreError(
    'EXECUTION_AUTHORIZATION_STORAGE_ERROR',
    'Execution authorization storage unavailable',
  );
}

export function createExecutionAuthorizationRepository(connection: Connection) {
  const model = connection.models.ExecutionAuthorization
    ? connection.model<AuthorizationDocument>('ExecutionAuthorization')
    : connection.model<AuthorizationDocument>('ExecutionAuthorization', schema);

  return {
    async findById(executionId: ExecutionId): Promise<ExecutionAuthorization | null> {
      if (!uuid.safeParse(executionId).success) {
        throw new AuthorizationStoreError('INVALID_EXECUTION_ID', 'Invalid execution identifier');
      }
      try {
        const existing = await model.findById(executionId).maxTimeMS(3000).lean().exec();
        return existing ? toAuthorization(existing) : null;
      } catch {
        throw storageError();
      }
    },

    // The caller must already have authenticated, verified scope and obtained an allow decision.
    async recordApproved(input: unknown): Promise<ExecutionAuthorization> {
      const record = checkedAuthorization(input);
      const { scanId, idempotencyKey } = record;
      const executionId = randomUUID();
      try {
        await model.create({ _id: executionId, ...record });
        return { executionId, ...record };
      } catch (error: unknown) {
        if (!(error instanceof mongo.MongoServerError && error.code === 11000))
          throw storageError();
      }

      let existing: ExecutionAuthorization | undefined;
      try {
        const found = await model
          .findOne({ scanId, idempotencyKey })
          .readConcern('majority')
          .maxTimeMS(3000)
          .lean()
          .exec();
        if (found) existing = toAuthorization(found);
      } catch {
        throw storageError();
      }
      if (!existing) {
        throw new AuthorizationStoreError(
          'DUPLICATE_EXECUTION_ID',
          'Execution identifier already exists',
        );
      }
      if (
        existing.action !== record.action ||
        existing.workerType !== record.workerType ||
        existing.requestingWorkload !== record.requestingWorkload ||
        existing.approval?.assignmentId !== record.approval?.assignmentId ||
        existing.approval?.requestHash !== record.approval?.requestHash ||
        !isDeepStrictEqual(existing.repository, record.repository) ||
        !isDeepStrictEqual(existing.snapshot, record.snapshot)
      ) {
        throw new AuthorizationStoreError(
          'EXECUTION_IDEMPOTENCY_CONFLICT',
          'Idempotency key is already in use',
        );
      }
      return existing;
    },
  };
}
