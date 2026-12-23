import {
  EXECUTION_FAILURE_CODES,
  EXECUTION_STATUSES,
  type ExecutionId,
  type ExecutionState,
  type ExecutionStatus,
} from '@vio/shared-types';
import { mongo, Schema, type Connection } from 'mongoose';
import { z } from 'zod';
import { attemptNumber, workerJobName, workerNamespace } from '../worker-jobs';

const transitions: Readonly<Record<ExecutionStatus, readonly ExecutionStatus[]>> = {
  QUEUED: ['DISPATCHING', 'FAILED', 'TIMED_OUT', 'CANCELLED'],
  DISPATCHING: ['RUNNING', 'FAILED', 'TIMED_OUT', 'CANCELLED'],
  RUNNING: ['COMPLETED', 'FAILED', 'TIMED_OUT', 'CANCELLED'],
  COMPLETED: [],
  FAILED: [],
  TIMED_OUT: [],
  CANCELLED: [],
};

/** Checks lifecycle shape only. A future dispatcher must separately verify the worker outcome. */
export function canTransitionExecution(from: ExecutionStatus, to: ExecutionStatus): boolean {
  return Object.hasOwn(transitions, from) && transitions[from].includes(to);
}

type StateDocument = Omit<ExecutionState, 'executionId'> & { readonly _id: ExecutionId };

class ExecutionStateStoreError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

const uuid = z.uuidv4().refine((id) => id === id.toLowerCase());
const jobSchema = new Schema(
  {
    namespace: { type: String, required: true, maxlength: 63 },
    name: { type: String, required: true, maxlength: 253 },
    uid: { type: String, required: true, maxlength: 128 },
    podUid: { type: String, validate: (value: string) => z.uuidv4().safeParse(value).success },
  },
  { _id: false, strict: 'throw' },
);

const schema = new Schema<StateDocument>(
  {
    _id: {
      type: String,
      immutable: true,
      required: true,
      validate: (value: string) => uuid.safeParse(value).success,
    },
    status: { type: String, enum: EXECUTION_STATUSES, required: true },
    attemptCount: { type: Number, min: 0, required: true, validate: Number.isSafeInteger },
    claimedAt: Date,
    deadlineAt: Date,
    job: jobSchema,
    startedAt: Date,
    completedAt: Date,
    updatedAt: { type: Date, required: true },
    failureCode: { type: String, enum: EXECUTION_FAILURE_CODES },
  },
  {
    collection: 'execution_states',
    autoCreate: false,
    autoIndex: false,
    bufferCommands: false,
    strict: 'throw',
    strictQuery: 'throw',
    id: false,
    versionKey: false,
  },
);

function checkedId(input: unknown): ExecutionId {
  const id = uuid.safeParse(input);
  if (!id.success)
    throw new ExecutionStateStoreError('INVALID_EXECUTION_ID', 'Invalid execution identifier');
  return id.data;
}

function toState(document: StateDocument): ExecutionState {
  const { _id, ...state } = document;
  return { executionId: _id, ...state };
}

async function query<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch {
    throw new ExecutionStateStoreError(
      'EXECUTION_STATE_STORAGE_ERROR',
      'Execution state storage unavailable',
    );
  }
}

export function createExecutionStateRepository(connection: Connection) {
  const model = connection.models.ExecutionState
    ? connection.model<StateDocument>('ExecutionState')
    : connection.model<StateDocument>('ExecutionState', schema);

  return {
    async recordCreatedJob(
      executionId: ExecutionId,
      attempt: number,
      input: unknown,
      deadlineAt: Date,
    ) {
      const id = checkedId(executionId);
      const job = z
        .strictObject({
          namespace: z.literal(workerNamespace),
          name: z.literal(workerJobName(id, attemptNumber.parse(attempt))),
          uid: z.uuid(),
        })
        .parse(input);
      const deadline = z.date().parse(deadlineAt);
      const state = await query(() =>
        model
          .findOneAndUpdate(
            {
              _id: id,
              status: 'DISPATCHING',
              attemptCount: attempt,
              job: { $exists: false },
              $expr: { $lt: ['$$NOW', deadline] },
            },
            { $set: { job, deadlineAt: deadline }, $currentDate: { updatedAt: true } },
            { returnDocument: 'after', runValidators: true },
          )
          .lean()
          .exec(),
      );
      return Boolean(state);
    },
    async recordObservedWorker(
      executionId: ExecutionId,
      attempt: number,
      input: unknown,
      deadlineAt: Date,
    ) {
      const id = checkedId(executionId);
      const job = z
        .strictObject({
          namespace: z.literal(workerNamespace),
          name: z.literal(workerJobName(id, attemptNumber.parse(attempt))),
          uid: z.uuid(),
          podUid: z.uuidv4(),
        })
        .parse(input);
      const deadline = z.date().parse(deadlineAt);
      const state = await query(() =>
        model
          .findOneAndUpdate(
            {
              _id: id,
              status: 'DISPATCHING',
              attemptCount: attempt,
              'job.uid': job.uid,
              'job.name': job.name,
              'job.namespace': job.namespace,
              'job.podUid': { $exists: false },
              deadlineAt: { $gte: deadline },
              $expr: { $lt: ['$$NOW', deadline] },
            },
            {
              $set: { 'job.podUid': job.podUid, deadlineAt: deadline, status: 'RUNNING' },
              $currentDate: { startedAt: true, updatedAt: true },
            },
            { returnDocument: 'after', runValidators: true },
          )
          .lean()
          .exec(),
      );
      return Boolean(state);
    },
    async findById(executionId: ExecutionId): Promise<ExecutionState | null> {
      const id = checkedId(executionId);
      const existing = await query(() => model.findById(id).lean().exec());
      return existing ? toState(existing) : null;
    },

    // Invoke only after independently verifying approval against current trusted scan state.
    async ensureQueued(executionId: ExecutionId): Promise<ExecutionState> {
      const id = checkedId(executionId);
      const state = await query(async () => {
        try {
          return await model
            .findOneAndUpdate(
              { _id: id },
              { $setOnInsert: { status: 'QUEUED', attemptCount: 0, updatedAt: new Date() } },
              { upsert: true, returnDocument: 'after', runValidators: true },
            )
            .lean()
            .exec();
        } catch (error: unknown) {
          if (!(error instanceof mongo.MongoServerError && error.code === 11000)) throw error;
          return model.findById(id).lean().exec();
        }
      });
      if (!state)
        throw new ExecutionStateStoreError(
          'EXECUTION_STATE_STORAGE_ERROR',
          'Execution state storage unavailable',
        );
      return toState(state);
    },

    async claimQueued(executionId: ExecutionId): Promise<ExecutionState> {
      const id = checkedId(executionId);
      const state = await query(() =>
        model
          .findOneAndUpdate(
            { _id: id, status: 'QUEUED', attemptCount: 0 },
            {
              $set: { status: 'DISPATCHING' },
              $inc: { attemptCount: 1 },
              $currentDate: { claimedAt: true, updatedAt: true },
            },
            { returnDocument: 'after', upsert: false, runValidators: true },
          )
          .lean()
          .exec(),
      );
      if (!state) {
        throw new ExecutionStateStoreError(
          'EXECUTION_CLAIM_CONFLICT',
          'Execution could not be claimed',
        );
      }
      return toState(state);
    },
  };
}
