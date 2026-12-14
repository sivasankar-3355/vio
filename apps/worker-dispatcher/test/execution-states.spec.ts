import { randomUUID } from 'node:crypto';
import { EXECUTION_STATUSES, type ExecutionState, type ExecutionStatus } from '@vio/shared-types';
import mongoose from 'mongoose';
import { afterEach, expect, it, vi } from 'vitest';
import {
  canTransitionExecution,
  createExecutionStateRepository,
} from '../src/persistence/execution-states';

const connection = mongoose.createConnection();
const store = createExecutionStateRepository(connection);
const collection = connection.collection<Omit<ExecutionState, 'executionId'> & { _id: string }>(
  'execution_states',
);
const update = vi.spyOn(collection, 'findOneAndUpdate');

afterEach(() => update.mockReset());

it('allows only forward execution transitions and keeps every terminal state final', () => {
  const expected: Partial<Record<ExecutionStatus, ExecutionStatus[]>> = {
    QUEUED: ['DISPATCHING', 'FAILED', 'TIMED_OUT', 'CANCELLED'],
    DISPATCHING: ['RUNNING', 'FAILED', 'TIMED_OUT', 'CANCELLED'],
    RUNNING: ['COMPLETED', 'FAILED', 'TIMED_OUT', 'CANCELLED'],
  };
  for (const status of EXECUTION_STATUSES) {
    expect(EXECUTION_STATUSES.filter((next) => canTransitionExecution(status, next))).toEqual(
      expected[status] ?? [],
    );
  }
});

it('claims only an unattempted queued record and writes claim metadata atomically', async () => {
  const id = randomUUID();
  const now = new Date();
  update.mockResolvedValueOnce({
    _id: id,
    status: 'DISPATCHING',
    attemptCount: 1,
    updatedAt: now,
    claimedAt: now,
  });
  await expect(store.claimQueued(id)).resolves.toEqual({
    executionId: id,
    status: 'DISPATCHING',
    attemptCount: 1,
    updatedAt: now,
    claimedAt: now,
  });
  expect(update).toHaveBeenCalledExactlyOnceWith(
    { _id: id, status: 'QUEUED', attemptCount: 0 },
    {
      $set: { status: 'DISPATCHING' },
      $inc: { attemptCount: 1 },
      $currentDate: { claimedAt: true, updatedAt: true },
    },
    expect.objectContaining({ upsert: false, returnDocument: 'after' }),
  );
});

it('rejects malformed identifiers before any query', async () => {
  await expect(store.claimQueued('invalid')).rejects.toMatchObject({
    code: 'INVALID_EXECUTION_ID',
  });
  expect(update).not.toHaveBeenCalled();
});

it('rejects a conflicting claim', async () => {
  update.mockResolvedValueOnce(null);
  await expect(store.claimQueued(randomUUID())).rejects.toMatchObject({
    code: 'EXECUTION_CLAIM_CONFLICT',
  });
});

it('sanitizes database errors', async () => {
  update.mockRejectedValueOnce(new Error('mongodb://sensitive-fixture'));
  await expect(store.claimQueued(randomUUID())).rejects.toMatchObject({
    code: 'EXECUTION_STATE_STORAGE_ERROR',
    message: 'Execution state storage unavailable',
  });
});
