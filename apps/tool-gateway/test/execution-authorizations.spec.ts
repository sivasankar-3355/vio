import { randomUUID } from 'node:crypto';
import mongoose from 'mongoose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createExecutionAuthorizationRepository } from '../src/persistence/execution-authorizations';

const connection = mongoose.createConnection();
const store = createExecutionAuthorizationRepository(connection);
const insert = vi.spyOn(connection.collection('execution_authorizations'), 'insertOne');
const checkout = {
  scanId: randomUUID(),
  action: 'repository-checkout',
  workerType: 'repository-checkout',
  repository: {
    canonicalUrl: 'https://github.com/vio-labs/demo',
    owner: 'vio-labs',
    repository: 'demo',
  },
  requestingWorkload: 'orchestrator',
  authorizedAt: new Date('2026-12-14T00:00:00Z'),
  expiresAt: new Date('2026-12-14T00:10:00Z'),
  idempotencyKey: 'checkout-one',
} as const;
const snapshot = { commitSha: 'a'.repeat(40), artifactId: 'snapshot-test' };

afterEach(() => insert.mockReset());

describe('execution authorization persistence', () => {
  it.each([checkout, { ...checkout, action: 'sast', workerType: 'sast', snapshot } as const])(
    'records a structurally valid $action approval with a server-generated UUID',
    async (input) => {
      insert.mockResolvedValueOnce({
        acknowledged: true,
        insertedId: new mongoose.Types.ObjectId(),
      });
      const result = await store.recordApproved(input);
      expect(result.executionId).toMatch(/^[0-9a-f-]{36}$/);
      expect(result).toMatchObject(input);
      expect(insert).toHaveBeenCalledOnce();
    },
  );

  it.each([
    [{ action: 'dast' }, 'INVALID_EXECUTION_AUTHORIZATION'],
    [{ workerType: 'shell' }, 'INVALID_EXECUTION_AUTHORIZATION'],
    [{ workerType: 'sast' }, 'INVALID_WORKER_MAPPING'],
    [{ action: 'sast', workerType: 'sast' }, 'INVALID_EXECUTION_SNAPSHOT'],
    [{ snapshot }, 'INVALID_EXECUTION_SNAPSHOT'],
    [
      { action: 'sast', workerType: 'sast', snapshot: { ...snapshot, commitSha: 'x'.repeat(40) } },
      'INVALID_EXECUTION_AUTHORIZATION',
    ],
    [{ expiresAt: checkout.authorizedAt }, 'INVALID_AUTHORIZATION_EXPIRY'],
    [
      {
        repository: {
          ...checkout.repository,
          canonicalUrl: 'https://github.com/vio-labs/demo.git',
        },
      },
      'INVALID_EXECUTION_AUTHORIZATION',
    ],
    [{ executionId: randomUUID() }, 'INVALID_EXECUTION_AUTHORIZATION'],
    [{ credentials: 'fixture-token' }, 'INVALID_EXECUTION_AUTHORIZATION'],
    [{ scanId: { $ne: null } }, 'INVALID_EXECUTION_AUTHORIZATION'],
  ])('rejects inconsistent or extra fields before persistence', async (patch, code) => {
    await expect(store.recordApproved({ ...checkout, ...patch })).rejects.toMatchObject({ code });
    expect(insert).not.toHaveBeenCalled();
  });

  it('declares every stored field, including nested fields, immutable and exposes no mutation method', () => {
    const schema = connection.model('ExecutionAuthorization').schema;
    for (const path of [
      '_id',
      'scanId',
      'action',
      'workerType',
      'repository',
      'snapshot',
      'repository.canonicalUrl',
      'repository.owner',
      'repository.repository',
      'snapshot.commitSha',
      'snapshot.artifactId',
      'requestingWorkload',
      'authorizedAt',
      'expiresAt',
      'idempotencyKey',
    ]) {
      expect(schema.path(path).options).toMatchObject({ immutable: true });
    }
    expect(Object.keys(store).sort()).toEqual(['findById', 'recordApproved']);
  });

  it('returns a sanitized storage error', async () => {
    insert.mockRejectedValueOnce(new Error('mongodb://sensitive-fixture'));
    await expect(store.recordApproved(checkout)).rejects.toMatchObject({
      code: 'EXECUTION_AUTHORIZATION_STORAGE_ERROR',
      message: 'Execution authorization storage unavailable',
    });
  });
});
