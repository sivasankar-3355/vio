import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import dotenv from 'dotenv';
import mongoose, { type Connection } from 'mongoose';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { createExecutionAuthorizationRepository } from '../../../apps/tool-gateway/src/persistence/execution-authorizations';
import { createExecutionStateRepository } from '../../../apps/worker-dispatcher/src/persistence/execution-states';

const scanId = randomUUID();
const endpoint = 'mongodb://127.0.0.1:27017/vio';
const authorizationCollection = 'execution_authorizations';
const stateCollection = 'execution_states';
const options = { serverSelectionTimeoutMS: 5000, connectTimeoutMS: 5000, socketTimeoutMS: 5000 };
type FixtureApproval = {
  _id: string;
  scanId: string;
  idempotencyKey: string;
};

const users = [
  { name: `test_tool_${scanId}`, role: 'vio_tool_gateway_execution' },
  { name: `test_dispatch_${scanId}`, role: 'vio_worker_dispatcher_execution' },
];
const createdUsers: string[] = [];
const connections: Connection[] = [];
let admin: Connection | undefined;
let tool: Connection;
let dispatcher: Connection;
let peerDispatcher: Connection;

const checkout = {
  scanId,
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

async function connect(user: string, pass: string, authSource: string): Promise<Connection> {
  const connection = mongoose.createConnection(endpoint, { ...options, user, pass, authSource });
  connections.push(connection);
  return connection.asPromise();
}

beforeAll(async () => {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  const { MONGO_INITDB_ROOT_USERNAME: username, MONGO_INITDB_ROOT_PASSWORD: password } = env;
  if (!username || !password)
    throw new Error('Local MongoDB administrative configuration is missing');
  try {
    admin = await connect(username, password, 'admin');
    for (const { name, role } of users) {
      const pwd = randomBytes(32).toString('hex');
      await admin
        .getClient()
        .db('vio')
        .command({ createUser: name, pwd, roles: [{ role, db: 'vio' }] });
      createdUsers.push(name);
      const client = await connect(name, pwd, 'vio');
      if (role === 'vio_tool_gateway_execution') {
        tool = client;
      } else {
        dispatcher = client;
        peerDispatcher = await connect(name, pwd, 'vio');
      }
    }
  } catch {
    throw new Error(
      'Execution integration setup failed. Start local MongoDB and run provision-database.mjs first.',
    );
  }
});

afterAll(async () => {
  try {
    if (admin) {
      const db = admin.getClient().db('vio');
      const approvals = db.collection<FixtureApproval>(authorizationCollection);
      const cleanup = await Promise.allSettled([
        (async () => {
          const fixtures = await approvals.find({ scanId }, { projection: { _id: 1 } }).toArray();
          const ids = fixtures.map(({ _id }) => _id);
          await db.collection<{ _id: string }>(stateCollection).deleteMany({ _id: { $in: ids } });
          await approvals.deleteMany({ scanId, _id: { $in: ids } });
        })(),
        ...createdUsers.map((name) => db.command({ dropUser: name })),
      ]);
      if (cleanup.some((result) => result.status === 'rejected')) {
        throw new Error('Could not remove every temporary execution fixture or test user');
      }
    }
  } finally {
    await Promise.all(connections.map((connection) => connection.destroy()));
  }
});

it('persists approval, enforces execution UUID uniqueness and exposes the expected indexes', async () => {
  const approved = await createExecutionAuthorizationRepository(tool).recordApproved(checkout);
  await expect(
    createExecutionAuthorizationRepository(dispatcher).findById(approved.executionId),
  ).resolves.toEqual(approved);
  const approvalDocs = tool.getClient().db().collection<FixtureApproval>(authorizationCollection);
  await expect(
    approvalDocs.insertOne({
      ...checkout,
      _id: approved.executionId,
      idempotencyKey: 'duplicate-id',
    }),
  ).rejects.toMatchObject({ code: 11000 });
  const db = admin?.getClient().db();
  expect(await db?.collection(authorizationCollection).indexes()).toEqual([
    expect.objectContaining({ name: '_id_', key: { _id: 1 } }),
    expect.objectContaining({
      name: 'scan_idempotency_unique',
      key: { scanId: 1, idempotencyKey: 1 },
      unique: true,
    }),
  ]);
  expect(await db?.collection(stateCollection).indexes()).toEqual([
    expect.objectContaining({ name: '_id_', key: { _id: 1 } }),
  ]);
});

it('converges concurrent identical approvals, preserves expiry and rejects reuse for different inputs', async () => {
  const store = createExecutionAuthorizationRepository(tool);
  const request = {
    ...checkout,
    idempotencyKey: 'sast-one',
    action: 'sast',
    workerType: 'sast',
    snapshot: { commitSha: 'a'.repeat(40), artifactId: 'example-artifact' },
  };
  const [first, second] = await Promise.all([
    store.recordApproved(request),
    store.recordApproved(request),
  ]);
  expect(first).toEqual(second);
  await expect(
    store.recordApproved({ ...request, expiresAt: new Date('2026-12-14T00:15:00Z') }),
  ).resolves.toEqual(first);
  await expect(
    store.recordApproved({ ...request, snapshot: { ...request.snapshot, artifactId: 'changed' } }),
  ).rejects.toMatchObject({ code: 'EXECUTION_IDEMPOTENCY_CONFLICT' });
  await expect(
    store.recordApproved({ ...request, requestingWorkload: 'other' }),
  ).rejects.toMatchObject({ code: 'EXECUTION_IDEMPOTENCY_CONFLICT' });
  const distinct = await store.recordApproved({ ...request, idempotencyKey: 'sast-two' });
  expect(distinct.executionId).not.toEqual(first.executionId);
});

it('creates state once and allows one of two independent clients to claim it', async () => {
  const approved = await createExecutionAuthorizationRepository(tool).recordApproved({
    ...checkout,
    idempotencyKey: 'race',
  });
  const first = createExecutionStateRepository(dispatcher);
  const second = createExecutionStateRepository(peerDispatcher);
  const id = approved.executionId;
  const initialStates = await Promise.all([first.ensureQueued(id), second.ensureQueued(id)]);
  expect(initialStates[0]).toEqual(initialStates[1]);
  expect(initialStates[0]).toMatchObject({ status: 'QUEUED', attemptCount: 0 });
  const results = await Promise.allSettled([first.claimQueued(id), second.claimQueued(id)]);
  expect(results.filter(({ status }) => status === 'fulfilled')).toHaveLength(1);
  expect(results).toContainEqual(
    expect.objectContaining({
      status: 'rejected',
      reason: expect.objectContaining({ code: 'EXECUTION_CLAIM_CONFLICT' }),
    }),
  );
  const claimed = await first.findById(id);
  expect(claimed).toMatchObject({ status: 'DISPATCHING', attemptCount: 1 });
  expect(claimed?.claimedAt).toBeInstanceOf(Date);
  expect(claimed?.claimedAt).toEqual(claimed?.updatedAt);
  expect(claimed?.completedAt).toBeUndefined();
  expect(claimed?.startedAt).toBeUndefined();
  expect(await second.ensureQueued(id)).toEqual(claimed);
  const stateDocs = dispatcher.getClient().db().collection<{
    _id: string;
    status: string;
    attemptCount: number;
    updatedAt: Date;
  }>(stateCollection);
  await expect(
    stateDocs.insertOne({ _id: id, status: 'QUEUED', attemptCount: 0, updatedAt: new Date() }),
  ).rejects.toMatchObject({ code: 11000 });
});

it('isolates collection writes and denies removals and administrative operations', async () => {
  const approved = await createExecutionAuthorizationRepository(tool).recordApproved({
    ...checkout,
    idempotencyKey: 'rbac',
  });
  const filter = { _id: approved.executionId };
  const toolDb = tool.getClient().db();
  const dispatcherDb = dispatcher.getClient().db();
  const toolAuth = toolDb.collection<FixtureApproval>(authorizationCollection);
  const dispatcherAuth = dispatcherDb.collection<FixtureApproval>(authorizationCollection);
  const toolState = toolDb.collection<{ _id: string }>(stateCollection);
  const dispatcherState = dispatcherDb.collection<{
    _id: string;
    status: string;
    attemptCount: number;
    updatedAt: Date;
  }>(stateCollection);
  await expect(dispatcherAuth.findOne(filter)).resolves.toMatchObject(filter);
  await createExecutionStateRepository(dispatcher).ensureQueued(approved.executionId);
  await expect(
    createExecutionStateRepository(dispatcher).claimQueued(approved.executionId),
  ).resolves.toMatchObject({ status: 'DISPATCHING' });

  const rejected = { code: 13 };
  await expect(
    toolAuth.updateOne(filter, { $set: { idempotencyKey: 'changed' } }),
  ).rejects.toMatchObject(rejected);
  await expect(toolAuth.deleteOne(filter)).rejects.toMatchObject(rejected);
  await expect(toolState.insertOne(filter)).rejects.toMatchObject(rejected);
  await expect(toolState.updateOne(filter, { $set: { status: 'FAILED' } })).rejects.toMatchObject(
    rejected,
  );
  await expect(toolState.findOne(filter)).rejects.toMatchObject(rejected);
  await expect(
    dispatcherAuth.insertOne({ ...filter, scanId, idempotencyKey: 'denied' }),
  ).rejects.toMatchObject(rejected);
  await expect(
    dispatcherAuth.updateOne(filter, { $set: { idempotencyKey: 'changed' } }),
  ).rejects.toMatchObject(rejected);
  await expect(dispatcherAuth.deleteOne(filter)).rejects.toMatchObject(rejected);
  await expect(dispatcherState.deleteOne(filter)).rejects.toMatchObject(rejected);
  for (const db of [toolDb, dispatcherDb]) {
    await expect(db.command({ usersInfo: 1 })).rejects.toMatchObject(rejected);
    await expect(db.collection('scans').findOne({})).rejects.toMatchObject(rejected);
  }
});
