import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { connectDatabase, parseDatabaseConfig, type DatabaseConnection } from '@vio/database';
import dotenv from 'dotenv';
import { mongo } from 'mongoose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseEnvironment } from '../src/config/env';
import { createLogger } from '../src/config/logger';
import { buildScanScope } from '../src/scans/scan-policy';
import { createScanRepository, type ScanRepository } from '../src/scans/scan-repository';
import { createScanService } from '../src/scans/scan-service';
import { startGateway } from '../src/server';

const endpoint = 'mongodb://127.0.0.1:27017';
const uri = new URL(endpoint);
const fixtureIds: string[] = [];
const input = { repositoryUrl: 'https://github.com/vio-test/scan-fixture.git' };
let admin: InstanceType<typeof mongo.MongoClient> | undefined;
let api: DatabaseConnection | undefined;
let repository: ScanRepository;

beforeAll(async () => {
  const env = dotenv.parse(
    readFileSync(new URL('../../../infrastructure/docker/mongodb/.env', import.meta.url)),
  );
  const adminUser = env['MONGO_INITDB_ROOT_USERNAME'];
  const adminPassword = env['MONGO_INITDB_ROOT_PASSWORD'];
  const apiUser = env['VIO_MONGO_API_USERNAME'];
  const apiPassword = env['VIO_MONGO_API_PASSWORD'];
  if (!adminUser || !adminPassword || !apiUser || !apiPassword) {
    throw new Error('Missing local MongoDB test configuration');
  }

  uri.username = encodeURIComponent(apiUser);
  uri.password = encodeURIComponent(apiPassword);
  uri.pathname = '/vio';
  uri.searchParams.set('authSource', 'vio');
  api = await connectDatabase(
    parseDatabaseConfig({ MONGODB_URI: uri.href }),
    createLogger('silent'),
  );
  repository = createScanRepository(api.connection);
  admin = new mongo.MongoClient(endpoint, {
    auth: { username: adminUser, password: adminPassword },
    authSource: 'admin',
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
    socketTimeoutMS: 5000,
  });
});

afterAll(async () => {
  try {
    if (admin && fixtureIds.length) {
      await admin
        .db('vio')
        .collection<{ _id: string }>('scans')
        .deleteMany({ _id: { $in: fixtureIds } });
    }
  } finally {
    await Promise.all([admin?.close(), api?.close()]);
  }
});

function requireConnections() {
  if (!api || !admin || !api.connection.db) throw new Error('MongoDB test setup unavailable');
  return { database: api.connection.db, admin };
}

async function insertFixture() {
  const id = randomUUID();
  fixtureIds.push(id);
  return repository.insert(id, buildScanScope(input));
}

describe('authoritative scans in local MongoDB', () => {
  it('serves scan creation over HTTP with the restricted API identity', async () => {
    const { database, admin } = requireConnections();
    const collection = database.collection<{ _id: string }>('scans');
    const name = `http-${randomUUID()}`;
    const canonicalUrl = `https://github.com/vio-test/${name}`;
    const filter = { 'repository.canonicalUrl': canonicalUrl };
    const request = { repositoryUrl: `${canonicalUrl}.git` };
    const config = { ...parseEnvironment({ MONGODB_URI: uri.href }), PORT: 0 };
    const gateway = await startGateway(
      config,
      createLogger('silent'),
      new AbortController().signal,
    );
    try {
      const address = gateway.server.address();
      if (!address || typeof address === 'string') throw new Error('No HTTP listener');
      const post = (body: unknown) =>
        fetch(`http://127.0.0.1:${address.port}/api/v1/scans`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
      expect((await post({ ...request, allowedActions: ['other'] })).status).toBe(400);
      expect(await collection.findOne(filter)).toBeNull();

      const createdIds = new Set<string>();
      for (let index = 0; index < 2; index += 1) {
        const response = await post(request);
        expect(response.status).toBe(201);
        const stored = await collection.find(filter).limit(3).toArray();
        expect(stored).toHaveLength(index + 1);
        const added = stored.find(({ _id }) => !createdIds.has(_id));
        if (!added) throw new Error('Expected a newly persisted scan');
        createdIds.add(added._id);
        const scan = await repository.findById(added._id);
        expect(await response.json()).toEqual({
          scanId: scan.scanId,
          repositoryUrl: canonicalUrl,
          status: 'ACCEPTED',
          createdAt: scan.createdAt.toISOString(),
        });
        expect(scan).toEqual({
          scanId: scan.scanId,
          ...buildScanScope(request),
          status: 'ACCEPTED',
          createdAt: scan.createdAt,
          updatedAt: scan.createdAt,
        });
      }
    } finally {
      try {
        await gateway.shutdown();
      } finally {
        await admin.db('vio').collection('scans').deleteMany(filter);
      }
    }
  });

  it('persists canonical scope and returns the same record through a separate connection', async () => {
    const scan = await createScanService(repository).create(input);
    fixtureIds.push(scan.scanId);
    const reader = await connectDatabase(
      parseDatabaseConfig({ MONGODB_URI: uri.href }),
      createLogger('silent'),
    );
    try {
      expect(await createScanRepository(reader.connection).findById(scan.scanId)).toEqual(scan);
    } finally {
      await reader.close();
    }
    const { database } = requireConnections();
    const stored = await database
      .collection<{ _id: string }>('scans')
      .findOne({ _id: scan.scanId });
    expect(stored).toMatchObject({
      _id: scan.scanId,
      status: 'ACCEPTED',
      ...buildScanScope(input),
    });
    expect(stored).not.toHaveProperty('snapshot');
    expect(stored).not.toHaveProperty('scanId');
  });

  it('uses the unique primary index and reports a missing scan distinctly', async () => {
    const scan = await insertFixture();
    await expect(repository.insert(scan.scanId, buildScanScope(input))).rejects.toMatchObject({
      code: 'DUPLICATE_SCAN_ID',
    });
    expect(await repository.findById(scan.scanId)).toEqual(scan);
    await expect(repository.findById(randomUUID())).rejects.toMatchObject({
      code: 'SCAN_NOT_FOUND',
    });
    const { admin } = requireConnections();
    const indexes = await admin.db('vio').collection('scans').indexes();
    expect(indexes.map(({ name, key }) => ({ name, key }))).toEqual([
      { name: '_id_', key: { _id: 1 } },
      { name: 'scan_history_order', key: { createdAt: -1, _id: -1 } },
      { name: 'scan_history_status_order', key: { status: 1, createdAt: -1, _id: -1 } },
    ]);
  });

  it('makes one atomic transition and returns the same timestamps on repeated or same-state requests', async () => {
    const scan = await insertFixture();
    const change = { expected: 'ACCEPTED', next: 'INITIALIZING' } as const;
    const started = await repository.transition(scan.scanId, change);
    expect(started.startedAt).toBeInstanceOf(Date);
    expect(started.updatedAt).toBeInstanceOf(Date);
    expect(started).toMatchObject({
      createdAt: scan.createdAt,
      repository: scan.repository,
      allowedActions: scan.allowedActions,
      status: 'INITIALIZING',
    });
    expect(await repository.transition(scan.scanId, change)).toEqual(started);
    const running = await repository.transition(scan.scanId, {
      expected: 'INITIALIZING',
      next: 'RUNNING',
    });
    expect(running.startedAt).toEqual(started.startedAt);
    const completed = await repository.transition(scan.scanId, {
      expected: 'RUNNING',
      next: 'COMPLETED',
    });
    expect(completed.completedAt).toBeInstanceOf(Date);
    expect(
      await repository.transition(scan.scanId, { expected: 'RUNNING', next: 'COMPLETED' }),
    ).toEqual(completed);
    expect(
      await repository.transition(scan.scanId, { expected: 'COMPLETED', next: 'COMPLETED' }),
    ).toEqual(completed);
    await expect(repository.transition(scan.scanId, change)).rejects.toMatchObject({
      code: 'SCAN_STATE_CONFLICT',
    });
    await expect(
      repository.transition(scan.scanId, { expected: 'COMPLETED', next: 'RUNNING' }),
    ).rejects.toMatchObject({ code: 'INVALID_SCAN_TRANSITION' });
  });

  it('allows exactly one of two incompatible concurrent transitions', async () => {
    const scan = await insertFixture();
    const results = await Promise.allSettled([
      repository.transition(scan.scanId, { expected: 'ACCEPTED', next: 'FAILED' }),
      repository.transition(scan.scanId, { expected: 'ACCEPTED', next: 'CANCELLED' }),
    ]);
    const [winner] = results.filter((result) => result.status === 'fulfilled');
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    const [loser] = results.filter((result) => result.status === 'rejected');
    expect(loser.reason).toMatchObject({ code: 'SCAN_STATE_CONFLICT' });
    expect(await repository.findById(scan.scanId)).toEqual(winner.value);
    expect(winner.value.completedAt).toBeInstanceOf(Date);
    expect(winner.value).not.toHaveProperty('startedAt');
  });

  it('serves concurrent cancellation and stable replays over HTTP without deleting the scan', async () => {
    const scan = await insertFixture();
    const gateway = await startGateway(
      { ...parseEnvironment({ MONGODB_URI: uri.href }), PORT: 0 },
      createLogger('silent'),
      new AbortController().signal,
    );
    try {
      const address = gateway.server.address();
      if (!address || typeof address === 'string') throw new Error('No HTTP listener');
      const detailsUrl = `http://127.0.0.1:${address.port}/api/v1/scans/${scan.scanId}`;
      const cancel = () => fetch(detailsUrl + '/cancel', { method: 'POST' });
      const requests = await Promise.all(Array.from({ length: 8 }, cancel));
      const stored = await repository.findById(scan.scanId);
      expect(stored.completedAt).toBeInstanceOf(Date);
      expect(stored).toEqual({
        ...scan,
        status: 'CANCELLED',
        updatedAt: stored.completedAt,
        completedAt: stored.completedAt,
      });
      const result = {
        scanId: scan.scanId,
        repositoryUrl: scan.repository.canonicalUrl,
        status: 'CANCELLED',
        createdAt: scan.createdAt.toISOString(),
        completedAt: stored.completedAt?.toISOString(),
      };
      for (const response of [...requests, await cancel(), await fetch(detailsUrl)]) {
        expect(response.status).toBe(200);
        expect(await response.json()).toEqual(result);
      }
      expect(await repository.findById(scan.scanId)).toEqual(stored);
    } finally {
      await gateway.shutdown();
    }
  });

  it('allows exactly one winner between initialization and cancellation of an accepted scan', async () => {
    const scan = await insertFixture();
    const scans = createScanService(repository);
    const results = await Promise.allSettled([
      repository.transition(scan.scanId, { expected: 'ACCEPTED', next: 'INITIALIZING' }),
      scans.cancel(scan.scanId),
    ]);
    const successes = results.filter((result) => result.status === 'fulfilled');
    expect(successes).toHaveLength(1);
    const [failure] = results.filter((result) => result.status === 'rejected');
    expect(failure.reason).toMatchObject({ status: 409, code: 'SCAN_STATE_CONFLICT' });
    const [winner] = successes;
    const stored = await repository.findById(scan.scanId);
    expect(stored).toEqual(winner.value);
    expect(stored).toMatchObject({
      repository: scan.repository,
      allowedActions: scan.allowedActions,
      createdAt: scan.createdAt,
    });
    if (stored.status === 'INITIALIZING') {
      expect(stored.startedAt).toEqual(stored.updatedAt);
      expect(stored).not.toHaveProperty('completedAt');
      await expect(scans.cancel(scan.scanId)).rejects.toMatchObject({
        code: 'SCAN_STATE_CONFLICT',
      });
    } else {
      expect(stored.status).toBe('CANCELLED');
      expect(stored.completedAt).toEqual(stored.updatedAt);
      expect(stored).not.toHaveProperty('startedAt');
      await expect(scans.cancel(scan.scanId)).resolves.toEqual(stored);
    }
    expect(await repository.findById(scan.scanId)).toEqual(stored);
  });

  it('rejects concurrent terminal-state mutations without changing the cancelled record', async () => {
    const scan = await insertFixture();
    const scans = createScanService(repository);
    const stored = await scans.cancel(scan.scanId);
    await Promise.all([
      expect(
        repository.transition(scan.scanId, {
          expected: 'CANCELLED',
          next: 'INITIALIZING',
        }),
      ).rejects.toMatchObject({ code: 'INVALID_SCAN_TRANSITION' }),
      expect(
        repository.transition(scan.scanId, {
          expected: 'ACCEPTED',
          next: 'FAILED',
        }),
      ).rejects.toMatchObject({ code: 'SCAN_STATE_CONFLICT' }),
      expect(scans.cancel(scan.scanId)).resolves.toEqual(stored),
    ]);
    expect(await repository.findById(scan.scanId)).toEqual(stored);
  });

  it('enforces the dedicated collection role without delete, index management or administrative privileges', async () => {
    const { database, admin } = requireConnections();
    const role = await admin
      .db('vio')
      .command({ rolesInfo: 'vio_api_scans', showPrivileges: true });
    expect(role).toMatchObject({
      roles: [
        {
          roles: [],
          privileges: [
            { resource: { db: 'vio', collection: 'scans' }, actions: ['find', 'insert', 'update'] },
            { resource: { db: 'vio', collection: 'findings' }, actions: ['find'] },
            {
              resource: { db: 'vio', collection: 'remediation_recommendations' },
              actions: ['find'],
            },
          ],
        },
      ],
    });
    const unauthorized = { code: 13 };
    await expect(database.collection('unrelated_collection').findOne()).rejects.toMatchObject(
      unauthorized,
    );
    await expect(
      database.collection<{ _id: string }>('scans').deleteOne({ _id: randomUUID() }),
    ).rejects.toMatchObject(unauthorized);
    await expect(database.collection('scans').indexes()).rejects.toMatchObject(unauthorized);
    await expect(database.collection('scans').createIndex({ _id: 1 })).rejects.toMatchObject(
      unauthorized,
    );
    await expect(database.admin().command({ usersInfo: 1 })).rejects.toMatchObject(unauthorized);
  });
});
