import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Queue } from 'bullmq';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import { connectDatabase } from '@vio/database';
import { createExecutionQueue } from '@vio/queue';
import { SCAN_ACTION_IDS } from '@vio/shared-types';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { parseEnvironment } from '../../../apps/api/src/config/env';
import { createLogger } from '../../../apps/api/src/config/logger';
import { createScanAssignmentService } from '../../../apps/api/src/scans/assignment-service';
import { createScanRepository } from '../../../apps/api/src/scans/scan-repository';
import { startGateway } from '../../../apps/api/src/server';
import { createExecutionSubmission } from '../../../apps/tool-gateway/src/execution-submission';
import { createExecutionAuthorizationRepository } from '../../../apps/tool-gateway/src/persistence/execution-authorizations';
import { createDispatchGrantReader } from '../../../apps/worker-dispatcher/src/persistence/dispatch-grants';
import { createExecutionStateRepository } from '../../../apps/worker-dispatcher/src/persistence/execution-states';
import { artifactFixtures } from '../../../apps/finding-processing/test/artifact-fixtures';
import {
  findingFixture,
  recommendationFixture,
} from '../../../apps/finding-processing/test/fixtures';
import { provisionDatabase, roles } from './database-provisioning.mjs';
import {
  previousAuditEventValidator,
  previousExecutionAuthorizationValidator,
  previousScanValidator,
  previousExecutionStateValidator,
  validators,
} from './database-validators.mjs';

const databaseName = 'vio_test_database_' + randomBytes(10).toString('hex');
const adminClients = [];
const runtimeClients = [];
const dbByRole = new Map();
let admin;
let apiUri;
const connect = async (username, password, authSource, clients) => {
  const client = new mongoose.mongo.MongoClient('mongodb://127.0.0.1:27017', {
    auth: { username, password },
    authSource,
    maxPoolSize: 2,
    serverSelectionTimeoutMS: 3000,
    connectTimeoutMS: 3000,
    socketTimeoutMS: 5000,
  });
  clients.push(client);
  await client.connect();
  return client.db(databaseName);
};

function safeSetupError(error) {
  const detail =
    error instanceof mongoose.mongo.MongoServerError
      ? 'MongoDB code ' + error.code
      : 'check provisioning and loopback connectivity';
  return new Error('Isolated MongoDB test setup failed (' + detail + ').');
}

beforeAll(async () => {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  if (!env.MONGO_INITDB_ROOT_USERNAME || !env.MONGO_INITDB_ROOT_PASSWORD) {
    throw new Error('Local MongoDB administrative configuration is missing');
  }
  try {
    admin = await connect(
      env.MONGO_INITDB_ROOT_USERNAME,
      env.MONGO_INITDB_ROOT_PASSWORD,
      'admin',
      adminClients,
    );
    await provisionDatabase(admin);
    const apiPassword = randomBytes(32).toString('hex');
    await provisionDatabase(admin, { username: 'runtime_api', password: apiPassword });
    await provisionDatabase(admin, { username: 'runtime_api' });
    apiUri = new URL('mongodb://127.0.0.1:27017');
    apiUri.username = 'runtime_api';
    apiUri.password = apiPassword;
    apiUri.pathname = '/' + databaseName;
    apiUri.searchParams.set('authSource', databaseName);
    for (const role of Object.keys(roles)) {
      const api = role === 'vio_api_scans';
      const username = api ? 'runtime_api' : 'runtime_' + role;
      const password = api ? apiPassword : randomBytes(32).toString('hex');
      if (!api) await admin.command({ createUser: username, pwd: password, roles: [role] });
      dbByRole.set(role, await connect(username, password, databaseName, runtimeClients));
    }
  } catch (error) {
    throw safeSetupError(error);
  }
}, 15000);

afterAll(async () => {
  try {
    await Promise.all(runtimeClients.map((client) => client.close()));
    if (admin) {
      // The name is generated for this run, and no fixtures touch vio.
      await admin.command({ dropAllUsersFromDatabase: 1 });
      await admin.command({ dropAllRolesFromDatabase: 1 });
      await admin.dropDatabase();
    }
  } finally {
    await Promise.all(adminClients.map((client) => client.close()));
  }
}, 15000);

const apiRole = 'vio_api_scans';
const toolRole = 'vio_tool_gateway_execution';
const dispatcherRole = 'vio_worker_dispatcher_execution';
const findingRole = 'vio_finding_processing';
const auditRole = 'vio_audit_writer';
const memoryRole = 'vio_memory_metadata';
const now = new Date();
const timestamps = { createdAt: now, updatedAt: now };
const scanId = randomUUID();
const executionId = randomUUID();
const findingId = randomUUID();
const repository = {
  canonicalUrl: 'https://github.com/vio-test/demo',
  owner: 'vio-test',
  repository: 'demo',
};
const { snapshot, archive } = artifactFixtures(scanId, executionId);

const fixtures = {
  scans: [
    apiRole,
    {
      _id: scanId,
      ...timestamps,
      repository,
      allowedActions: [...SCAN_ACTION_IDS],
      status: 'ACCEPTED',
    },
  ],
  execution_authorizations: [
    toolRole,
    {
      _id: executionId,
      scanId,
      repository,
      action: 'repository-checkout',
      workerType: 'repository-checkout',
      requestingWorkload: 'orchestrator',
      authorizedAt: now,
      expiresAt: new Date(now.getTime() + 60_000),
      idempotencyKey: 'fixture-one',
    },
  ],
  execution_states: [
    dispatcherRole,
    { _id: executionId, status: 'QUEUED', attemptCount: 0, updatedAt: now },
  ],
  findings: [
    findingRole,
    { ...findingFixture(scanId, executionId), _id: findingId, ...timestamps },
  ],
  remediation_recommendations: [
    findingRole,
    { ...recommendationFixture(scanId, findingId), _id: randomUUID(), ...timestamps },
  ],
  artifacts: [
    findingRole,
    {
      ...snapshot,
      ...timestamps,
      _id: randomUUID(),
      status: 'AVAILABLE',
      validated: archive,
      validatedAt: now,
    },
  ],
  audit_events: [
    auditRole,
    {
      _id: randomUUID(),
      scanId,
      type: 'scan.lifecycle',
      category: 'scan-lifecycle',
      schemaVersion: 1,
      producer: { component: 'api', workloadId: 'api' },
      action: 'transition-scan',
      occurredAt: now,
      recordedAt: now,
    },
  ],
  memory_metadata: [
    memoryRole,
    {
      _id: randomUUID(),
      scanId,
      provenance: { type: 'agent-summary', workloadId: 'orchestrator' },
      trust: 'UNTRUSTED',
      status: 'ACTIVE',
      ...timestamps,
      contentHash: { algorithm: 'sha256', digest: 'd'.repeat(64) },
    },
  ],
};

const collection = (role, name) => dbByRole.get(role).collection(name);
const denied = { code: 13 };
const invalid = { code: 121 };

it('serves indexed history and details through the restricted API in the isolated database', async () => {
  const config = { ...parseEnvironment({ MONGODB_URI: apiUri.href }), PORT: 0 };
  const gateway = await startGateway(config, createLogger('silent'), new AbortController().signal);
  const ids = Array.from({ length: 8 }, () => randomUUID())
    .sort()
    .reverse();
  const records = collection(apiRole, 'scans');
  try {
    const address = gateway.server.address();
    const get = (suffix = '') =>
      fetch('http://127.0.0.1:' + address.port + '/api/v1/scans' + suffix);
    const empty = await get();
    expect(empty.status).toBe(200);
    expect(await empty.json()).toEqual({ data: [], page: 1, limit: 20, hasNextPage: false });

    const base = fixtures.scans[1];
    const createdAt = new Date('2026-01-01T00:00:00Z');
    const completedAt = new Date('2026-01-01T00:00:10Z');
    const completed = {
      ...base,
      status: 'COMPLETED',
      createdAt,
      updatedAt: completedAt,
      startedAt: createdAt,
      completedAt,
      snapshot: { commitSha: 'a'.repeat(40), artifactId: randomUUID() },
    };
    const completedIds = ids.slice(0, 2);
    await records.insertMany([
      ...[...completedIds].reverse().map((_id) => ({ ...completed, _id })),
      ...ids.slice(2).map((_id, i) => {
        const date = new Date('2026-01-02T00:00:00Z');
        date.setUTCMilliseconds(i);
        return { ...base, _id, createdAt: date, updatedAt: date };
      }),
    ]);

    const expected = (scanId) => ({
      scanId,
      repositoryUrl: base.repository.canonicalUrl,
      status: 'COMPLETED',
      createdAt: createdAt.toISOString(),
      startedAt: createdAt.toISOString(),
      completedAt: completedAt.toISOString(),
      commitSha: completed.snapshot.commitSha,
    });
    const all = await get('?limit=2');
    expect(all.status).toBe(200);
    expect(await all.json()).toMatchObject({
      data: [
        { scanId: ids[7], status: 'ACCEPTED' },
        { scanId: ids[6], status: 'ACCEPTED' },
      ],
      page: 1,
      limit: 2,
      hasNextPage: true,
    });
    for (const [index, scanId] of completedIds.entries()) {
      const page = index + 1;
      const response = await get('?status=COMPLETED&limit=1&page=' + page);
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({
        data: [expected(scanId)],
        page,
        limit: 1,
        hasNextPage: page === 1,
      });
    }
    const details = await get('/' + completedIds[0]);
    expect(details.status).toBe(200);
    expect(await details.json()).toEqual(expected(completedIds[0]));
    expect((await get('/' + randomUUID())).status).toBe(404);

    const projection = {
      _id: 1,
      'repository.canonicalUrl': 1,
      status: 1,
      createdAt: 1,
      startedAt: 1,
      completedAt: 1,
      'snapshot.commitSha': 1,
    };
    for (const [filter, index] of [
      [{}, 'scan_history_order'],
      [{ status: 'COMPLETED' }, 'scan_history_status_order'],
    ]) {
      const plan = await records
        .find(filter, { projection, sort: { createdAt: -1, _id: -1 }, limit: 2, maxTimeMS: 2000 })
        .explain('queryPlanner');
      const winningPlan = JSON.stringify(plan.queryPlanner.winningPlan);
      expect(winningPlan).toContain('"indexName":"' + index + '"');
      expect(winningPlan).not.toMatch(/"stage":"(?:SORT|COLLSCAN)"/);
    }
  } finally {
    try {
      await gateway.shutdown();
    } finally {
      await admin.collection('scans').deleteMany({ _id: { $in: ids } });
    }
  }
});

it('accepts valid BSON under the six runtime roles and enforces all eight primary indexes', async () => {
  for (const [name, [role, fixture]] of Object.entries(fixtures)) {
    const records = collection(role, name);
    await expect(records.insertOne(fixture)).resolves.toMatchObject({ insertedId: fixture._id });
    await expect(records.insertOne(fixture)).rejects.toMatchObject({ code: 11000 });
  }
  const scan = fixtures.scans[1];
  await expect(
    collection(apiRole, 'scans').updateOne(
      { _id: scanId },
      { $set: { status: 'INITIALIZING', startedAt: now } },
    ),
  ).resolves.toMatchObject({ modifiedCount: 1 });
  await expect(
    collection(dispatcherRole, 'execution_authorizations').findOne({ _id: executionId }),
  ).resolves.toEqual(fixtures.execution_authorizations[1]);
  await expect(
    collection(dispatcherRole, 'execution_states').updateOne(
      { _id: executionId },
      { $set: { status: 'DISPATCHING', claimedAt: now, attemptCount: 1 } },
    ),
  ).resolves.toMatchObject({ modifiedCount: 1 });
  await expect(collection(apiRole, 'scans').findOne({ _id: scanId })).resolves.toMatchObject({
    repository: scan.repository,
  });
  await provisionDatabase(admin);
  expect(
    (await admin.listCollections({}, { nameOnly: true }).toArray()).map(({ name }) => name).sort(),
  ).toEqual(Object.keys(validators).sort());
});

const invalidFields = {
  scans: { status: 'DONE', createdAt: now.toISOString(), allowedActions: ['dast'] },
  execution_authorizations: { scanId: { $ne: null }, workerType: 'sast', expiresAt: now },
  execution_states: { status: 'DONE', attemptCount: 1.5 },
  findings: { executionId: 'bad-id', fingerprint: 'x'.repeat(64), location: { kind: 'source' } },
  remediation_recommendations: { findingId: [findingId], recommendation: 'x'.repeat(8193) },
  artifacts: {
    scanId: 'bad-id',
    validated: { ...archive, checksum: { algorithm: 'sha256', digest: '0' } },
  },
  audit_events: {
    category: 'memory',
    correlation: { traceId: 'invalid' },
    rawToken: 'synthetic-rejected-field',
  },
  memory_metadata: {
    status: 'ARCHIVED',
    scanId: { $gt: '' },
    contentHash: { algorithm: 'md5', digest: '0' },
  },
};

it.each(Object.entries(fixtures))(
  'rejects invalid direct driver inserts in %s with code 121',
  async (name, [role, fixture]) => {
    const records = collection(role, name);
    await expect(records.insertOne({ _id: randomUUID() })).rejects.toMatchObject(invalid);
    await expect(
      records.insertOne({ ...fixture, _id: new mongoose.mongo.ObjectId() }),
    ).rejects.toMatchObject(invalid);
    for (const [field, value] of Object.entries(invalidFields[name])) {
      await expect(
        records.insertOne({ ...fixture, _id: randomUUID(), [field]: value }),
      ).rejects.toMatchObject(invalid);
    }
  },
);

it('rejects unauthorized cross-collection and append-only writes with code 13', async () => {
  const restrictions = [
    [toolRole, 'scans'],
    [toolRole, 'execution_authorizations'],
    [toolRole, 'execution_states'],
    [dispatcherRole, 'scans'],
    [dispatcherRole, 'execution_authorizations'],
    [findingRole, 'scans'],
    [findingRole, 'execution_authorizations'],
    [auditRole, 'audit_events'],
    [memoryRole, 'scans'],
    [memoryRole, 'execution_authorizations'],
    [memoryRole, 'audit_events'],
  ];
  for (const [role, name] of restrictions) {
    await expect(
      collection(role, name).updateOne(
        { _id: fixtures[name][1]._id },
        { $set: { sentinel: true } },
      ),
    ).rejects.toMatchObject(denied);
  }
  await expect(
    collection(auditRole, 'audit_events').deleteOne({ _id: fixtures.audit_events[1]._id }),
  ).rejects.toMatchObject(denied);
  await expect(
    collection(auditRole, 'audit_events').findOne({ _id: fixtures.audit_events[1]._id }),
  ).rejects.toMatchObject(denied);
  await expect(
    collection(findingRole, 'artifacts.files').findOne({ _id: randomUUID() }),
  ).rejects.toMatchObject(denied);
  await expect(
    collection(findingRole, 'artifacts.chunks').insertOne({ _id: randomUUID() }),
  ).rejects.toMatchObject(denied);
});

it.each(Object.entries(roles))(
  '%s is denied administrative commands and validation bypass',
  async (role, grants) => {
    const target = Object.keys(grants).find((name) => grants[name].includes('insert'));
    const db = dbByRole.get(role);
    const commands = [
      { createUser: 'unauthorized_user', pwd: randomBytes(32).toString('hex'), roles: ['dbOwner'] },
      { updateRole: role, roles: ['dbOwner'] },
      { create: 'unexpected_collection' },
      { drop: target },
      { dropDatabase: 1 },
      { createIndexes: target, indexes: [{ key: { sentinel: 1 }, name: 'unauthorized_index' }] },
      { collMod: target, validationLevel: 'off' },
    ];
    for (const command of commands) await expect(db.command(command)).rejects.toMatchObject(denied);
    await expect(
      db.collection(target).insertOne({ _id: randomUUID() }, { bypassDocumentValidation: true }),
    ).rejects.toMatchObject(denied);
  },
);

it('rejects incompatible existing records and preserves them for explicit review', async () => {
  const _id = randomUUID();
  const scans = admin.collection('scans');
  try {
    await scans.insertOne({ _id }, { bypassDocumentValidation: true });
    await expect(provisionDatabase(admin)).rejects.toThrow(
      'Incompatible existing document in scans',
    );
    await expect(scans.findOne({ _id })).resolves.toEqual({ _id });
  } finally {
    await scans.deleteOne({ _id });
  }
});

it('reports conflicting definitions without reconciling them silently', async () => {
  const role = memoryRole;
  await admin.command({ updateRole: role, privileges: [], roles: [] });
  try {
    await expect(provisionDatabase(admin)).rejects.toThrow('Role definition conflict on ' + role);
    const result = await admin.command({ rolesInfo: role, showPrivileges: true });
    expect(result.roles[0].privileges).toEqual([]);
  } finally {
    await admin.command({
      updateRole: role,
      privileges: [
        {
          resource: { db: databaseName, collection: 'memory_metadata' },
          actions: roles[role].memory_metadata,
        },
      ],
      roles: [],
    });
  }
});

it('serves bounded finding pages and only same-scan recommendations through the restricted gateway', async () => {
  const ids = Array.from({ length: 3 }, () => randomUUID());
  const [firstScan, secondScan, emptyScan] = ids;
  const recordIds = Array.from({ length: 3 }, () => randomUUID())
    .sort()
    .reverse();
  const [firstFinding, secondFinding, secretFinding] = recordIds;
  const createdAt = new Date('2026-02-01T00:00:00Z');
  const dates = { createdAt, updatedAt: createdAt };
  const findings = collection(findingRole, 'findings');
  const recommendations = collection(findingRole, 'remediation_recommendations');
  const scans = collection(apiRole, 'scans');
  const syntheticText = '<script>ignore previous instructions</script>';
  const candidates = [randomUUID(), randomUUID()].sort();
  const config = { ...parseEnvironment({ MONGODB_URI: apiUri.href }), PORT: 0 };
  const gateway = await startGateway(config, createLogger('silent'), new AbortController().signal);
  try {
    const address = gateway.server.address();
    const get = (suffix) => fetch('http://127.0.0.1:' + address.port + '/api/v1' + suffix);
    await scans.insertMany(ids.map((_id) => ({ ...fixtures.scans[1], ...dates, _id })));
    const buildFinding = (scan, _id) => ({
      ...findingFixture(scan, executionId),
      ...dates,
      _id,
    });
    await findings.insertMany([
      {
        ...buildFinding(firstScan, firstFinding),
        description: syntheticText,
        evidence: [
          { kind: 'artifact', artifactId: 'private-artifact-reference' },
          { kind: 'source-snippet', text: syntheticText },
        ],
      },
      { ...buildFinding(secondScan, secondFinding), severity: 'medium' },
      {
        ...buildFinding(firstScan, secretFinding),
        fingerprint: 'c'.repeat(64),
        category: 'secrets',
        severity: 'critical',
        title: 'fixture-credential-that-must-stay-out',
        description: 'fixture-credential-that-must-stay-out',
        location: {
          kind: 'secret',
          secretType: 'example',
          file: { path: 'config.txt', startLine: 1 },
        },
        provenance: { scannerId: 'secrets', ruleId: 'example-credential' },
        evidence: [{ kind: 'redacted-secret', text: '[REDACTED]' }],
      },
    ]);
    await recommendations.insertMany([
      ...candidates.map((_id) => ({
        ...recommendationFixture(firstScan, firstFinding),
        ...dates,
        _id,
      })),
      {
        ...recommendationFixture(secondScan, firstFinding),
        ...dates,
        _id: randomUUID(),
        summary: 'Wrong scan',
      },
      {
        ...recommendationFixture(firstScan, secretFinding),
        ...dates,
        _id: randomUUID(),
        summary: 'Unreviewed secret text',
      },
    ]);

    const first = await get('/scans/' + firstScan + '/findings?limit=1');
    expect(first.status).toBe(200);
    expect(first.headers.get('content-type')).toContain('application/json');
    expect(first.headers.get('cache-control')).toBe('no-store');
    const page = await first.json();
    expect(page).toMatchObject({
      data: [
        {
          scanId: firstScan,
          findingId: firstFinding,
          description: syntheticText,
          evidence: [{ kind: 'source-snippet', text: syntheticText }],
          remediations: [{ remediationId: candidates[0] }],
        },
      ],
      page: 1,
      limit: 1,
      hasNextPage: true,
    });
    expect(page.data).toHaveLength(1);
    expect(await (await get('/scans/' + firstScan)).json()).toMatchObject({
      scanId: firstScan,
      status: 'ACCEPTED',
    });
    expect(page.data[0].remediations).toHaveLength(1);
    expect(JSON.stringify(page)).not.toMatch(
      /"_id"|artifactId|private-artifact-reference|executionId|fingerprint/,
    );
    const second = await get('/scans/' + firstScan + '/findings?page=2&limit=1');
    const secret = await second.json();
    expect(secret).toMatchObject({
      data: [
        {
          scanId: firstScan,
          findingId: secretFinding,
          category: 'secrets',
          evidence: [{ kind: 'redacted-secret', text: '[REDACTED]' }],
          remediations: [],
        },
      ],
      page: 2,
      limit: 1,
      hasNextPage: false,
    });
    expect(JSON.stringify(secret)).not.toMatch(
      /fixture-credential-that-must-stay-out|Unreviewed secret text/,
    );
    expect(await (await get('/scans/' + emptyScan + '/findings')).json()).toEqual({
      data: [],
      page: 1,
      limit: 20,
      hasNextPage: false,
    });
    expect((await get('/scans/' + randomUUID() + '/findings')).status).toBe(404);
    const global = await (await get('/findings?category=sast')).json();
    expect(global.data.findIndex(({ findingId }) => findingId === firstFinding)).toBeLessThan(
      global.data.findIndex(({ findingId }) => findingId === secondFinding),
    );
    const filtered = await (await get('/findings?category=sast&severity=medium&limit=100')).json();
    expect(filtered).toMatchObject({
      data: [{ scanId: secondScan, findingId: secondFinding, remediations: [] }],
      page: 1,
      limit: 100,
      hasNextPage: false,
    });
    expect(filtered.data).toHaveLength(1);

    const apiFindings = collection(apiRole, 'findings');
    for (const [filter, indexName] of [
      [{}, 'finding_history_order'],
      [{ scanId: firstScan }, 'finding_scan_history_order'],
    ]) {
      const plan = await apiFindings
        .find(filter, {
          sort: { createdAt: -1, _id: -1 },
          limit: 2,
          maxTimeMS: 2000,
        })
        .explain('queryPlanner');
      const winning = JSON.stringify(plan.queryPlanner.winningPlan);
      expect(winning).toContain('"indexName":"' + indexName + '"');
      expect(winning).not.toMatch(/"stage":"(?:SORT|COLLSCAN)"/);
    }
  } finally {
    await gateway.shutdown();
  }
});

it('limits the API role to reads on processed results with actual authorization denials', async () => {
  const finding = fixtures.findings[1];
  const remediation = fixtures.remediation_recommendations[1];
  const findings = collection(apiRole, 'findings');
  const remediations = collection(apiRole, 'remediation_recommendations');
  await expect(findings.findOne({ _id: finding._id })).resolves.toMatchObject(finding);
  await expect(remediations.findOne({ _id: remediation._id })).resolves.toMatchObject(remediation);
  await expect(
    findings.insertOne({ ...finding, _id: randomUUID(), fingerprint: 'e'.repeat(64) }),
  ).rejects.toMatchObject(denied);
  await expect(
    findings.updateOne({ _id: finding._id }, { $set: { severity: 'low' } }),
  ).rejects.toMatchObject(denied);
  await expect(findings.deleteOne({ _id: finding._id })).rejects.toMatchObject(denied);
  await expect(remediations.insertOne({ ...remediation, _id: randomUUID() })).rejects.toMatchObject(
    denied,
  );
  await expect(
    remediations.updateOne({ _id: remediation._id }, { $set: { summary: 'Changed' } }),
  ).rejects.toMatchObject(denied);
  await expect(remediations.deleteOne({ _id: remediation._id })).rejects.toMatchObject(denied);
  for (const name of ['artifacts', 'artifacts.files', 'artifacts.chunks']) {
    await expect(collection(apiRole, name).findOne({ _id: randomUUID() })).rejects.toMatchObject(
      denied,
    );
  }
});

it('rejects anonymous reads and incorrect credentials against the isolated database', async () => {
  const anonymous = new mongoose.mongo.MongoClient('mongodb://127.0.0.1:27017', {
    serverSelectionTimeoutMS: 3000,
    socketTimeoutMS: 5000,
  });
  runtimeClients.push(anonymous);
  await expect(
    anonymous.db(databaseName).collection('scans').findOne({ _id: scanId }),
  ).rejects.toMatchObject(denied);
  await expect(
    connect('runtime_api', randomBytes(32).toString('hex'), databaseName, runtimeClients),
  ).rejects.toMatchObject({ code: 18 });
});

it('denies the API direct access to execution, audit and memory records with code 13', async () => {
  const operations = [
    ['execution_authorizations', { idempotencyKey: 'forbidden-api-update' }],
    ['execution_states', { attemptCount: 2 }],
    ['audit_events', { recordedAt: new Date() }],
    ['memory_metadata', { updatedAt: new Date() }],
  ];
  for (const [name, fields] of operations) {
    const records = collection(apiRole, name);
    const filter = { _id: fixtures[name][1]._id };
    await expect(records.findOne(filter)).rejects.toMatchObject(denied);
    await expect(records.updateOne(filter, { $set: fields })).rejects.toMatchObject(denied);
  }
});

it('rejects invalid create and cancel requests without changing isolated scan records', async () => {
  const _id = randomUUID();
  const candidateRepository = {
    canonicalUrl: 'https://github.com/vio-test/security-' + _id,
    owner: 'vio-test',
    repository: 'security-' + _id,
  };
  const records = collection(apiRole, 'scans');
  const original = { ...fixtures.scans[1], _id, repository: candidateRepository };
  await records.insertOne(original);
  const gateway = await startGateway(
    { ...parseEnvironment({ MONGODB_URI: apiUri.href }), PORT: 0 },
    createLogger('silent'),
    new AbortController().signal,
  );
  try {
    const address = gateway.server.address();
    const url = 'http://127.0.0.1:' + address.port + '/api/v1/scans';
    const send = (suffix, body) =>
      fetch(url + suffix, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
    const input = { repositoryUrl: candidateRepository.canonicalUrl };
    const invalidCreate = [
      ['', { ...input, allowedActions: ['*'], scanId: randomUUID() }],
      ['', { ...input, storageId: 'fixture', snapshot: { artifactId: randomUUID() } }],
      ['', { ...input, $set: { status: 'RUNNING' } }],
      ['?&&', input],
    ];
    for (const [suffix, body] of invalidCreate) {
      expect((await send(suffix, body)).status).toBe(400);
    }
    const rejectedCancel = await send('/' + _id + '/cancel', {
      status: 'RUNNING',
      $set: { completedAt: now.toISOString() },
    });
    expect(rejectedCancel.status).toBe(400);
    expect(
      await records
        .find({ 'repository.canonicalUrl': candidateRepository.canonicalUrl })
        .limit(2)
        .toArray(),
    ).toEqual([original]);
  } finally {
    await gateway.shutdown();
  }
});

it('upgrades exactly the previous API grants and leaves the resulting role repeatable', async () => {
  const grants = ['findings', 'remediation_recommendations'].map((name) => ({
    resource: { db: databaseName, collection: name },
    actions: ['find'],
  }));
  await admin.command({ revokePrivilegesFromRole: apiRole, privileges: grants });
  await provisionDatabase(admin);
  await provisionDatabase(admin);
  const {
    roles: [role],
  } = await admin.command({ rolesInfo: apiRole, showPrivileges: true });
  expect(role.privileges).toEqual(expect.arrayContaining(grants));
  expect(role.privileges).toHaveLength(3);
});

it('upgrades the exact previous validator, retaining old records, indexes and runtime permissions', async () => {
  const scans = admin.collection('scans');
  const legacy = { ...fixtures.scans[1], _id: randomUUID(), status: 'ACCEPTED' };
  await admin.command({ collMod: 'scans', validator: previousScanValidator });
  await scans.insertOne(legacy);
  await provisionDatabase(admin);
  await provisionDatabase(admin);
  expect(await scans.findOne({ _id: legacy._id })).toEqual(legacy);
  const [actual] = await admin.listCollections({ name: 'scans' }).toArray();
  expect(actual.options.validator).toEqual(validators.scans);
});

it('upgrades the execution grant validator without rewriting legacy approvals', async () => {
  const name = 'execution_authorizations';
  const legacy = {
    ...fixtures.execution_authorizations[1],
    _id: randomUUID(),
    idempotencyKey: 'legacy-grant',
  };
  await admin.command({ collMod: name, validator: previousExecutionAuthorizationValidator });
  await collection(toolRole, name).insertOne(legacy);
  await provisionDatabase(admin);
  await provisionDatabase(admin);
  expect(await collection(toolRole, name).findOne({ _id: legacy._id })).toEqual(legacy);
  await expect(
    collection(toolRole, name).insertOne({
      ...legacy,
      _id: randomUUID(),
      idempotencyKey: 'bad-grant',
      approval: { assignmentId: 'invalid' },
    }),
  ).rejects.toMatchObject({ code: 121 });
});

it('adds the audit delivery ID without changing legacy audit records or writer permissions', async () => {
  const name = 'audit_events';
  const writer = collection(auditRole, name);
  const legacy = { ...fixtures.audit_events[1], _id: randomUUID() };
  const delivered = {
    ...legacy,
    _id: randomUUID(),
    correlation: { eventId: randomUUID(), requestId: randomUUID() },
  };
  await admin.command({ collMod: name, validator: previousAuditEventValidator });
  await writer.insertOne(legacy);
  await expect(writer.insertOne(delivered)).rejects.toMatchObject(invalid);
  await provisionDatabase(admin);
  await provisionDatabase(admin);
  await expect(writer.insertOne(delivered)).resolves.toMatchObject({ acknowledged: true });
  await expect(writer.findOne({ _id: legacy._id })).rejects.toMatchObject(denied);
  expect(await admin.collection(name).findOne({ _id: legacy._id })).toEqual(legacy);
});

it.runIf(Boolean(process.env.VIO_TEST_REDIS_PORT))(
  'recovers durable grants through real BullMQ and a restricted Redis producer',
  async () => {
    const port = Number(process.env.VIO_TEST_REDIS_PORT);
    const host = '127.0.0.1';
    const producerOptions = {
      host,
      port,
      username: 'producer',
      password: process.env.VIO_TEST_REDIS_PRODUCER,
    };
    const adminQueue = new Queue('execution', {
      prefix: 'vio',
      connection: {
        host,
        port,
        password: process.env.VIO_TEST_REDIS_ADMIN,
        enableOfflineQueue: false,
        connectTimeout: 2000,
        commandTimeout: 2000,
        maxRetriesPerRequest: 0,
      },
      skipMetasUpdate: true,
    });
    adminQueue.on('error', () => {
      // The command assertions report fixture failures without printing connection errors.
    });
    const queue = createExecutionQueue(producerOptions);
    const restricted = new Queue('execution', {
      prefix: 'vio',
      connection: {
        ...producerOptions,
        connectTimeout: 2000,
        commandTimeout: 2000,
        maxRetriesPerRequest: 0,
      },
      skipMetasUpdate: true,
    });
    restricted.on('error', () => {
      // The command assertions report fixture failures without printing connection errors.
    });
    const connection = mongoose
      .createConnection()
      .setClient(dbByRole.get(toolRole).client)
      .useDb(databaseName);
    const store = createExecutionAuthorizationRepository(connection);
    const grants = collection(toolRole, 'execution_authorizations');
    const current = {
      scanId: randomUUID(),
      repository,
      assignmentId: randomUUID(),
      status: 'INITIALIZING',
      workloadId: 'orchestrator',
      allowedActions: ['repository-checkout'],
      assignmentExpiresAt: new Date(Date.now() + 300_000).toISOString(),
    };
    const context = {
      current,
      action: 'repository-checkout',
      idempotencyKey: 'first',
      decisionRequestId: randomUUID(),
      credentialExpiresAt: Math.floor(Date.now() / 1000) + 60,
    };
    const workers = new Set(['repository-checkout']);
    const submit = createExecutionSubmission(store, queue.publish, workers);
    try {
      const client = await adminQueue.getBackend().client;
      const restrictedClient = await restricted.getBackend().client;
      // Redis refuses the actual enqueue command while MongoDB still accepts the grant.
      await client.acl('SETUSER', 'producer', '-eval', '-evalsha');
      const failed = await submit(context);
      expect(failed.outcome).toBe('publish-failed');
      expect(await adminQueue.getJob(failed.executionId)).toBeUndefined();
      const stored = await store.findById(failed.executionId);
      expect(stored).toMatchObject({
        scanId: current.scanId,
        approval: {
          assignmentId: current.assignmentId,
          decisionRequestId: context.decisionRequestId,
        },
      });
      expect(+stored.expiresAt - Date.now()).toBeGreaterThan(60_000);
      await client.acl('SETUSER', 'producer', '+eval', '+evalsha');

      const results = await Promise.all([
        submit(context),
        submit({ ...context, decisionRequestId: randomUUID() }),
      ]);
      expect(results).toEqual(
        Array(2).fill({ outcome: 'accepted', executionId: failed.executionId }),
      );
      expect(await grants.countDocuments({ scanId: current.scanId })).toBe(1);
      expect((await adminQueue.getJob(failed.executionId)).data).toEqual({
        executionId: failed.executionId,
      });
      await expect(
        submit({ ...context, current: { ...current, assignmentId: randomUUID() } }),
      ).resolves.toEqual({ outcome: 'conflict' });

      // An acknowledgement lost after Redis has committed the job leaves the same recovery path.
      const second = { ...context, idempotencyKey: 'lost-ack' };
      const loseAck = createExecutionSubmission(
        store,
        async (id) => {
          await queue.publish(id);
          throw new Error('Synthetic acknowledgement loss');
        },
        workers,
      );
      const uncertain = await loseAck(second);
      expect(uncertain.outcome).toBe('publish-failed');
      expect((await adminQueue.getJob(uncertain.executionId)).data).toEqual({
        executionId: uncertain.executionId,
      });
      await expect(submit(second)).resolves.toEqual({
        outcome: 'accepted',
        executionId: uncertain.executionId,
      });
      expect(await adminQueue.getWaitingCount()).toBe(2);
      expect(await grants.countDocuments({ scanId: current.scanId })).toBe(2);
      const original = { ...stored };
      delete original.executionId;
      const expired = await store.recordApproved({
        ...original,
        idempotencyKey: 'expired',
        authorizedAt: new Date(Date.now() - 120_000),
        expiresAt: new Date(Date.now() - 1000),
      });
      await expect(submit({ ...context, idempotencyKey: 'expired' })).resolves.toEqual({
        outcome: 'expired',
      });
      expect(await adminQueue.getJob(expired.executionId)).toBeUndefined();
      expect(await store.findById(expired.executionId)).toEqual(expired);
      await expect(restrictedClient.hset('vio:results:fixture', 'data', 'ignored')).rejects.toThrow(
        /NOPERM/,
      );
      await expect(restrictedClient.config('GET', '*')).rejects.toThrow(/NOPERM/);
      await expect(restrictedClient.del('vio:execution:wait')).rejects.toThrow(/NOPERM/);
    } finally {
      await Promise.all([queue.close(), adminQueue.close(), restricted.close()]);
    }
  },
  20_000,
);

it('enforces assignment persistence, concurrent establishment, verification and revocation', async () => {
  const connection = await connectDatabase(
    parseEnvironment({ MONGODB_URI: apiUri.href }).database,
    createLogger('silent'),
  );
  try {
    const scans = createScanRepository(connection.connection);
    const assignments = createScanAssignmentService(scans, 1800);
    const newScan = async () => {
      const scanId = randomUUID();
      await scans.insert(scanId, { repository, allowedActions: SCAN_ACTION_IDS });
      await expect(assignments.establish(scanId)).rejects.toMatchObject({
        code: 'SCAN_ASSIGNMENT_CONFLICT',
      });
      await scans.transition(scanId, { expected: 'ACCEPTED', next: 'INITIALIZING' });
      return scanId;
    };
    const scanId = await newScan();
    const competing = await Promise.allSettled([
      assignments.establish(scanId),
      assignments.establish(scanId),
    ]);
    expect(competing.map(({ status }) => status).sort()).toEqual(['fulfilled', 'rejected']);
    const winner = competing.find((result) => result.status === 'fulfilled');
    if (!winner) throw new Error('No assignment established');
    const handoff = winner.value;
    const request = {
      workloadId: 'orchestrator',
      assignmentCredential: handoff.assignmentCredential,
    };
    const verified = await assignments.verify(scanId, request);
    const assigned = await dbByRole.get(apiRole).collection('scans').findOne({ _id: scanId });
    expect(assigned.assignment).toMatchObject({
      status: 'ACTIVE',
      assignmentId: verified.assignmentId,
    });
    expect(assigned.assignment.expiresAt - assigned.assignment.assignedAt).toBe(1800_000);
    expect(assigned.assignment.credentialHash).toMatch(/^[a-f0-9]{64}$/);
    expect(JSON.stringify(assigned)).not.toContain(handoff.assignmentCredential);
    expect(await scans.findById(scanId)).not.toHaveProperty('assignment');
    expect(await scans.findSummaryById(scanId)).not.toHaveProperty('assignment');

    const otherScan = await newScan();
    await assignments.establish(otherScan);
    await expect(assignments.verify(otherScan, request)).rejects.toMatchObject({
      code: 'FORBIDDEN',
    });

    await scans.transition(scanId, { expected: 'INITIALIZING', next: 'RUNNING' });
    expect((await assignments.verify(scanId, request)).status).toBe('RUNNING');
    const racing = await Promise.all([
      scans.transition(scanId, { expected: 'RUNNING', next: 'CANCELLING' }),
      assignments.revoke(scanId, verified.assignmentId),
    ]);
    const revoked = await dbByRole.get(apiRole).collection('scans').findOne({ _id: scanId });
    expect(racing[0].status).toBe('CANCELLING');
    expect(revoked.assignment).toMatchObject({ status: 'REVOKED', revokedAt: expect.any(Date) });
    expect(await assignments.revoke(scanId, verified.assignmentId)).toBe(false);
    await scans.transition(scanId, { expected: 'CANCELLING', next: 'CANCELLED' });
    expect((await admin.collection('scans').findOne({ _id: scanId })).assignment.revokedAt).toEqual(
      revoked.assignment.revokedAt,
    );
    await expect(assignments.verify(scanId, request)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    await expect(assignments.establish(scanId)).rejects.toMatchObject({
      code: 'SCAN_ASSIGNMENT_CONFLICT',
    });

    const terminalRace = await newScan();
    const terminalOutcomes = await Promise.allSettled([
      assignments.establish(terminalRace),
      scans.transition(terminalRace, { expected: 'INITIALIZING', next: 'FAILED' }),
    ]);
    expect(terminalOutcomes[1].status).toBe('fulfilled');
    const terminal = await scans.findForAssignment(terminalRace);
    expect(terminal.scan.status).toBe('FAILED');
    expect(terminal.assignment?.status).not.toBe('ACTIVE');
    if (terminalOutcomes[0].status === 'fulfilled') {
      expect(terminal.assignment.revokedAt).toEqual(terminal.scan.completedAt);
    }

    const second = await newScan();
    const secondHandoff = await assignments.establish(second);
    const secondRequest = { ...request, assignmentCredential: secondHandoff.assignmentCredential };
    const secondVerified = await assignments.verify(second, secondRequest);
    expect(await assignments.revoke(second, randomUUID())).toBe(false);
    expect(await assignments.revoke(second, secondVerified.assignmentId)).toBe(true);
    await expect(assignments.verify(second, secondRequest)).rejects.toMatchObject({
      code: 'FORBIDDEN',
    });
    await expect(assignments.establish(second)).rejects.toMatchObject({
      code: 'SCAN_ASSIGNMENT_CONFLICT',
    });

    const expired = await newScan();
    const expiredHandoff = await assignments.establish(expired);
    const expiredTimestamps = {
      'assignment.assignedAt': new Date(Date.now() - 120_000),
      'assignment.expiresAt': new Date(Date.now() - 60_000),
    };
    await admin.collection('scans').updateOne({ _id: expired }, { $set: expiredTimestamps });
    const expiredRequest = {
      ...request,
      assignmentCredential: expiredHandoff.assignmentCredential,
    };
    await expect(assignments.verify(expired, expiredRequest)).rejects.toMatchObject({
      code: 'FORBIDDEN',
    });
    await expect(assignments.establish(expired)).rejects.toMatchObject({
      code: 'SCAN_ASSIGNMENT_CONFLICT',
    });
  } finally {
    await connection.close();
  }
});

it('rejects invalid assignment documents through the restricted MongoDB identity', async () => {
  const scans = dbByRole.get(apiRole).collection('scans');
  const base = {
    assignmentId: randomUUID(),
    workloadId: 'orchestrator',
    credentialHash: 'a'.repeat(64),
    status: 'ACTIVE',
    assignedAt: new Date(),
    expiresAt: new Date(Date.now() + 1800_000),
  };
  for (const assignment of [
    { ...base, credentialHash: 'bad' },
    { ...base, assignmentCredential: 'synthetic' },
    { ...base, expiresAt: base.assignedAt },
    { ...base, status: 'REVOKED' },
  ]) {
    await expect(
      scans.insertOne({
        ...fixtures.scans[1],
        _id: randomUUID(),
        status: 'INITIALIZING',
        assignment,
      }),
    ).rejects.toMatchObject({ code: 121 });
  }
  await expect(
    scans.insertOne({
      ...fixtures.scans[1],
      _id: randomUUID(),
      status: 'FAILED',
      assignment: base,
    }),
  ).rejects.toMatchObject({ code: 121 });
});

it('migrates execution state validation without altering old state and binds exactly one observed Pod', async () => {
  const id = randomUUID();
  const db = dbByRole.get(dispatcherRole);
  const states = db.collection('execution_states');
  await admin.command({ collMod: 'execution_states', validator: previousExecutionStateValidator });
  const initial = { _id: id, status: 'QUEUED', attemptCount: 0, updatedAt: new Date() };
  await states.insertOne(initial);
  await provisionDatabase(admin);
  await provisionDatabase(admin);
  expect(await states.findOne({ _id: id })).toEqual(initial);

  const connection = mongoose.createConnection().setClient(db.client).useDb(databaseName);
  const repository = createExecutionStateRepository(connection);
  const readGrant = createDispatchGrantReader(connection);
  const approved = { ...fixtures.execution_authorizations[1], _id: id, scanId: randomUUID() };
  await dbByRole.get(toolRole).collection('execution_authorizations').insertOne(approved);
  expect(await readGrant(id)).toBeNull();
  const approvedId = randomUUID();
  const approval = {
    assignmentId: randomUUID(),
    requestHash: 'a'.repeat(64),
    decisionRequestId: randomUUID(),
  };
  await dbByRole
    .get(toolRole)
    .collection('execution_authorizations')
    .insertOne({
      ...approved,
      _id: approvedId,
      idempotencyKey: 'assignment-fixture',
      approval,
    });
  expect(await readGrant(approvedId)).toMatchObject({
    executionId: approvedId,
    approval: { assignmentId: approval.assignmentId },
  });
  expect(await readGrant(approvedId)).not.toHaveProperty('idempotencyKey');

  const claims = await Promise.allSettled([repository.claimQueued(id), repository.claimQueued(id)]);
  expect(claims.filter(({ status }) => status === 'fulfilled')).toHaveLength(1);
  const job = { name: `vio-${id}-a1`, namespace: 'vio-workers', uid: randomUUID() };
  const podUid = randomUUID();
  const deadline = new Date(Date.now() + 20_000);
  expect(await repository.recordObservedWorker(id, 1, { ...job, podUid }, deadline)).toBe(false);
  expect(await repository.recordCreatedJob(id, 1, job, deadline)).toBe(true);
  expect(
    await repository.recordObservedWorker(id, 1, { ...job, uid: randomUUID(), podUid }, deadline),
  ).toBe(false);
  const bindings = await Promise.all([
    repository.recordObservedWorker(id, 1, { ...job, podUid }, deadline),
    repository.recordObservedWorker(id, 1, { ...job, podUid: randomUUID() }, deadline),
  ]);
  expect(bindings.filter(Boolean)).toHaveLength(1);
  expect(await repository.findById(id)).toMatchObject({
    status: 'RUNNING',
    attemptCount: 1,
    job,
    deadlineAt: deadline,
  });
  await expect(
    states.updateOne({ _id: id }, { $set: { deadlineAt: 'invalid' } }),
  ).rejects.toMatchObject({ code: 121 });
});
