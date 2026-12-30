import assert from 'node:assert/strict';
import { mongo } from 'mongoose';
import { validators } from '../../docker/mongodb/database-validators.mjs';

async function main() {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) if (Buffer.isBuffer(chunk)) chunks.push(chunk);
  const [admin, writer] = Buffer.concat(chunks).toString('utf8').trim().split('\n');
  const method = process.argv[2];
  const host = 'mongodb://127.0.0.1:27017';
  if (method === 'setup') {
    const local = new mongo.MongoClient(host, { serverSelectionTimeoutMS: 2000 });
    try {
      await local.db('admin').command({ createUser: 'fixture_admin', pwd: admin, roles: ['root'] });
    } finally {
      await local.close();
    }
  }
  const client = new mongo.MongoClient(host, {
    auth: { username: 'fixture_admin', password: admin },
    authSource: 'admin',
    serverSelectionTimeoutMS: 2000,
  });
  try {
    const db = client.db('vio_acceptance');
    const role = 'audit_writer';
    const roles = [role];
    if (method === 'setup') {
      await db.createCollection('audit_events', {
        validator: validators.audit_events,
        validationLevel: 'strict',
        validationAction: 'error',
      });
      await db.command({
        createRole: role,
        privileges: [
          { resource: { db: db.databaseName, collection: 'audit_events' }, actions: ['insert'] },
        ],
        roles: [],
      });
      await db.command({ createUser: role, pwd: writer, roles });
    } else if (method === 'outage' || method === 'restore') {
      await db.command({
        [method === 'outage' ? 'revokeRolesFromUser' : 'grantRolesToUser']: role,
        roles,
      });
    } else if (method === 'verify' || method === 'verify-sast') {
      const events = await db.collection('audit_events').find().limit(60).toArray();
      const key = (event: {
        producer?: { workloadId?: string };
        type?: string;
        decision?: string;
      }) => [event.producer?.workloadId, event.type, event.decision].join(':');
      const actual = new Set(events.map(key));
      if (method === 'verify')
        for (const expected of [
          'orchestrator:api.authorization:ALLOW',
          'orchestrator:api.authorization:DENY',
          'tool-gateway:operation.authorization:ALLOW',
          'tool-gateway:operation.authorization:DENY',
          'workload-identity-issuer:token.issuance:ALLOW',
        ])
          assert(actual.has(expected), 'Missing durable event');
      assert(
        events.every(
          (event) => event.correlation?.eventId && event.correlation?.requestId && !event.actor,
        ),
      );
      if (method === 'verify-sast') {
        for (const expected of [
          'workload-identity-issuer:token.issuance:ALLOW',
          'finding-processing:artifact.access:ALLOW',
          'finding-processing:scanner.result-validation:ALLOW',
        ])
          assert(actual.has(expected), 'Missing journaled SAST audit event');
        assert(
          events.every(
            (event) =>
              event.scanId === events[0].scanId && event.executionId === events[0].executionId,
          ),
        );
        assert(
          !/assignmentCredential|credentialHash|eyJ[A-Za-z0-9_-]+\.|Bearer /i.test(
            JSON.stringify(events),
          ),
        );
        console.log(`Verified ${events.length} journaled SAST audit events for one execution`);
        return;
      }
      const duplicates = events.filter(
        (event) => event.correlation?.eventId === '55555555-5555-4555-8555-555555555555',
      );
      assert.equal(
        duplicates.length,
        2,
        'Lost acknowledgement did not preserve the two delivery attempts',
      );
      assert(
        duplicates.every(
          (event) => event.correlation?.requestId === '66666666-6666-4666-8666-666666666666',
        ),
      );
      assert.notEqual(duplicates[0]._id, duplicates[1]._id);
      console.log(
        'Lost audit acknowledgement retained stable producer event and request IDs across two journaled rows',
      );
      const serialized = JSON.stringify(events);
      assert(!/assignmentCredential|credentialHash|eyJ[A-Za-z0-9_-]+\.|Bearer /i.test(serialized));
      console.log(
        `Verified ${events.length} journal-acknowledged allow and deny rows through isolated MongoDB inspection`,
      );
    }
  } finally {
    await client.close();
  }
}

void main().catch(() => {
  console.error('Disposable audit administration check failed');
  process.exitCode = 1;
});
