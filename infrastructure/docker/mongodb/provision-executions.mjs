import { readFileSync } from 'node:fs';
import dotenv from 'dotenv';
import mongoose from 'mongoose';

const { MongoClient, MongoServerError } = mongoose.mongo;

async function provision() {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  const username = env.MONGO_INITDB_ROOT_USERNAME;
  const password = env.MONGO_INITDB_ROOT_PASSWORD;
  if (!username || !password) throw new Error('Missing local database settings');

  const client = new MongoClient('mongodb://127.0.0.1:27017', {
    auth: { username, password },
    authSource: 'admin',
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
    socketTimeoutMS: 5000,
  });

  try {
    const db = client.db('vio');
    const authorizations = 'execution_authorizations';
    const states = 'execution_states';
    for (const name of [authorizations, states]) {
      try {
        await db.createCollection(name);
      } catch (error) {
        if (!(error instanceof MongoServerError && error.code === 48)) throw error;
      }
      const indexes = await db.collection(name).indexes();
      if (!indexes.some(({ name, key }) => name === '_id_' && key._id === 1)) {
        throw new Error('Missing execution primary index');
      }
    }
    // The leading scanId also serves scan association lookups.
    await db
      .collection(authorizations)
      .createIndex(
        { scanId: 1, idempotencyKey: 1 },
        { name: 'scan_idempotency_unique', unique: true },
      );

    const grant = (collection, actions) => ({ resource: { db: 'vio', collection }, actions });
    const roles = {
      vio_tool_gateway_execution: [grant(authorizations, ['find', 'insert'])],
      vio_worker_dispatcher_execution: [
        grant(authorizations, ['find']),
        grant(states, ['find', 'insert', 'update']),
      ],
    };
    for (const [role, privileges] of Object.entries(roles)) {
      const result = await db.command({ rolesInfo: role });
      await db.command(
        result.roles.length === 0
          ? { createRole: role, privileges, roles: [] }
          : { updateRole: role, privileges, roles: [] },
      );
    }
    console.log('Verified execution collections, indexes and collection-scoped roles.');
  } finally {
    await client.close();
  }
}

provision().catch((error) => {
  const code = error instanceof MongoServerError ? ' MongoDB code ' + error.code : '';
  console.error('Execution persistence provisioning failed.' + code);
  process.exitCode = 1;
});
