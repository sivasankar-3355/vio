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

  const definitions = [
    {
      collection: 'audit_events',
      role: 'vio_audit_writer',
      actions: ['insert'],
      indexes: [
        {
          key: { scanId: 1, recordedAt: -1 },
          name: 'audit_scan_recording',
          partialFilterExpression: { scanId: { $exists: true } },
        },
        {
          key: { executionId: 1, recordedAt: -1 },
          name: 'audit_execution_recording',
          partialFilterExpression: { executionId: { $exists: true } },
        },
        {
          key: { 'correlation.traceId': 1 },
          name: 'audit_trace',
          partialFilterExpression: { 'correlation.traceId': { $exists: true } },
        },
        {
          key: { 'correlation.requestId': 1 },
          name: 'audit_request',
          partialFilterExpression: { 'correlation.requestId': { $exists: true } },
        },
      ],
    },
    {
      collection: 'memory_metadata',
      role: 'vio_memory_metadata',
      actions: ['find', 'insert', 'update'],
      indexes: [
        { key: { scanId: 1, status: 1, _id: 1 }, name: 'memory_scan_status' },
        {
          key: { 'semanticStorage.pointId': 1 },
          name: 'memory_point_unique',
          unique: true,
          partialFilterExpression: { 'semanticStorage.pointId': { $exists: true } },
        },
      ],
    },
  ];

  try {
    const db = client.db('vio');
    for (const { collection, role, actions, indexes } of definitions) {
      try {
        await db.createCollection(collection);
      } catch (error) {
        if (!(error instanceof MongoServerError && error.code === 48)) throw error;
      }
      const records = db.collection(collection);
      if (!(await records.indexes()).some(({ name, key }) => name === '_id_' && key._id === 1)) {
        throw new Error('Missing primary index');
      }
      await records.createIndexes(indexes);
      const privileges = [{ resource: { db: 'vio', collection }, actions }];
      const existing = await db.command({ rolesInfo: role });
      await db.command(
        existing.roles.length === 0
          ? { createRole: role, privileges, roles: [] }
          : { updateRole: role, privileges, roles: [] },
      );
    }
    console.log('Verified audit and memory collections, indexes and collection-scoped roles.');
  } finally {
    await client.close();
  }
}

provision().catch((error) => {
  const code = error instanceof MongoServerError ? ' MongoDB code ' + error.code : '';
  console.error('Audit and memory provisioning failed.' + code);
  process.exitCode = 1;
});
