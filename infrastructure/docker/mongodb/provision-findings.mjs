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
    const findings = 'findings';
    const recommendations = 'remediation_recommendations';
    const artifacts = 'artifacts';
    const collections = [findings, recommendations, artifacts];
    for (const name of collections) {
      try {
        await db.createCollection(name);
      } catch (error) {
        if (!(error instanceof MongoServerError && error.code === 48)) throw error;
      }
      const indexes = await db.collection(name).indexes();
      if (!indexes.some(({ name, key }) => name === '_id_' && key._id === 1)) {
        throw new Error('Missing primary index');
      }
    }
    await db.collection(findings).createIndexes([
      { key: { scanId: 1, fingerprint: 1 }, name: 'scan_fingerprint_unique', unique: true },
      { key: { executionId: 1 }, name: 'finding_execution' },
    ]);
    await db
      .collection(recommendations)
      .createIndex({ findingId: 1, scanId: 1, _id: 1 }, { name: 'recommendation_finding_scan' });

    await db.collection(artifacts).createIndexes([
      { key: { scanId: 1, _id: 1 }, name: 'artifact_scan' },
      { key: { scanId: 1, executionId: 1, _id: 1 }, name: 'artifact_scan_execution' },
      {
        key: { 'validated.storage.fileId': 1 },
        name: 'artifact_gridfs_file_unique',
        unique: true,
        partialFilterExpression: { 'validated.storage.fileId': { $exists: true } },
      },
    ]);

    const role = 'vio_finding_processing';
    const privileges = collections.map((collection) => ({
      resource: { db: 'vio', collection },
      actions: ['find', 'insert', 'update'],
    }));
    const result = await db.command({ rolesInfo: role });
    await db.command(
      result.roles.length === 0
        ? { createRole: role, privileges, roles: [] }
        : { updateRole: role, privileges, roles: [] },
    );
    console.log(
      'Verified finding, remediation and artifact collections, indexes and collection-scoped role.',
    );
  } finally {
    await client.close();
  }
}

provision().catch((error) => {
  const code = error instanceof MongoServerError ? ' MongoDB code ' + error.code : '';
  console.error('Finding persistence provisioning failed.' + code);
  process.exitCode = 1;
});
