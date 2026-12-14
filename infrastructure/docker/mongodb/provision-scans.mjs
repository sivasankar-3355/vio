import { readFileSync } from 'node:fs';
import dotenv from 'dotenv';
import mongoose from 'mongoose';

const { MongoClient, MongoServerError } = mongoose.mongo;

async function provision() {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  const username = env.MONGO_INITDB_ROOT_USERNAME;
  const password = env.MONGO_INITDB_ROOT_PASSWORD;
  const apiUser = env.VIO_MONGO_API_USERNAME;
  if (!username || !password || !apiUser) throw new Error('Missing local database settings');

  const client = new MongoClient('mongodb://127.0.0.1:27017', {
    auth: { username, password },
    authSource: 'admin',
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
    socketTimeoutMS: 5000,
  });

  try {
    const db = client.db('vio');
    const role = 'vio_api_scans';
    const { users } = await db.command({ usersInfo: apiUser });
    if (users.length !== 1) throw new Error('Missing dedicated API user');

    // Creating a standard collection also creates its unique _id index.
    try {
      await db.createCollection('scans');
    } catch (error) {
      if (!(error instanceof MongoServerError && error.code === 48)) throw error;
    }

    const indexes = await db.collection('scans').indexes();
    if (!indexes.some(({ name, key }) => name === '_id_' && key._id === 1)) {
      throw new Error('Missing scans primary index');
    }

    const privileges = [
      { resource: { db: 'vio', collection: 'scans' }, actions: ['find', 'insert', 'update'] },
    ];
    const { roles } = await db.command({ rolesInfo: role });
    await db.command(
      roles.length === 0
        ? { createRole: role, privileges, roles: [] }
        : { updateRole: role, privileges, roles: [] },
    );
    // This dedicated local account is managed exclusively by this provisioning procedure.
    await db.command({ updateUser: apiUser, roles: [{ role, db: 'vio' }] });
    console.log('Verified vio.scans primary index and provisioned its collection-only API role.');
  } finally {
    await client.close();
  }
}

provision().catch((error) => {
  const code = error instanceof MongoServerError ? ' MongoDB code ' + error.code : '';
  console.error('Scan collection provisioning failed.' + code);
  process.exitCode = 1;
});
