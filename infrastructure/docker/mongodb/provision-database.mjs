import { readFileSync } from 'node:fs';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import { provisionDatabase, ProvisioningConflict } from './database-provisioning.mjs';

async function main() {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  const username = env.MONGO_INITDB_ROOT_USERNAME;
  const password = env.MONGO_INITDB_ROOT_PASSWORD;
  const apiUsername = env.VIO_MONGO_API_USERNAME;
  if (!username || !password || !apiUsername || username === apiUsername) {
    throw new ProvisioningConflict('Missing dedicated local provisioning or API account settings.');
  }
  const client = new mongoose.mongo.MongoClient('mongodb://127.0.0.1:27017', {
    auth: { username, password },
    authSource: 'admin',
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
    socketTimeoutMS: 35000,
  });
  try {
    await provisionDatabase(client.db('vio'), {
      username: apiUsername,
      password: env.VIO_MONGO_API_PASSWORD,
    });
    console.log(
      'Verified eight vio collections, strict validators, indexes, six roles and the dedicated API account.',
    );
  } finally {
    await client.close();
  }
}

main().catch((error) => {
  if (error instanceof ProvisioningConflict) console.error(error.message);
  else if (error instanceof mongoose.mongo.MongoServerError) {
    console.error(
      `Database provisioning failed (MongoDB code ${error.code}). Review existing definitions and uniqueness before rerunning.`,
    );
  } else
    console.error('Database provisioning failed. Check local settings and MongoDB availability.');
  process.exitCode = 1;
});
