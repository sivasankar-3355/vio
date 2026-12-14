import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import mongoose from 'mongoose';

const directory = fileURLToPath(new URL('.', import.meta.url));
const { MongoClient, MongoServerError } = mongoose.mongo;
const endpoint = 'mongodb://127.0.0.1:27017';
const options = { serverSelectionTimeoutMS: 5000, connectTimeoutMS: 5000, socketTimeoutMS: 5000 };

function compose(...args) {
  return execFileSync('docker', ['compose', ...args], {
    cwd: directory,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 120_000,
  }).trim();
}

function client(env, userKey, passwordKey, authSource) {
  const username = env[userKey];
  const password = env[passwordKey];
  if (!username || !password) throw new Error('Missing local database credentials');
  return new MongoClient(endpoint, { ...options, auth: { username, password }, authSource });
}

async function using(connection, action) {
  try {
    return await action(connection);
  } finally {
    await connection.close();
  }
}

function mongoError(code) {
  return (error) => error instanceof MongoServerError && error.code === code;
}

function checkVolume() {
  const id = compose('ps', '-q', 'mongodb');
  assert.ok(id);
  const mountedVolume = execFileSync(
    'docker',
    [
      'inspect',
      '--format',
      '{{range .Mounts}}{{if eq .Destination "/data/db"}}{{.Type}} {{.Name}}{{end}}{{end}}',
      id,
    ],
    { encoding: 'utf8', timeout: 5000 },
  ).trim();
  assert.equal(mountedVolume, 'volume vio-mongodb_mongo-data');
  assert.equal(compose('port', 'mongodb', '27017'), '127.0.0.1:27017');
  return id;
}

async function verify() {
  const env = dotenv.parse(readFileSync(new URL('.env', import.meta.url)));
  const admin = () =>
    client(env, 'MONGO_INITDB_ROOT_USERNAME', 'MONGO_INITDB_ROOT_PASSWORD', 'admin');
  const api = () => client(env, 'VIO_MONGO_API_USERNAME', 'VIO_MONGO_API_PASSWORD', 'vio');
  const initialContainer = checkVolume();

  await using(new MongoClient(endpoint, options), async (anonymous) => {
    await assert.rejects(anonymous.db('vio').collection('probe').findOne(), mongoError(13));
  });
  await using(
    client(
      { ...env, wrongPassword: randomBytes(32).toString('hex') },
      'VIO_MONGO_API_USERNAME',
      'wrongPassword',
      'vio',
    ),
    async (invalid) => {
      await assert.rejects(invalid.connect(), mongoError(18));
    },
  );
  await using(api(), async (gateway) => {
    await gateway.connect();
    assert.equal((await gateway.db('vio').command({ ping: 1 })).ok, 1);
    await assert.rejects(gateway.db('vio').collection('probe').findOne(), mongoError(13));
    await assert.rejects(gateway.db('admin').command({ usersInfo: 1 }), mongoError(13));
  });
  console.log(
    'Verified localhost publication, named volume, authentication and API role restrictions.',
  );

  const name = 'vio_verify_' + randomUUID().replaceAll('-', '');
  const fixture = { user: 'fixture', password: randomBytes(32).toString('hex') };
  const writer = () => client(fixture, 'user', 'password', name);
  const fixtureId = randomUUID();
  const read = () =>
    using(writer(), async (connection) => {
      const document = await connection.db(name).collection('probe').findOne({ fixtureId });
      assert.equal(document?.fixtureId, fixtureId);
    });

  await using(admin(), (connection) =>
    connection.db(name).command({
      createUser: fixture.user,
      pwd: fixture.password,
      roles: [{ role: 'readWrite', db: name }],
    }),
  );

  try {
    await using(writer(), (connection) =>
      connection.db(name).collection('probe').insertOne({ fixtureId }),
    );
    await read();
    compose('restart', 'mongodb');
    compose('up', '-d', '--wait', '--wait-timeout', '100');
    assert.equal(checkVolume(), initialContainer);
    await read();
    compose('up', '-d', '--force-recreate', '--wait', '--wait-timeout', '100');
    assert.notEqual(checkVolume(), initialContainer);
    await read();
    console.log(
      'Verified authorized writes and reads across restart and recreation on the same volume.',
    );
  } finally {
    await using(admin(), async (connection) => {
      const db = connection.db(name);
      await db.collection('probe').drop();
      await db.command({ dropUser: fixture.user });
    });
  }
  console.log('Removed the temporary verification collection and user.');
}

verify().catch((error) => {
  // Never print a driver or Compose exception, which may contain credentials or endpoints.
  const code = error instanceof MongoServerError ? error.code : undefined;
  console.error(
    'Local MongoDB verification failed.',
    code === undefined ? '' : 'MongoDB code ' + code,
  );
  process.exitCode = 1;
});
