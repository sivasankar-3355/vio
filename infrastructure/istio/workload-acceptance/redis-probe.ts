import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { connect as connectTls } from 'node:tls';
import { Queue, Worker } from 'bullmq';
import { Redis } from 'ioredis';

const host = 'vio-redis-accept.vio-data.svc.cluster.local';
const tls = {
  ca: readFileSync('/var/run/vio/redis-ca/ca.crt'),
  servername: host,
  rejectUnauthorized: true,
};
const mode = process.argv[2];
const queueName = 'execution';
const prefix = 'vio';
const connect = (username?: string, password?: string) =>
  new Redis({
    host,
    port: 6379,
    username,
    password,
    tls,
    lazyConnect: true,
    maxRetriesPerRequest: 0,
    retryStrategy: () => null,
    connectTimeout: 3000,
    commandTimeout: 3000,
    enableReadyCheck: false,
  });

function unreachable(address: string) {
  return new Promise<void>((resolve, reject) => {
    const socket = connectTls({ host: address, port: 6379, ...tls });
    socket.setTimeout(2000);
    socket.once('timeout', () => {
      socket.destroy();
      resolve();
    });
    socket.once('error', (error: NodeJS.ErrnoException) => {
      if (['ETIMEDOUT', 'ECONNREFUSED', 'EHOSTUNREACH', 'ECONNRESET'].includes(error.code ?? ''))
        resolve();
      else reject(new Error('Unexpected network probe failure'));
    });
    socket.once('secureConnect', () => {
      socket.destroy();
      reject(new Error('Unauthorized workload completed the Redis TLS handshake'));
    });
  });
}

async function main() {
  if (mode === 'network-denied') {
    await unreachable(host);
    await unreachable(process.argv[3]);
    console.log('Redis ClusterIP and direct Pod IP blocked');
    return;
  }
  const password = readFileSync('/var/run/vio/redis-auth/password', 'utf8').trim();
  const redis = connect(mode, password);
  try {
    await redis.connect();
    assert.equal(await redis.ping(), 'PONG');
    await assert.rejects(redis.hget('vio:results:any', 'field'), /NOPERM/);
    await assert.rejects(redis.config('GET', 'save'), /NOPERM/);
    await assert.rejects(redis.acl('LIST'), /NOPERM/);
    if (mode === 'publisher') {
      const unauthenticated = connect();
      try {
        await unauthenticated.connect();
        await assert.rejects(unauthenticated.ping(), /NOAUTH/);
        await assert.rejects(unauthenticated.auth('consumer', password), /WRONGPASS/);
      } finally {
        unauthenticated.disconnect();
      }
      await new Promise<void>((resolve, reject) => {
        const socket = connectTls({ host, port: 6379, ...tls, servername: 'wrong.invalid' });
        socket.setTimeout(2000, () => {
          socket.destroy();
          reject(new Error('TLS mismatch check timed out'));
        });
        socket.once('secureConnect', () => {
          socket.destroy();
          reject(new Error('Redis accepted a mismatched certificate name'));
        });
        socket.once('error', (error: NodeJS.ErrnoException) => {
          if (error.code === 'ERR_TLS_CERT_ALTNAME_INVALID') resolve();
          else reject(new Error('Unexpected TLS failure'));
        });
      });
      await new Promise<void>((resolve, reject) => {
        const socket = createConnection({ host, port: 6379 });
        socket.setTimeout(2000, () => {
          socket.destroy();
          reject(new Error('Plaintext connection did not close'));
        });
        socket.once('connect', () => socket.write('*1\r\n$4\r\nPING\r\n'));
        socket.once('data', () => {
          socket.destroy();
          reject(new Error('Redis answered plaintext'));
        });
        socket.once('error', (error: NodeJS.ErrnoException) => {
          if (error.code === 'ECONNRESET') resolve();
          else reject(new Error('Plaintext check failed'));
        });
        socket.once('end', resolve);
      });
      const queue = new Queue(queueName, { connection: redis, prefix });
      queue.on('error', () => undefined);
      try {
        const executionId = '33333333-3333-4333-8333-333333333333';
        assert.equal(
          (await queue.add('execute', { executionId }, { jobId: executionId })).id,
          executionId,
        );
      } finally {
        await queue.close();
      }
    } else {
      const worker = new Worker(queueName, undefined, {
        connection: {
          host,
          port: 6379,
          username: mode,
          password,
          tls,
          maxRetriesPerRequest: null,
          connectTimeout: 3000,
          commandTimeout: 3000,
        },
        prefix,
        autorun: false,
      });
      worker.on('error', () => undefined);
      try {
        await worker.waitUntilReady();
        const job = await worker.getNextJob('disposable-acl-probe', { block: false });
        assert(job, 'Disposable BullMQ message did not reach the consumer identity');
        assert.deepEqual(job.data, { executionId: '33333333-3333-4333-8333-333333333333' });
        await job.moveToCompleted(null, 'disposable-acl-probe', false);
      } finally {
        await worker.close(true);
      }
    }
    console.log(`Redis TLS, restricted ACL and disposable BullMQ ${mode} passed`);
  } finally {
    redis.disconnect();
  }
}

void main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'Redis acceptance failed';
  console.error(message.replace(/(rediss?:\/\/)[^@\s]*@/g, '$1[redacted]@').slice(0, 500));
  process.exitCode = 1;
});
