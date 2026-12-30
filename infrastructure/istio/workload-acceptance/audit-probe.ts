import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { mongo } from 'mongoose';
import { createAuditIngestion } from '../../../apps/audit-service/src/internal/ingestion';
import { createAuditEventWriter } from '../../../apps/audit-service/src/persistence/audit-events';

async function main() {
  const password = (await readFile('/var/run/vio/mongo/writer', 'utf8')).trim();
  const client = new mongo.MongoClient('mongodb://127.0.0.1:27017/vio_acceptance', {
    auth: { username: 'audit_writer', password },
    authSource: 'vio_acceptance',
    serverSelectionTimeoutMS: 1200,
    connectTimeoutMS: 1200,
    timeoutMS: 2000,
    maxPoolSize: 2,
  });
  await client.connect();
  const db = client.db();
  const events = db.collection('audit_events');
  const unauthorized = (error: unknown) =>
    error instanceof mongo.MongoServerError && error.code === 13;
  await assert.rejects(events.findOne(), unauthorized);
  await assert.rejects(
    events.updateOne({ _id: new mongo.ObjectId() }, { $set: { decision: 'DENY' } }),
    unauthorized,
  );
  await assert.rejects(events.deleteOne({ _id: new mongo.ObjectId() }), unauthorized);
  assert(process.env.POD_IP);
  createAuditIngestion(createAuditEventWriter({ db })).listen(3006, process.env.POD_IP);
}

void main().catch(() => {
  console.error('Disposable audit startup unavailable');
  process.exitCode = 1;
});
