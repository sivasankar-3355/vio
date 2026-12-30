import { randomUUID } from 'node:crypto';
import { mongo } from 'mongoose';
import { describe, expect, it, vi } from 'vitest';
import { createAuditEventWriter } from '../src/persistence/audit-events';

const identities = {
  producer: { component: 'tool-gateway', workloadId: 'tool-gateway/instance-1' },
  actor: { verification: 'verified', workloadId: 'orchestrator' },
};
const event = {
  type: 'operation.authorization',
  action: 'sast',
  scanId: randomUUID(),
  occurredAt: new Date('2025-01-01T00:00:00Z'),
  decision: 'ALLOW',
  correlation: { requestId: randomUUID(), traceId: 'f'.repeat(32) },
};

function setup() {
  const client = new mongo.MongoClient('mongodb://127.0.0.1:27017');
  const db = client.db('offline');
  const collection = db.collection('audit_events');
  vi.spyOn(db, 'collection').mockReturnValue(collection);
  const insert = vi
    .spyOn(collection, 'insertOne')
    .mockResolvedValue({ acknowledged: true, insertedId: new mongo.ObjectId() });
  return { writer: createAuditEventWriter({ db }), insert };
}

describe('append-only audit persistence', () => {
  it('derives category, identity and recording metadata and exposes only append', async () => {
    const { writer, insert } = setup();
    const record = await writer.append(identities, event);
    expect(Object.keys(writer)).toEqual(['append']);
    expect(record).toMatchObject({
      ...event,
      ...identities,
      category: 'authorization',
      schemaVersion: 1,
    });
    expect(record.recordedAt.getTime()).toBeGreaterThan(event.occurredAt.getTime());
    expect(insert).toHaveBeenCalledWith(expect.objectContaining({ _id: record.eventId }), {
      writeConcern: { w: 1, journal: true },
    });
  });

  it('records authentication denial before a scan is established without recording a raw identity claim', async () => {
    const { writer } = setup();
    const record = await writer.append(
      { producer: identities.producer, actor: { verification: 'unverified' } },
      {
        type: 'workload.authentication',
        action: 'authenticate-workload',
        decision: 'DENY',
        reasonCode: 'AUTHENTICATION_FAILED',
        occurredAt: event.occurredAt,
      },
    );
    expect(record.actor).toEqual({ verification: 'unverified' });
    expect(record.scanId).toBeUndefined();
    expect(record.executionId).toBeUndefined();
    expect(record.correlation).toBeUndefined();
  });

  it.each([
    ['incorrect type', { type: 'arbitrary' }],
    ['incorrect producer for event type', { type: 'token.issuance', action: 'issue-token' }],
    ['incorrect action', { action: 'issue-token' }],
    ['bad request ID', { correlation: { requestId: 'caller-header' } }],
    ['empty trace ID', { correlation: { traceId: '0'.repeat(32) } }],
    ['oversized trace ID', { correlation: { traceId: 'f'.repeat(33) } }],
    ['empty correlation', { correlation: {} }],
    ['credentials', { authorization: 'Bearer fixture' }],
    ['raw diagnostic', { metadata: { stack: 'fixture' } }],
    ['producer spoof', { producer: identities.producer }],
    ['actor spoof', { actor: identities.actor }],
    ['recorded time override', { recordedAt: event.occurredAt }],
    ['event ID override', { eventId: randomUUID() }],
    ['invalid execution association', { scanId: undefined, executionId: randomUUID() }],
    ['conflicting scan resource', { resource: { kind: 'scan', scanId: randomUUID() } }],
    ['missing denial reason', { decision: 'DENY' }],
    ['raw reason', { reasonCode: 'unstructured diagnostic' }],
  ])('rejects %s without writing', async (_name, patch) => {
    const { writer, insert } = setup();
    await expect(writer.append(identities, { ...event, ...patch })).rejects.toMatchObject({
      code: 'INVALID_AUDIT_EVENT',
    });
    expect(insert).not.toHaveBeenCalled();
  });

  it.each([
    { producer: { component: 'unregistered', workloadId: 'tool-gateway' } },
    { producer: { component: 'tool-gateway', workloadId: 'a'.repeat(257) } },
    { producer: { component: 'tool-gateway', workloadId: 'eyJfixture.fixture.fixture' } },
    { ...identities, actor: { verification: 'unverified', workloadId: 'claim' } },
  ])('rejects invalid identity context', async (identity) => {
    const { writer } = setup();
    await expect(writer.append(identity, event)).rejects.toMatchObject({
      code: 'INVALID_AUDIT_EVENT',
    });
  });

  it('returns a sanitized storage error', async () => {
    const { writer, insert } = setup();
    insert.mockRejectedValueOnce(new Error('synthetic private diagnostic'));
    await expect(writer.append(identities, event)).rejects.toThrow(/^Audit storage unavailable$/);
  });

  it('fails closed when MongoDB does not acknowledge the insert', async () => {
    const { writer, insert } = setup();
    insert.mockResolvedValueOnce({ acknowledged: false, insertedId: new mongo.ObjectId() });
    await expect(writer.append(identities, event)).rejects.toMatchObject({
      code: 'AUDIT_STORAGE_ERROR',
    });
  });
});
