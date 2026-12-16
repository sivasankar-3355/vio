import { randomUUID } from 'node:crypto';
import mongoose, { mongo } from 'mongoose';
import { expect, it, vi } from 'vitest';
import { createFindingRepository } from '../src/findings/finding-repository';

it('bounds the projected finding read and joins only findings in the returned page', async () => {
  const connection = mongoose.createConnection();
  const client = new mongo.MongoClient('mongodb://127.0.0.1:27017');
  const database = client.db('vio_test');
  Object.defineProperty(connection, 'db', { value: database, configurable: true });
  const findings = database.collection<{ _id: string }>('findings');
  const scanId = randomUUID();
  const selectedId = randomUUID();
  const nextId = randomUUID();
  const fixture = {
    scanId,
    category: 'sast',
    severity: 'high',
    title: 'Synthetic finding',
    description: 'Fixture for a bounded read',
    provenance: { scannerId: 'sast' },
    snapshot: { commitSha: 'a'.repeat(40) },
    location: { kind: 'source', file: { path: 'main.ts', startLine: 1 } },
    evidence: [],
  };
  const findCursor = findings.find();
  const joinCursor = findings.aggregate();
  vi.spyOn(findCursor, 'toArray').mockResolvedValue([
    { ...fixture, _id: selectedId },
    { ...fixture, _id: nextId },
  ]);
  vi.spyOn(joinCursor, 'toArray').mockResolvedValue([]);
  const find = vi.spyOn(findings, 'find').mockReturnValue(findCursor);
  const aggregate = vi.spyOn(findings, 'aggregate').mockReturnValue(joinCursor);
  Object.defineProperty(database, 'collection', { value: () => findings });
  try {
    const result = await createFindingRepository(connection).list(
      { page: 2, limit: 1, category: 'sast', severity: 'high' },
      scanId,
    );
    expect(result).toMatchObject({
      data: [{ findingId: selectedId, remediations: [] }],
      page: 2,
      limit: 1,
      hasNextPage: true,
    });
    expect(result.data).toHaveLength(1);
    expect(find).toHaveBeenCalledExactlyOnceWith(
      { scanId, severity: 'high', category: 'sast' },
      expect.objectContaining({
        sort: { createdAt: -1, _id: -1 },
        skip: 1,
        limit: 2,
        maxTimeMS: 2000,
        allowDiskUse: false,
      }),
    );
    const projection: unknown = find.mock.calls[0][1]?.projection;
    expect(projection).toMatchObject({ 'snapshot.commitSha': 1, 'evidence.kind': 1 });
    expect(projection).not.toHaveProperty('snapshot.artifactId');
    expect(aggregate).toHaveBeenCalledOnce();
    const [pipeline, options] = aggregate.mock.calls[0];
    expect(options).toEqual({ maxTimeMS: 2000, allowDiskUse: false });
    const boundedJoin: unknown = expect.arrayContaining([
      { $match: { $expr: { $eq: ['$scanId', '$$scan'] } } },
      { $limit: 1 },
    ]);
    expect(pipeline).toMatchObject([
      { $match: { _id: { $in: [selectedId] } } },
      {
        $lookup: {
          from: 'remediation_recommendations',
          localField: '_id',
          foreignField: 'findingId',
          pipeline: boundedJoin,
        },
      },
      { $unwind: '$recommendations' },
      { $project: { recommendations: 1 } },
    ]);
  } finally {
    await Promise.all([client.close(), connection.destroy()]);
  }
});
