import { randomUUID } from 'node:crypto';
import { SCAN_STATUSES, type ScanStatus } from '@vio/shared-types';
import mongoose, { mongo, type Connection } from 'mongoose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildScanScope, canTransition, isTerminal } from '../src/scans/scan-policy';
import { createScanRepository, type ScanRepository } from '../src/scans/scan-repository';
import { createScanService } from '../src/scans/scan-service';

const input = { repositoryUrl: 'https://GITHUB.com:443/Example/Project.git/' };
const actions = [
  'repository-checkout',
  'sast',
  'sca',
  'secrets',
  'api-security',
  'container',
  'iac',
  'ai-security',
];

describe('authoritative scan scope', () => {
  it('canonicalizes with the existing validator and derives the fixed operation list offline', () => {
    expect(buildScanScope(input)).toEqual({
      repository: {
        canonicalUrl: 'https://github.com/Example/Project',
        owner: 'Example',
        repository: 'Project',
      },
      allowedActions: actions,
    });
    expect(Object.isFrozen(buildScanScope(input).allowedActions)).toBe(true);
  });

  it.each(['allowedActions', 'status', 'scanId', 'repository', 'snapshot', 'createdAt', '$set'])(
    'rejects supplied trusted field %s',
    async (field) => {
      const insert = vi.fn<ScanRepository['insert']>();
      await expect(
        createScanService({
          insert,
          listSummaries: vi.fn(),
          findSummaryById: vi.fn(),
          transition: vi.fn(),
        }).create({
          ...input,
          [field]: null,
        }),
      ).rejects.toMatchObject({
        code: 'INVALID_SCAN_INPUT',
      });
      expect(insert).not.toHaveBeenCalled();
    },
  );

  it.each([
    'https://github.com/a/b/issues',
    'http://github.com/a/b',
    'https://github.com/a/%2e%2e/b',
    'https://github.com@bad.test/a/b',
  ])('rejects unsupported repository URL %s', (repositoryUrl) =>
    expect(() => buildScanScope({ repositoryUrl })).toThrow('Invalid GitHub repository URL'),
  );
});

describe('scan lifecycle', () => {
  const edges: Record<ScanStatus, ScanStatus[]> = {
    ACCEPTED: ['INITIALIZING', 'FAILED', 'CANCELLED'],
    INITIALIZING: ['RUNNING', 'FAILED', 'CANCELLING'],
    RUNNING: ['COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLING'],
    CANCELLING: ['CANCELLED', 'FAILED'],
    CANCELLED: [],
    COMPLETED: [],
    PARTIALLY_COMPLETED: [],
    FAILED: [],
  };

  it.each(SCAN_STATUSES)('enforces all outgoing edges from %s', (status) => {
    expect(SCAN_STATUSES.filter((target) => canTransition(status, target)).sort()).toEqual(
      edges[status].sort(),
    );
    expect(isTerminal(status)).toBe(edges[status].length === 0);
  });
});

describe('scan creation and repository boundary', () => {
  let connection: Connection;
  let repository: ScanRepository;
  beforeEach(() => {
    connection = mongoose.createConnection();
    repository = createScanRepository(connection);
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await connection.destroy();
  });

  it('uses a bounded, projected history query with an allowlisted equality filter', async () => {
    const client = new mongo.MongoClient('mongodb://127.0.0.1:27017');
    const cursor = client.db().collection('scans').find();
    vi.spyOn(cursor, 'toArray').mockResolvedValue([]);
    const find = vi.spyOn(connection.collection('scans'), 'find').mockReturnValue(cursor);
    await expect(
      repository.listSummaries({ page: 2, limit: 5, status: 'RUNNING' }),
    ).resolves.toEqual([]);
    expect(find).toHaveBeenCalledExactlyOnceWith(
      { status: 'RUNNING' },
      expect.objectContaining({
        sort: { createdAt: -1, _id: -1 },
        skip: 5,
        limit: 6,
        maxTimeMS: 2000,
        allowDiskUse: false,
        projection: {
          _id: 1,
          'repository.canonicalUrl': 1,
          status: 1,
          createdAt: 1,
          startedAt: 1,
          completedAt: 1,
          'snapshot.commitSha': 1,
        },
      }),
    );
  });

  it.each([
    { page: 1, limit: 20, status: { $ne: null } },
    { page: 1, limit: 20, sort: 'status' },
    { page: [1], limit: 20 },
    { page: 102, limit: 100 },
  ])('blocks malformed internal history query %j before MongoDB', async (input) => {
    const find = vi.spyOn(connection.collection('scans'), 'find');
    // Exercise the runtime boundary with invalid JavaScript input.
    await expect(
      Reflect.apply(repository.listSummaries, repository, [input]),
    ).rejects.toMatchObject({
      code: 'VALIDATION_ERROR',
    });
    expect(find).not.toHaveBeenCalled();
  });

  it('generates unique v4 identifiers and persists only authorized initial fields', async () => {
    const collection = connection.collection('scans');
    const insert = vi
      .spyOn(collection, 'insertOne')
      .mockResolvedValue({ acknowledged: true, insertedId: new mongo.ObjectId() });
    const service = createScanService(repository);
    const first = await service.create(input);
    const second = await service.create(input);
    expect(first.scanId).toMatch(
      /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/,
    );
    expect(second.scanId).not.toBe(first.scanId);
    expect(first.createdAt).toBeInstanceOf(Date);
    expect(first.updatedAt).toEqual(first.createdAt);
    expect(first.status).toBe('ACCEPTED');
    for (const field of ['snapshot', 'startedAt', 'completedAt']) {
      expect(first).not.toHaveProperty(field);
    }
    expect(insert).toHaveBeenNthCalledWith(
      1,
      {
        _id: first.scanId,
        ...buildScanScope(input),
        status: 'ACCEPTED',
        createdAt: first.createdAt,
        updatedAt: first.updatedAt,
      },
      expect.anything(),
    );
  });

  it('rejects invalid identifiers and operators before querying', async () => {
    const find = vi.spyOn(connection.collection('scans'), 'findOne');
    await expect(repository.findById('bad-id')).rejects.toMatchObject({ code: 'INVALID_SCAN_ID' });
    for (const badId of [{ $ne: '' }, [randomUUID()], { id: { $eq: randomUUID() } }]) {
      await expect(Reflect.apply(repository.findById, repository, [badId])).rejects.toMatchObject({
        code: 'INVALID_SCAN_ID',
      });
    }
    const update = vi.spyOn(connection.collection('scans'), 'findOneAndUpdate');
    await expect(
      Reflect.apply(repository.transition, repository, [
        randomUUID(),
        {
          expected: { $ne: 'COMPLETED' },
          next: 'RUNNING',
        },
      ]),
    ).rejects.toMatchObject({ code: 'INVALID_SCAN_TRANSITION' });
    expect(find).not.toHaveBeenCalled();
    expect(update).not.toHaveBeenCalled();
  });

  it('rejects lifecycle calls attempting to update identity or scope', async () => {
    const update = vi.spyOn(connection.collection('scans'), 'findOneAndUpdate');
    const change = { expected: 'ACCEPTED' as const, next: 'INITIALIZING' as const };
    for (const extra of [
      { $set: { _id: 'replacement' } },
      { createdAt: new Date(0) },
      buildScanScope(input),
      { snapshot: {} },
    ]) {
      await expect(
        repository.transition(randomUUID(), { ...change, ...extra }),
      ).rejects.toMatchObject({
        code: 'INVALID_SCAN_TRANSITION',
      });
    }
    expect(update).not.toHaveBeenCalled();
  });

  it.each(['PENDING', 'UNKNOWN', 'cancelled'])(
    'rejects unrecognized lifecycle status %s before writing',
    async (status) => {
      const update = vi.spyOn(connection.collection('scans'), 'findOneAndUpdate');
      await expect(
        Reflect.apply(repository.transition, repository, [
          randomUUID(),
          { expected: 'ACCEPTED', next: status },
        ]),
      ).rejects.toMatchObject({ status: 400, code: 'INVALID_SCAN_TRANSITION' });
      expect(update).not.toHaveBeenCalled();
    },
  );

  it('rejects inconsistent repository identity or an expanded action list', async () => {
    const insert = vi.spyOn(connection.collection('scans'), 'insertOne');
    const scope = buildScanScope(input);
    await expect(
      repository.insert(randomUUID(), {
        ...scope,
        repository: { ...scope.repository, owner: 'Other' },
      }),
    ).rejects.toMatchObject({ code: 'INVALID_SCAN_SCOPE' });
    await expect(
      Reflect.apply(repository.insert, repository, [
        randomUUID(),
        {
          ...scope,
          allowedActions: [...scope.allowedActions, 'dast'],
        },
      ]),
    ).rejects.toMatchObject({ code: 'INVALID_SCAN_SCOPE' });
    expect(insert).not.toHaveBeenCalled();
  });

  it('sanitizes driver failures and distinguishes duplicate identifiers', async () => {
    const failure = 'mongodb://example:test-secret@internal-host';
    const collection = connection.collection('scans');
    vi.spyOn(collection, 'findOne').mockRejectedValue(new Error(failure));
    vi.spyOn(collection, 'insertOne').mockRejectedValue(
      new mongo.MongoServerError({ code: 11000, message: failure }),
    );
    const read = repository.findById(randomUUID());
    await expect(read).rejects.not.toHaveProperty('cause');
    await expect(read).rejects.toMatchObject({
      code: 'SCAN_STORAGE_ERROR',
      message: 'Scan storage unavailable',
    });
    await expect(createScanService(repository).create(input)).rejects.toMatchObject({
      code: 'DUPLICATE_SCAN_ID',
      message: 'Scan identifier already exists',
    });
  });
});
