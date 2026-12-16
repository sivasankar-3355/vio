import {
  SCAN_ACTION_IDS,
  SCAN_STATUSES,
  type ScanActionId,
  type ScanId,
  type ScanScope,
  type ScanStatus,
  type SnapshotReference,
} from '@vio/shared-types';
import { Schema, mongo, type Connection } from 'mongoose';
import { z } from 'zod';
import { AppError } from '../errors/app-error';
import { parseGitHubRepositoryUrl } from '../validators/repository-url';
import { scanHistoryQuery, type ScanHistoryQuery } from './scan-history';
import { canTransition, isTerminal, scanIdentifier } from './scan-policy';

interface ScanDocument extends ScanScope {
  _id: ScanId;
  status: ScanStatus;
  createdAt: Date;
  updatedAt: Date;
  startedAt?: Date;
  completedAt?: Date;
  snapshot?: SnapshotReference;
}

export interface ScanRecord extends Omit<ScanDocument, '_id'> {
  readonly scanId: ScanId;
}

export interface ScanSummary {
  scanId: ScanId;
  repositoryUrl: string;
  status: ScanStatus;
  createdAt: Date;
  startedAt?: Date;
  completedAt?: Date;
  commitSha?: string;
}

interface ScanSummaryDocument {
  _id: ScanId;
  repository: Pick<ScanScope['repository'], 'canonicalUrl'>;
  status: ScanStatus;
  createdAt: Date;
  startedAt?: Date;
  completedAt?: Date;
  snapshot?: Pick<SnapshotReference, 'commitSha'>;
}

const summaryProjection = {
  _id: 1,
  'repository.canonicalUrl': 1,
  status: 1,
  createdAt: 1,
  startedAt: 1,
  completedAt: 1,
  'snapshot.commitSha': 1,
} as const;

const queryMaxTimeMs = 2_000;

export interface ScanRepository {
  insert(scanId: ScanId, scope: ScanScope): Promise<ScanRecord>;
  findById(scanId: ScanId): Promise<ScanRecord>;
  findSummaryById(scanId: ScanId): Promise<ScanSummary>;
  listSummaries(query: ScanHistoryQuery): Promise<ScanSummary[]>;
  transition(
    scanId: ScanId,
    change: { expected: ScanStatus; next: ScanStatus },
  ): Promise<ScanRecord>;
}

const repositoryIdentity = z
  .strictObject({ canonicalUrl: z.string(), owner: z.string(), repository: z.string() })
  .refine(({ canonicalUrl, owner, repository }) => {
    const parsed = parseGitHubRepositoryUrl(canonicalUrl);
    return (
      parsed?.canonicalUrl === canonicalUrl &&
      parsed.owner === owner &&
      parsed.repository === repository
    );
  });
const approvedActions = z
  .array(z.enum(SCAN_ACTION_IDS))
  .refine(
    (actions) =>
      actions.length === SCAN_ACTION_IDS.length &&
      actions.every((action, i) => action === SCAN_ACTION_IDS[i]),
  );
const initialScope = z.strictObject({
  repository: repositoryIdentity,
  allowedActions: approvedActions,
});
const statusChange = z.strictObject({
  expected: z.enum(SCAN_STATUSES),
  next: z.enum(SCAN_STATUSES),
});
const snapshotSchema = new Schema<SnapshotReference>(
  {
    commitSha: { type: String, required: true, maxlength: 40, match: /^[0-9a-f]{40}$/ },
    // Opaque reference. The artifact module will define its storage identifier.
    artifactId: {
      type: String,
      required: true,
      maxlength: 256,
      validate: (value: string) => !/[^!-~]/.test(value),
    },
  },
  { _id: false, strict: 'throw' },
);
const repositorySchema = new Schema<ScanScope['repository']>(
  {
    canonicalUrl: { type: String, required: true, immutable: true, maxlength: 200 },
    owner: { type: String, required: true, immutable: true, maxlength: 39 },
    repository: { type: String, required: true, immutable: true, maxlength: 100 },
  },
  { _id: false, strict: 'throw' },
);

const scanSchema = new Schema<ScanDocument>(
  {
    _id: {
      type: String,
      required: true,
      immutable: true,
      validate: (value: string) => scanIdentifier.safeParse(value).success,
    },
    repository: {
      type: repositorySchema,
      required: true,
      immutable: true,
      validate: (value: ScanScope['repository']) =>
        repositoryIdentity.safeParse({
          canonicalUrl: value.canonicalUrl,
          owner: value.owner,
          repository: value.repository,
        }).success,
    },
    allowedActions: {
      type: [String],
      required: true,
      immutable: true,
      default: undefined,
      validate: (value: ScanActionId[]) => approvedActions.safeParse(value).success,
    },
    status: { type: String, required: true, enum: SCAN_STATUSES },
    createdAt: { type: Date, required: true, immutable: true },
    updatedAt: { type: Date, required: true },
    startedAt: Date,
    completedAt: Date,
    snapshot: snapshotSchema,
  },
  {
    collection: 'scans',
    id: false,
    strict: 'throw',
    strictQuery: 'throw',
    autoCreate: false,
    autoIndex: false,
    bufferCommands: false,
    versionKey: false,
  },
);

function checkedId(input: unknown): ScanId {
  const result = scanIdentifier.safeParse(input);
  if (!result.success) throw new AppError(400, 'INVALID_SCAN_ID', 'Invalid scan identifier');
  return result.data;
}

function toRecord(document: ScanDocument): ScanRecord {
  const {
    _id,
    repository,
    allowedActions,
    status,
    createdAt,
    updatedAt,
    startedAt,
    completedAt,
    snapshot,
  } = document;
  return {
    scanId: _id,
    repository: {
      canonicalUrl: repository.canonicalUrl,
      owner: repository.owner,
      repository: repository.repository,
    },
    allowedActions: [...allowedActions],
    status,
    createdAt,
    updatedAt,
    ...(startedAt && { startedAt }),
    ...(completedAt && { completedAt }),
    ...(snapshot && {
      snapshot: { commitSha: snapshot.commitSha, artifactId: snapshot.artifactId },
    }),
  };
}

function toSummary(document: ScanSummaryDocument): ScanSummary {
  return {
    scanId: document._id,
    repositoryUrl: document.repository.canonicalUrl,
    status: document.status,
    createdAt: document.createdAt,
    ...(document.startedAt && { startedAt: document.startedAt }),
    ...(document.completedAt && { completedAt: document.completedAt }),
    ...(document.snapshot?.commitSha && { commitSha: document.snapshot.commitSha }),
  };
}

async function runQuery<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch (error: unknown) {
    if (error instanceof mongo.MongoServerError && error.code === 11000) {
      throw new AppError(409, 'DUPLICATE_SCAN_ID', 'Scan identifier already exists');
    }
    throw new AppError(503, 'SCAN_STORAGE_ERROR', 'Scan storage unavailable');
  }
}

export function createScanRepository(connection: Connection): ScanRepository {
  const model = connection.model<ScanDocument>('Scan', scanSchema);

  async function findById(scanId: ScanId): Promise<ScanRecord> {
    const id = checkedId(scanId);
    const document = await runQuery(() =>
      model.findOne({ _id: id }).maxTimeMS(queryMaxTimeMs).lean().exec(),
    );
    if (!document) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan not found');
    return toRecord(document);
  }

  return {
    async insert(scanId, scope) {
      const id = checkedId(scanId);
      const result = initialScope.safeParse(scope);
      if (!result.success) throw new AppError(400, 'INVALID_SCAN_SCOPE', 'Invalid scan scope');

      const now = new Date();
      const document = await runQuery(() =>
        model.create({
          _id: id,
          repository: result.data.repository,
          allowedActions: result.data.allowedActions,
          status: 'ACCEPTED',
          createdAt: now,
          updatedAt: now,
        }),
      );
      return toRecord(document);
    },
    findById,
    async findSummaryById(scanId) {
      const id = checkedId(scanId);
      const document = await runQuery(() =>
        model
          .findOne({ _id: id }, summaryProjection)
          .maxTimeMS(queryMaxTimeMs)
          .lean<ScanSummaryDocument>()
          .exec(),
      );
      if (!document) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan not found');
      return toSummary(document);
    },
    async listSummaries(query) {
      const parsed = scanHistoryQuery.safeParse(query);
      if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', 'Invalid request');
      const { page, limit, status } = parsed.data;
      const documents = await runQuery(() =>
        model.collection
          .find<ScanSummaryDocument>(status === undefined ? {} : { status }, {
            projection: summaryProjection,
            sort: { createdAt: -1, _id: -1 },
            skip: (page - 1) * limit,
            limit: limit + 1,
            maxTimeMS: queryMaxTimeMs,
            allowDiskUse: false,
          })
          .toArray(),
      );
      return documents.map(toSummary);
    },
    async transition(scanId, change) {
      const id = checkedId(scanId);
      const parsed = statusChange.safeParse(change);
      if (!parsed.success) {
        throw new AppError(400, 'INVALID_SCAN_TRANSITION', 'Invalid scan transition input');
      }

      const { expected, next } = parsed.data;
      if (expected !== next) {
        if (!canTransition(expected, next)) {
          throw new AppError(409, 'INVALID_SCAN_TRANSITION', 'Invalid scan lifecycle transition');
        }
        const document = await runQuery(() =>
          model
            .findOneAndUpdate(
              { _id: id, status: expected },
              {
                $set: { status: next },
                $currentDate: {
                  updatedAt: true,
                  ...(next === 'INITIALIZING' && { startedAt: true }),
                  ...(isTerminal(next) && { completedAt: true }),
                },
              },
              {
                returnDocument: 'after',
                runValidators: true,
                upsert: false,
                maxTimeMS: queryMaxTimeMs,
              },
            )
            .lean()
            .exec(),
        );
        if (document) return toRecord(document);
      }

      // A retry that finds its target already recorded has no timestamp side effects.
      const current = await findById(id);
      if (current.status === next) return current;
      throw new AppError(409, 'SCAN_STATE_CONFLICT', 'Scan state has changed');
    },
  };
}
