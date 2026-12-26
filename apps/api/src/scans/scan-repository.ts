import {
  ASSIGNED_SCAN_WORKLOAD,
  ASSIGNMENT_STATUSES,
  SCAN_STATUSES,
  WORKER_SERVICE_ACCOUNTS,
  type ActiveWorkerExecution,
  type ExecutionAuthorization,
  type ScanActionId,
  type ScanId,
  type ScanScope,
  type ScanStatus,
  type ScanTransitionRequest,
  type SnapshotReference,
} from '@vio/shared-types';
import { Schema, mongo, type Connection } from 'mongoose';
import { AppError } from '../errors/app-error';
import { credentialHash } from './assignment-credentials';
import {
  assignmentExpiryProjection,
  assignmentMetadata,
  assignmentSeed,
  type AssignmentMetadata,
} from './assignment-policy';
import { describeRepositorySnapshot, snapshotArtifact } from './snapshot-association';
import { scanHistoryQuery, type ScanHistoryQuery } from './scan-history';
import {
  approvedActions,
  canTransition,
  isTerminal,
  repositoryIdentity,
  scanIdentifier,
  scanScopeSchema,
  scanTransitionRequest,
} from './scan-policy';

interface ScanDocument extends ScanScope {
  _id: ScanId;
  status: ScanStatus;
  createdAt: Date;
  updatedAt: Date;
  startedAt?: Date;
  completedAt?: Date;
  snapshot?: SnapshotReference;
  assignment?: AssignmentMetadata;
}

export interface ScanRecord extends Omit<ScanDocument, '_id' | 'assignment'> {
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
  transition(scanId: ScanId, change: ScanTransitionRequest): Promise<ScanRecord>;
}

export interface ScanSnapshotRepository {
  /** Only for independently verified checkout, execution, and stored artifact facts. */
  bindVerifiedCheckoutSnapshot(
    artifact: unknown,
    checkout: ExecutionAuthorization,
    execution: ActiveWorkerExecution,
  ): Promise<SnapshotReference>;
}

export interface ScanAssignmentRepository {
  establishAssignment(scanId: ScanId, seed: unknown): Promise<Date>;
  findForAssignment(
    scanId: ScanId,
  ): Promise<{ scan: ScanRecord; assignment?: AssignmentMetadata } | null>;
  revokeAssignment(scanId: ScanId, assignmentId: string): Promise<boolean>;
}

const assignmentSchema = new Schema<AssignmentMetadata>(
  {
    assignmentId: {
      type: String,
      required: true,
      validate: (value: string) => scanIdentifier.safeParse(value).success,
    },
    workloadId: { type: String, required: true, enum: [ASSIGNED_SCAN_WORKLOAD] },
    credentialHash: {
      type: String,
      required: true,
      validate: (value: string) => credentialHash.safeParse(value).success,
    },
    status: { type: String, required: true, enum: ASSIGNMENT_STATUSES },
    assignedAt: { type: Date, required: true },
    expiresAt: { type: Date, required: true },
    revokedAt: Date,
  },
  { _id: false, strict: 'throw' },
);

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
    assignment: {
      type: assignmentSchema,
      select: false,
      validate: (value: { toObject(): unknown }) =>
        assignmentMetadata.safeParse(value.toObject()).success,
    },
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

export function createScanRepository(
  connection: Connection,
): ScanRepository & ScanAssignmentRepository & ScanSnapshotRepository {
  const model = connection.model<ScanDocument>('Scan', scanSchema);
  const collection = connection.collection<ScanDocument>('scans');

  async function findById(scanId: ScanId): Promise<ScanRecord> {
    const id = checkedId(scanId);
    const document = await runQuery(() =>
      model.findOne({ _id: id }).maxTimeMS(queryMaxTimeMs).lean().exec(),
    );
    if (!document) throw new AppError(404, 'SCAN_NOT_FOUND', 'Scan not found');
    return toRecord(document);
  }

  return {
    async bindVerifiedCheckoutSnapshot(artifact, checkout, execution) {
      const verified = snapshotArtifact.safeParse(artifact);
      const snapshot = verified.success && describeRepositorySnapshot(verified.data, checkout);
      const assignmentId = checkout.approval?.assignmentId;
      const bindingDeadline = Math.min(
        Date.parse(execution.expiresAt),
        +checkout.expiresAt,
        verified.success && verified.data.expiresAt ? +verified.data.expiresAt : NaN,
      );
      if (
        !snapshot ||
        !scanIdentifier.safeParse(assignmentId).success ||
        checkout.requestingWorkload !== ASSIGNED_SCAN_WORKLOAD ||
        execution.executionId !== snapshot.checkoutExecutionId ||
        execution.scanId !== snapshot.scanId ||
        execution.action !== 'repository-checkout' ||
        execution.serviceAccount !== WORKER_SERVICE_ACCOUNTS['repository-checkout'] ||
        execution.snapshot !== undefined ||
        !Number.isFinite(bindingDeadline) ||
        bindingDeadline <= Date.now()
      ) {
        throw new AppError(409, 'SCAN_SNAPSHOT_CONFLICT', 'Snapshot binding unavailable');
      }

      const reference = { commitSha: snapshot.commitSha, artifactId: snapshot.artifactId };
      const result = await runQuery(() =>
        collection.findOneAndUpdate(
          {
            _id: snapshot.scanId,
            status: 'INITIALIZING',
            'repository.canonicalUrl': snapshot.repository.canonicalUrl,
            'repository.owner': snapshot.repository.owner,
            'repository.repository': snapshot.repository.repository,
            allowedActions: 'repository-checkout',
            'assignment.assignmentId': assignmentId,
            'assignment.workloadId': checkout.requestingWorkload,
            'assignment.status': 'ACTIVE',
            $expr: {
              $and: [
                { $gt: ['$assignment.expiresAt', '$$NOW'] },
                { $gt: [new Date(bindingDeadline), '$$NOW'] },
              ],
            },
            $or: [
              { snapshot: { $exists: false } },
              {
                'snapshot.commitSha': reference.commitSha,
                'snapshot.artifactId': reference.artifactId,
              },
            ],
          },
          [
            {
              $set: {
                snapshot: { $ifNull: ['$snapshot', { $literal: reference }] },
                updatedAt: {
                  $cond: [{ $eq: [{ $type: '$snapshot' }, 'missing'] }, '$$NOW', '$updatedAt'],
                },
              },
            },
          ],
          { returnDocument: 'after', projection: { snapshot: 1 }, maxTimeMS: queryMaxTimeMs },
        ),
      );
      if (!result?.snapshot) {
        throw new AppError(409, 'SCAN_SNAPSHOT_CONFLICT', 'Snapshot binding unavailable');
      }
      return result.snapshot;
    },
    async establishAssignment(scanId, seed) {
      const id = checkedId(scanId);
      const parsed = assignmentSeed.safeParse(seed);
      if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', 'Invalid request');
      const { assignmentId, credentialHash, lifetimeSeconds } = parsed.data;
      const document = await runQuery(() =>
        collection.findOneAndUpdate(
          { _id: id, status: 'INITIALIZING', assignment: { $exists: false } },
          [
            {
              $set: {
                assignment: {
                  assignmentId,
                  workloadId: ASSIGNED_SCAN_WORKLOAD,
                  credentialHash,
                  status: 'ACTIVE',
                  assignedAt: '$$NOW',
                  expiresAt: {
                    $dateAdd: { startDate: '$$NOW', unit: 'second', amount: lifetimeSeconds },
                  },
                },
                updatedAt: '$$NOW',
              },
            },
          ],
          {
            returnDocument: 'after',
            projection: { 'assignment.expiresAt': 1 },
            maxTimeMS: queryMaxTimeMs,
          },
        ),
      );
      if (!document) {
        throw new AppError(409, 'SCAN_ASSIGNMENT_CONFLICT', 'Scan assignment unavailable');
      }
      const expiry = assignmentExpiryProjection.safeParse(document);
      if (!expiry.success)
        throw new AppError(503, 'SCAN_STORAGE_ERROR', 'Scan storage unavailable');
      return expiry.data.assignment.expiresAt;
    },
    async findForAssignment(scanId) {
      const id = checkedId(scanId);
      const document = await runQuery(() =>
        model
          .findOne({ _id: id })
          .select('+assignment')
          .read('primary')
          .maxTimeMS(queryMaxTimeMs)
          .lean()
          .exec(),
      );
      if (!document) return null;
      return { scan: toRecord(document), assignment: document.assignment };
    },
    async revokeAssignment(scanId, assignmentId) {
      const id = checkedId(scanId);
      const parsed = scanIdentifier.safeParse(assignmentId);
      if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', 'Invalid request');
      const result = await runQuery(() =>
        collection.updateOne(
          { _id: id, 'assignment.assignmentId': parsed.data, 'assignment.status': 'ACTIVE' },
          {
            $set: { 'assignment.status': 'REVOKED' },
            $currentDate: { updatedAt: true, 'assignment.revokedAt': true },
          },
          { maxTimeMS: queryMaxTimeMs },
        ),
      );
      return result.modifiedCount === 1;
    },
    async insert(scanId, scope) {
      const id = checkedId(scanId);
      const result = scanScopeSchema.safeParse(scope);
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
      const parsed = scanTransitionRequest.safeParse(change);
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
              [
                {
                  $set: {
                    status: next,
                    updatedAt: '$$NOW',
                    ...(next === 'INITIALIZING' && { startedAt: '$$NOW' }),
                    ...(isTerminal(next) && { completedAt: '$$NOW' }),
                    ...((next === 'CANCELLING' || isTerminal(next)) && {
                      assignment: {
                        $cond: [
                          { $eq: ['$assignment.status', 'ACTIVE'] },
                          {
                            $mergeObjects: [
                              '$assignment',
                              { status: 'REVOKED', revokedAt: '$$NOW' },
                            ],
                          },
                          { $ifNull: ['$assignment', '$$REMOVE'] },
                        ],
                      },
                    }),
                  },
                },
              ],
              {
                returnDocument: 'after',
                updatePipeline: true,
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
