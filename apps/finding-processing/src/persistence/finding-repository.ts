import { isDeepStrictEqual } from 'node:util';
import { randomUUID } from 'node:crypto';
import type {
  FindingFingerprint,
  FindingId,
  RemediationId,
  RemediationRecommendation,
  ScanId,
  SecurityFinding,
} from '@vio/shared-types';
import { mongo, type Connection } from 'mongoose';
import { z } from 'zod';
import {
  findingDocument,
  findingInput,
  fingerprint,
  recommendationDocument,
  recommendationInput,
  uuid,
} from './schemas';

type FindingDocument = z.output<typeof findingDocument>;
type RecommendationDocument = z.output<typeof recommendationDocument>;

const pageSize = 50;
const fingerprintIndexKey = z.strictObject({ scanId: z.literal(1), fingerprint: z.literal(1) });
const storageError = () =>
  new PersistenceError('FINDING_STORAGE_ERROR', 'Finding storage unavailable');

class PersistenceError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

function toFinding(document: FindingDocument): SecurityFinding {
  const { _id, ...fields } = findingDocument.parse(document);
  return { findingId: _id, ...fields };
}

function toRecommendation(document: RecommendationDocument): RemediationRecommendation {
  const { _id, ...fields } = recommendationDocument.parse(document);
  return { remediationId: _id, ...fields };
}

function validateScanId(scanId: ScanId): void {
  if (!uuid.safeParse(scanId).success) {
    throw new PersistenceError('INVALID_SCAN_ID', 'Invalid scan identifier');
  }
}

function validateFindingId(findingId: FindingId): void {
  if (!uuid.safeParse(findingId).success) {
    throw new PersistenceError('INVALID_FINDING_ID', 'Invalid finding identifier');
  }
}

export function createFindingRepository(connection: Pick<Connection, 'db'>) {
  const db = connection.db;
  if (!db) throw storageError();
  const findings = db.collection<FindingDocument>('findings', {
    ignoreUndefined: true,
    writeConcern: { w: 'majority', journal: true },
  });
  const recommendations = db.collection<RecommendationDocument>('remediation_recommendations', {
    ignoreUndefined: true,
  });

  return {
    // Caller verifies execution, scan and artifact association and sanitizes fields before storage.
    async createFinding(input: unknown): Promise<SecurityFinding> {
      const parsed = findingInput.safeParse(input);
      if (!parsed.success) {
        throw new PersistenceError('INVALID_FINDING', 'Invalid finding record');
      }
      const now = new Date();
      const document = { ...parsed.data, _id: randomUUID(), createdAt: now, updatedAt: now };
      try {
        await findings.insertOne(document);
        return toFinding(document);
      } catch (error) {
        if (error instanceof mongo.MongoServerError && error.code === 11000) {
          if (fingerprintIndexKey.safeParse(error.keyPattern).success) {
            throw new PersistenceError(
              'DUPLICATE_FINDING_FINGERPRINT',
              'Finding fingerprint already exists in scan',
            );
          }
          throw new PersistenceError('DUPLICATE_FINDING_ID', 'Finding identifier already exists');
        }
        throw storageError();
      }
    },

    async upsertScannerFinding(input: unknown) {
      const finding = findingInput.parse(input);
      const [source, ...extra] = finding.evidence;
      if (
        (finding.category !== 'sast' && finding.category !== 'sca') ||
        source?.kind !== 'artifact' ||
        extra.length
      )
        throw new PersistenceError('INVALID_FINDING', 'Invalid scanner evidence');
      const now = new Date();
      const key = { scanId: finding.scanId, fingerprint: finding.fingerprint };
      try {
        await findings.updateOne(
          key,
          { $setOnInsert: { ...finding, _id: randomUUID(), createdAt: now, updatedAt: now } },
          { upsert: true, timeoutMS: 5000 },
        );
      } catch (error) {
        if (
          !(
            error instanceof mongo.MongoServerError &&
            error.code === 11000 &&
            fingerprintIndexKey.safeParse(error.keyPattern).success
          )
        )
          throw storageError();
      }
      // Only exact occurrences from the same immutable scanner rule and location share evidence.
      const record = await findings.findOne(key, { timeoutMS: 5000 });
      if (
        !record ||
        record.category !== finding.category ||
        !isDeepStrictEqual(record.location, finding.location) ||
        !isDeepStrictEqual(record.snapshot, finding.snapshot) ||
        record.provenance.ruleId !== finding.provenance.ruleId ||
        record.provenance.scannerVersion !== finding.provenance.scannerVersion ||
        record.provenance.rulesetVersion !== finding.provenance.rulesetVersion ||
        record.provenance.vulnerabilityDatabaseVersion !==
          finding.provenance.vulnerabilityDatabaseVersion ||
        !isDeepStrictEqual(record.classification, finding.classification)
      )
        throw storageError();
      if (record.evidence.some((entry) => isDeepStrictEqual(entry, source))) return;
      const appended = await findings.updateOne(
        { ...key, 'evidence.7': { $exists: false }, evidence: { $ne: source } },
        { $addToSet: { evidence: source }, $max: { updatedAt: now } },
        { timeoutMS: 5000 },
      );
      if (
        !appended.matchedCount &&
        !(await findings.findOne(
          { ...key, evidence: source },
          { projection: { _id: 1 }, timeoutMS: 5000 },
        ))
      )
        throw new PersistenceError('FINDING_EVIDENCE_LIMIT', 'Finding evidence limit reached');
    },

    async findById(scanId: ScanId, findingId: FindingId): Promise<SecurityFinding | null> {
      validateScanId(scanId);
      validateFindingId(findingId);
      try {
        const document = await findings.findOne({ _id: findingId, scanId });
        return document ? toFinding(document) : null;
      } catch {
        throw storageError();
      }
    },

    async listFindings(scanId: ScanId, after?: FindingFingerprint): Promise<SecurityFinding[]> {
      validateScanId(scanId);
      if (after !== undefined && !fingerprint.safeParse(after).success) {
        throw new PersistenceError('INVALID_FINDING_CURSOR', 'Invalid finding cursor');
      }
      try {
        const filter = after === undefined ? { scanId } : { scanId, fingerprint: { $gt: after } };
        return (
          await findings
            .find(filter, { maxTimeMS: 5000 })
            .sort({ fingerprint: 1 })
            .limit(pageSize)
            .toArray()
        ).map(toFinding);
      } catch {
        throw storageError();
      }
    },

    // A future submission path must independently authorize the requesting workload and scan.
    async createRecommendation(input: unknown): Promise<RemediationRecommendation> {
      const parsed = recommendationInput.safeParse(input);
      if (!parsed.success) {
        throw new PersistenceError('INVALID_RECOMMENDATION', 'Invalid remediation recommendation');
      }
      const { scanId, findingId } = parsed.data;
      let existing: FindingDocument | null;
      try {
        existing = await findings.findOne({ _id: findingId, scanId });
        if (existing) toFinding(existing);
      } catch {
        throw storageError();
      }
      if (!existing) {
        throw new PersistenceError(
          'FINDING_ASSOCIATION_NOT_FOUND',
          'Finding does not belong to scan',
        );
      }
      const now = new Date();
      const document = { ...parsed.data, _id: randomUUID(), createdAt: now, updatedAt: now };
      try {
        await recommendations.insertOne(document);
        return toRecommendation(document);
      } catch (error) {
        if (error instanceof mongo.MongoServerError && error.code === 11000) {
          throw new PersistenceError(
            'DUPLICATE_REMEDIATION_ID',
            'Recommendation identifier already exists',
          );
        }
        throw storageError();
      }
    },

    async listRecommendations(
      scanId: ScanId,
      findingId: FindingId,
      after?: RemediationId,
    ): Promise<RemediationRecommendation[]> {
      validateScanId(scanId);
      validateFindingId(findingId);
      if (after !== undefined && !uuid.safeParse(after).success) {
        throw new PersistenceError(
          'INVALID_RECOMMENDATION_CURSOR',
          'Invalid recommendation cursor',
        );
      }
      try {
        const association = { scanId, findingId };
        const filter = after === undefined ? association : { ...association, _id: { $gt: after } };
        return (
          await recommendations
            .find(filter, { maxTimeMS: 5000 })
            .sort({ _id: 1 })
            .limit(pageSize)
            .toArray()
        ).map(toRecommendation);
      } catch {
        throw storageError();
      }
    },
  };
}
