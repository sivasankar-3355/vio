import type { Connection } from 'mongoose';
import { AppError } from '../errors/app-error';
import { scanIdentifier } from '../scans/scan-policy';
import { exceedsHistoryWindow } from '../validators/pagination';
import { findingQuery, type FindingQuery } from './finding-query';
import {
  findingIdentity,
  recommendation,
  toFindingResponse,
  type FindingResponse,
  type Recommendation,
} from './finding-response';

interface FindingsPage {
  data: FindingResponse[];
  page: number;
  limit: number;
  hasNextPage: boolean;
}

export interface FindingRepository {
  list(query: FindingQuery, scanId?: string): Promise<FindingsPage>;
}

const recommendationCollection = 'remediation_recommendations';
const queryOptions = { maxTimeMS: 2000, allowDiskUse: false } as const;
const projection = {
  _id: 1,
  scanId: 1,
  category: 1,
  title: 1,
  description: 1,
  severity: 1,
  originalSeverity: 1,
  confidence: 1,
  'snapshot.commitSha': 1,
  'provenance.scannerId': 1,
  'provenance.scannerVersion': 1,
  'provenance.ruleId': 1,
  'provenance.rulesetVersion': 1,
  'provenance.vulnerabilityDatabaseVersion': 1,
  'provenance.detectedAt': 1,
  classification: 1,
  location: 1,
  'evidence.kind': 1,
  'evidence.text': 1,
  'evidence.classification': 1,
} as const;

export function createFindingRepository(connection: Connection): FindingRepository {
  return {
    async list(input, scanId) {
      const query = findingQuery.safeParse(input);
      if (!query.success || (scanId !== undefined && !scanIdentifier.safeParse(scanId).success)) {
        throw new AppError(400, 'VALIDATION_ERROR', 'Invalid request');
      }
      const { page, limit, severity, category } = query.data;

      try {
        if (!connection.db) throw new Error('Database unavailable');
        const findings = connection.db.collection('findings');
        const rows = await findings
          .find(
            {
              ...(scanId !== undefined && { scanId }),
              ...(severity !== undefined && { severity }),
              ...(category !== undefined && { category }),
            },
            {
              ...queryOptions,
              projection,
              sort: { createdAt: -1, _id: -1 },
              skip: (page - 1) * limit,
              limit: limit + 1,
            },
          )
          .toArray();

        const selected = rows.slice(0, limit);
        const identities = selected.map((row) => findingIdentity.parse(row));
        if (scanId !== undefined && identities.some((row) => row.scanId !== scanId)) {
          throw new Error('Unexpected finding association');
        }
        const ids = identities.filter((row) => row.category !== 'secrets').map((row) => row._id);
        const matches = new Map<string, Recommendation>();
        if (ids.length > 0) {
          // Join only the returned non-secret findings. The compound association index
          // supports choosing one recommendation in stable UUID order per finding.
          const joined = await findings
            .aggregate(
              [
                { $match: { _id: { $in: ids }, category: { $ne: 'secrets' } } },
                {
                  $lookup: {
                    from: recommendationCollection,
                    localField: '_id',
                    foreignField: 'findingId',
                    let: { scan: '$scanId' },
                    pipeline: [
                      { $match: { $expr: { $eq: ['$scanId', '$$scan'] } } },
                      { $sort: { _id: 1 } },
                      { $limit: 1 },
                      {
                        $project: {
                          _id: 1,
                          scanId: 1,
                          findingId: 1,
                          summary: 1,
                          recommendation: 1,
                          source: 1,
                          location: 1,
                          codeExample: 1,
                        },
                      },
                    ],
                    as: 'recommendations',
                  },
                },
                { $unwind: '$recommendations' },
                { $project: { recommendations: 1 } },
              ],
              queryOptions,
            )
            .toArray();
          for (const row of joined) {
            matches.set(
              findingIdentity.shape._id.parse(row._id),
              recommendation.parse(row.recommendations),
            );
          }
        }
        return {
          data: selected.map((row) => toFindingResponse(row, matches)),
          page,
          limit,
          hasNextPage: rows.length > limit && !exceedsHistoryWindow(page + 1, limit),
        };
      } catch {
        throw new AppError(503, 'FINDING_STORAGE_ERROR', 'Findings are temporarily unavailable');
      }
    },
  };
}
