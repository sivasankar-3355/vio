import { randomUUID } from 'node:crypto';
import type { ScanId } from '@vio/shared-types';
import { exceedsHistoryWindow, type ScanHistoryQuery } from './scan-history';
import { buildScanScope } from './scan-policy';
import type { ScanRecord, ScanRepository } from './scan-repository';

export function createScanService(
  repository: Pick<ScanRepository, 'insert' | 'findSummaryById' | 'listSummaries'>,
) {
  return {
    async list(query: ScanHistoryQuery) {
      const scans = await repository.listSummaries(query);
      const { page, limit } = query;
      return {
        data: scans.slice(0, limit),
        page,
        limit,
        hasNextPage: scans.length > limit && !exceedsHistoryWindow(page + 1, limit),
      };
    },
    details(scanId: ScanId) {
      return repository.findSummaryById(scanId);
    },
    async create(input: unknown): Promise<ScanRecord> {
      const scope = buildScanScope(input);
      return repository.insert(randomUUID(), scope);
    },
  };
}
