import { randomUUID } from 'node:crypto';
import type { ScanId } from '@vio/shared-types';
import { AppError } from '../errors/app-error';
import { exceedsHistoryWindow } from '../validators/pagination';
import type { ScanHistoryQuery } from './scan-history';
import { buildScanScope } from './scan-policy';
import type { ScanRecord, ScanRepository } from './scan-repository';

export function createScanService(
  repository: Pick<ScanRepository, 'insert' | 'findSummaryById' | 'listSummaries' | 'transition'>,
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
    async cancel(scanId: ScanId): Promise<ScanRecord> {
      try {
        return await repository.transition(scanId, { expected: 'ACCEPTED', next: 'CANCELLED' });
      } catch (error: unknown) {
        if (error instanceof AppError && error.code === 'SCAN_STATE_CONFLICT') {
          throw new AppError(
            409,
            'SCAN_STATE_CONFLICT',
            'Only pending scans can be cancelled. Active scan cancellation is unavailable.',
          );
        }
        throw error;
      }
    },
    async create(input: unknown): Promise<ScanRecord> {
      const scope = buildScanScope(input);
      return repository.insert(randomUUID(), scope);
    },
  };
}
