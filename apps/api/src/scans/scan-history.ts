import { SCAN_STATUSES } from '@vio/shared-types';
import { z } from 'zod';
import {
  exceedsHistoryWindow,
  pagination,
  paginationParameters,
  rawQueryFields,
} from '../validators/pagination';

const status = z.enum(SCAN_STATUSES).optional();

export const scanHistoryQuery = z
  .strictObject({ ...pagination, status })
  .refine(({ page, limit }) => !exceedsHistoryWindow(page, limit));

export type ScanHistoryQuery = z.output<typeof scanHistoryQuery>;

export const scanHistoryRequestQuery = rawQueryFields
  .pipe(z.strictObject({ ...paginationParameters, status }))
  .pipe(scanHistoryQuery);
