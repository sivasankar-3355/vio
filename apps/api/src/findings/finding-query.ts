import { SCAN_ACTION_IDS, VULNERABILITY_SEVERITIES } from '@vio/shared-types';
import { z } from 'zod';
import {
  exceedsHistoryWindow,
  pagination,
  paginationParameters,
  rawQueryFields,
} from '../validators/pagination';

const [, ...scannerCategories] = SCAN_ACTION_IDS;
export const findingCategory = z.enum(scannerCategories);
export const findingSeverity = z.enum(VULNERABILITY_SEVERITIES);
const filters = { category: findingCategory.optional(), severity: findingSeverity.optional() };

export const findingQuery = z
  .strictObject({ ...pagination, ...filters })
  .refine(({ page, limit }) => !exceedsHistoryWindow(page, limit));

export type FindingQuery = z.output<typeof findingQuery>;

export const findingRequestQuery = rawQueryFields
  .pipe(z.strictObject({ ...paginationParameters, ...filters }))
  .pipe(findingQuery);
