import { SCAN_STATUSES } from '@vio/shared-types';
import { z } from 'zod';

const maxPage = 1000;
const maxLimit = 100;
const maxOffset = 10_000;

export function exceedsHistoryWindow(page: number, limit: number): boolean {
  return page > maxPage || (page - 1) * limit > maxOffset;
}

export const scanHistoryQuery = z
  .strictObject({
    page: z.int().min(1).max(maxPage),
    limit: z.int().min(1).max(maxLimit),
    status: z.enum(SCAN_STATUSES).optional(),
  })
  .refine(({ page, limit }) => !exceedsHistoryWindow(page, limit));

export type ScanHistoryQuery = z.output<typeof scanHistoryQuery>;

const positiveDecimal = z
  .string()
  .regex(/^[1-9][0-9]{0,3}$/)
  .transform(Number);

export const scanHistoryRequestQuery = z
  .string()
  .max(128)
  .transform((raw, context) => {
    const fields = new Map<string, string>();
    for (const entry of raw === '' ? [] : raw.split('&')) {
      const match = /^(page|limit|status)=([A-Za-z0-9_-]+)$/.exec(entry);
      if (!match || fields.has(match[1])) {
        context.addIssue({ code: 'custom', message: 'Invalid scan history query' });
        return z.NEVER;
      }
      fields.set(match[1], match[2]);
    }
    return Object.fromEntries(fields);
  })
  .pipe(
    z.strictObject({
      page: positiveDecimal.default(1),
      limit: positiveDecimal.default(20),
      status: z.enum(SCAN_STATUSES).optional(),
    }),
  )
  .pipe(scanHistoryQuery);
