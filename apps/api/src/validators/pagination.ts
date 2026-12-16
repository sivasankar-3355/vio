import { z } from 'zod';

const maxPage = 1000;
const maxLimit = 100;
const maxOffset = 10_000;

export const pagination = {
  page: z.int().min(1).max(maxPage),
  limit: z.int().min(1).max(maxLimit),
};

export function exceedsHistoryWindow(page: number, limit: number): boolean {
  return page > maxPage || (page - 1) * limit > maxOffset;
}

const positiveDecimal = z
  .string()
  .regex(/^[1-9][0-9]{0,3}$/)
  .transform(Number);

export const paginationParameters = {
  page: positiveDecimal.default(1),
  limit: positiveDecimal.default(20),
};

export const rawQueryFields = z
  .string()
  .max(128)
  .transform((raw, context) => {
    const fields = new Map<string, string>();
    for (const entry of raw === '' ? [] : raw.split('&')) {
      const match = /^([A-Za-z]+)=([A-Za-z0-9_-]+)$/.exec(entry);
      if (!match || fields.has(match[1])) {
        context.addIssue({ code: 'custom', message: 'Invalid query' });
        return z.NEVER;
      }
      fields.set(match[1], match[2]);
    }
    return Object.fromEntries(fields);
  });
