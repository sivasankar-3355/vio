import type { RequestHandler } from 'express';
import type { z } from 'zod';
import { AppError } from '../errors/app-error';

export function validateRequest<Schema extends z.ZodType>(
  schema: Schema,
  { rawQuery = false }: { rawQuery?: boolean } = {},
): RequestHandler {
  return (request, response, next) => {
    const body: unknown = request.body;
    const queryStart = request.originalUrl.indexOf('?');
    const query = rawQuery
      ? queryStart === -1
        ? ''
        : request.originalUrl.slice(queryStart + 1)
      : request.query;
    const result = schema.safeParse({
      body,
      params: request.params,
      query,
    });

    if (!result.success) {
      next(new AppError(400, 'VALIDATION_ERROR', 'Invalid request'));
      return;
    }

    response.locals.validated = result.data;
    next();
  };
}
