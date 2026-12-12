import type { NextFunction, Request, Response } from 'express';
import { AppError } from '../errors/app-error';

const requestErrors = new Map([
  ['entity.parse.failed', new AppError(400, 'MALFORMED_JSON', 'Malformed JSON body')],
  ['entity.too.large', new AppError(413, 'PAYLOAD_TOO_LARGE', 'Request body is too large')],
  ['request.aborted', new AppError(400, 'INVALID_BODY', 'Invalid request body')],
  ['request.size.invalid', new AppError(400, 'INVALID_BODY', 'Invalid request body')],
  [
    'encoding.unsupported',
    new AppError(415, 'UNSUPPORTED_BODY_ENCODING', 'Unsupported body encoding'),
  ],
  [
    'charset.unsupported',
    new AppError(415, 'UNSUPPORTED_BODY_ENCODING', 'Unsupported body encoding'),
  ],
  ['route.decode.failed', new AppError(400, 'VALIDATION_ERROR', 'Invalid request')],
]);

const internalError = new AppError(500, 'INTERNAL_ERROR', 'Internal server error');

export function notFound(_request: Request, _response: Response, next: NextFunction): void {
  next(new AppError(404, 'NOT_FOUND', 'Route not found'));
}

export function handleError(
  error: unknown,
  request: Request,
  response: Response,
  next: NextFunction,
): void {
  const parserType = error instanceof Error && 'type' in error ? error.type : undefined;
  const routeDecodeError = error instanceof URIError && 'status' in error && error.status === 400;
  const requestErrorType = routeDecodeError ? 'route.decode.failed' : parserType;
  const appError =
    error instanceof AppError
      ? error
      : ((typeof requestErrorType === 'string' ? requestErrors.get(requestErrorType) : undefined) ??
        internalError);

  if (appError.status >= 500) {
    request.log.error({ code: appError.code, statusCode: appError.status }, 'Application error');
  }

  if (response.headersSent) {
    // Let Express close the connection without forwarding the original exception.
    next(internalError);
    return;
  }

  response.status(appError.status).json({
    error: { code: appError.code, message: appError.message, requestId: request.id },
  });
}
