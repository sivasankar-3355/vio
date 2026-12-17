import { randomUUID } from 'node:crypto';
import type { Request, Response } from 'express';
import pino, { type DestinationStream, type Logger } from 'pino';
import pinoHttp from 'pino-http';
import type { ApiConfig } from './env';

export function createLogger(
  level: ApiConfig['LOG_LEVEL'],
  destination?: DestinationStream,
): Logger {
  return pino(
    {
      level,
      name: 'vio-api',
      redact: [
        'req.headers',
        'req.body',
        'req.query',
        'req.url',
        'res.headers',
        'res.body',
        'err.body',
        'err.stack',
        'err.message',
        'assignmentCredential',
        'credentialHash',
        '*.assignmentCredential',
        '*.credentialHash',
        'scan.assignment.credentialHash',
      ],
    },
    destination,
  );
}

function withRoute(request: Request, fields: object): object {
  const route: unknown = request.route;
  const path =
    typeof route === 'object' && route !== null && 'path' in route ? route.path : undefined;
  return { ...fields, route: typeof path === 'string' ? path : 'unmatched' };
}

export function requestLogger(logger: Logger) {
  return pinoHttp<Request, Response>({
    logger,
    genReqId: (_request, response) => {
      const requestId = randomUUID();
      response.setHeader('X-Request-Id', requestId);
      return requestId;
    },
    customAttributeKeys: { reqId: 'requestId' },
    quietReqLogger: true,
    wrapSerializers: false,
    serializers: {
      req: (request: Request) => ({ method: request.method }),
      res: (response: Response) => ({ statusCode: response.statusCode }),
      err: () => ({ type: 'RequestError' }),
    },
    customLogLevel: (_request, response, error) =>
      error || response.statusCode >= 500 ? 'error' : 'info',
    customSuccessObject: (request, _response, fields: object) => withRoute(request, fields),
    customErrorObject: (request, _response, _error, fields: object) => withRoute(request, fields),
  });
}
