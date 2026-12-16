import { randomUUID } from 'node:crypto';
import express, { type ErrorRequestHandler } from 'express';
import helmet from 'helmet';
import type { Logger } from 'pino';
import pinoHttp from 'pino-http';
import type { createIssuerFoundation } from './foundation';

export function createApp(
  jwks: Awaited<ReturnType<typeof createIssuerFoundation>>['jwks'],
  logger: Logger,
  isReady: () => boolean,
) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('trust proxy');
  app.use(
    pinoHttp({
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
        req: () => undefined,
        res: (response: { statusCode: number }) => ({ statusCode: response.statusCode }),
        err: () => ({ type: 'RequestError' }),
      },
    }),
  );
  app.use(helmet());
  app.use((request, response, next) => {
    response.set('Cache-Control', 'no-store');
    const size = request.headers['content-length'];
    if ((size !== undefined && size !== '0') || request.headers['transfer-encoding']) {
      response.set('Connection', 'close');
      response.status(413).json({
        error: {
          code: 'REQUEST_BODY_NOT_ALLOWED',
          message: 'Request bodies are unavailable',
          requestId: request.id,
        },
      });
      return;
    }
    next();
  });
  app.get('/health/live', (_request, response) => {
    response.json({ status: 'live' });
  });
  app.get('/health/ready', (_request, response) => {
    const ready = isReady();
    response.status(ready ? 200 : 503).json({ status: ready ? 'ready' : 'unavailable' });
  });
  app.get('/.well-known/jwks.json', (_request, response) => {
    response.json(jwks);
  });

  // There is deliberately no token route and no body parser. Never consume a credential payload here.
  app.use((request, response) => {
    response.status(404).json({
      error: { code: 'NOT_FOUND', message: 'Route not found', requestId: request.id },
    });
  });
  const handleError: ErrorRequestHandler = (_error: unknown, request, response, next) => {
    if (response.headersSent) {
      next(new Error('Issuer response failed'));
      return;
    }
    response.status(500).json({
      error: { code: 'INTERNAL_ERROR', message: 'Internal server error', requestId: request.id },
    });
  };
  app.use(handleError);
  return app;
}
