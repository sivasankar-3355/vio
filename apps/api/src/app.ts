import cors from 'cors';
import express, { type Express, type Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import helmet from 'helmet';
import type { Logger } from 'pino';
import type { ApiConfig } from './config/env';
import { requestLogger } from './config/logger';
import { AppError } from './errors/app-error';
import { handleError, notFound } from './middleware/errors';
import { createHealthRouter } from './routes/health';

interface AppOptions {
  config: ApiConfig;
  logger: Logger;
  isReady: () => boolean | Promise<boolean>;
  apiRouter?: Router;
}

export function createApp({
  config,
  logger,
  isReady,
  apiRouter = express.Router(),
}: AppOptions): Express {
  const app = express();
  app.set('env', config.NODE_ENV);
  app.disable('x-powered-by');
  app.disable('trust proxy');

  const allowedOrigins = new Set(config.CORS_ALLOWED_ORIGINS);
  app.use(requestLogger(logger));
  app.use(helmet());
  app.use(
    cors({
      origin: (origin, callback) =>
        callback(null, origin !== undefined && allowedOrigins.has(origin)),
      exposedHeaders: ['X-Request-Id'],
    }),
  );
  app.use(createHealthRouter(isReady));

  app.use(
    rateLimit({
      windowMs: config.RATE_LIMIT_WINDOW_MS,
      limit: config.RATE_LIMIT_MAX_REQUESTS,
      standardHeaders: 'draft-8',
      legacyHeaders: false,
      handler: (_request, _response, next) => {
        next(new AppError(429, 'RATE_LIMIT_EXCEEDED', 'Too many requests'));
      },
    }),
  );
  app.use(express.json({ limit: config.REQUEST_BODY_LIMIT, inflate: false }));
  app.use('/api/v1', apiRouter);
  app.use(notFound);
  app.use(handleError);

  return app;
}
