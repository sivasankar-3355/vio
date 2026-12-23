import { GATEWAY_BOOTSTRAP_REVIEW_ROUTE } from '@vio/shared-types';
import express, { type ErrorRequestHandler } from 'express';
import helmet from 'helmet';
import { randomUUID } from 'node:crypto';
import type { Logger } from 'pino';
import { z } from 'zod';
import { createBootstrapAuthenticator, isServiceAccountToken } from './authenticate';
import { reviewServiceAccountToken } from './token-review';

const requestBody = z.strictObject({ gatewayToken: z.custom(isServiceAccountToken) });

export function createGatewayBootstrapReviewApp(
  logger: Logger,
  review = reviewServiceAccountToken,
) {
  const orchestrator = createBootstrapAuthenticator('vio-workload-identity-issuer', review);
  const gateway = createBootstrapAuthenticator('vio-orchestrator', review);
  const app = express();
  app.disable('x-powered-by');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.use(helmet(), (_request, response, next) => {
    const requestId = randomUUID();
    response.set({ 'Cache-Control': 'no-store', 'X-Request-Id': requestId });
    response.once('finish', () =>
      logger.info({ requestId, statusCode: response.statusCode }, 'Gateway bootstrap review'),
    );
    next();
  });
  app.post(
    GATEWAY_BOOTSTRAP_REVIEW_ROUTE,
    async (request, response, next) => {
      if (request.originalUrl !== GATEWAY_BOOTSTRAP_REVIEW_ROUTE) {
        response.sendStatus(404);
        return;
      }
      const headers = request.headersDistinct.authorization ?? [];
      const bearer = headers.length === 1 && /^Bearer ([^\s]+)$/i.exec(headers[0]);
      const caller = await orchestrator(bearer ? bearer[1] : undefined);
      if (caller.outcome === 'unavailable') {
        response.sendStatus(503);
        return;
      }
      if (caller.outcome !== 'authenticated' || caller.workloadId !== 'orchestrator') {
        response.sendStatus(401);
        return;
      }
      if (!request.is('application/json')) {
        response.sendStatus(415);
        return;
      }
      next();
    },
    express.json({ limit: '9kb', inflate: false }),
    async (request, response) => {
      const parsed = requestBody.safeParse(request.body);
      if (!parsed.success) {
        response.sendStatus(400);
        return;
      }
      const sender = await gateway(parsed.data.gatewayToken);
      response.sendStatus(
        sender.outcome === 'authenticated' && sender.workloadId === 'api'
          ? 204
          : sender.outcome === 'unavailable'
            ? 503
            : 403,
      );
    },
  );
  app.use((_request, response) => response.sendStatus(404));
  const safeError: ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    if (
      typeof error === 'object' &&
      error !== null &&
      'status' in error &&
      (error.status === 400 || error.status === 413 || error.status === 415)
    ) {
      response.sendStatus(error.status);
      return;
    }
    response.sendStatus(503);
  };
  app.use(safeError);
  return app;
}
