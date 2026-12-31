import { WORKER_ISSUANCE_ROUTE } from '@vio/shared-types';
import express from 'express';
import { z } from 'zod';
import type { createScannerIssuer } from './issue-scanner';

/** Private acceptance listener. Startup never mounts it. */
export function createScannerIssuerApp(issue: ReturnType<typeof createScannerIssuer>) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('trust proxy');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.post(
    WORKER_ISSUANCE_ROUTE,
    express.json({ limit: '1kb', inflate: false }),
    async (request, response) => {
      response.set('Cache-Control', 'no-store');
      if (request.originalUrl !== WORKER_ISSUANCE_ROUTE) return void response.sendStatus(404);
      if (!request.is('application/json')) return void response.sendStatus(415);
      const values = request.headersDistinct.authorization ?? [];
      const token = values.length === 1 ? /^Bearer ([^\s]+)$/.exec(values[0])?.[1] : undefined;
      const credential = await issue(token, request.body);
      if (!credential) return void response.sendStatus(403);
      response.json({ credential });
    },
  );
  const safeError: express.ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    const parsed = z
      .object({ status: z.union([z.literal(400), z.literal(413), z.literal(415)]) })
      .safeParse(error);
    response.sendStatus(parsed.success ? parsed.data.status : 503);
  };
  app.use(safeError);
  app.use((_request, response) => response.sendStatus(404));
  return app;
}
