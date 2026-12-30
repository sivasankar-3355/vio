import { WORKER_PEER_REVIEW_ROUTE } from '@vio/shared-types';
import express from 'express';
import { z } from 'zod';
import { authorizeWorkerPeerReview } from './assignment-api-policy';
import { createDispatcherBootstrapVerifier, reviewExecutionReader } from './issuer-bootstrap';

const body = z.strictObject({
  token: z
    .string()
    .max(8192)
    .regex(/^[\w-]+\.[\w-]+\.[\w-]+$/),
});

/** Separate private callback for the Dispatcher. Current public and private apps remain isolated. */
export function createWorkerPeerReviewApp(
  authenticate = createDispatcherBootstrapVerifier(),
  authorize = authorizeWorkerPeerReview,
  review = reviewExecutionReader,
) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('trust proxy');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.post(
    WORKER_PEER_REVIEW_ROUTE,
    async (request, response, next) => {
      response.set('Cache-Control', 'no-store');
      if (request.originalUrl !== WORKER_PEER_REVIEW_ROUTE) return void response.sendStatus(404);
      const identity = await authenticate(request.headersDistinct.authorization ?? []);
      if (identity !== 'authenticated')
        return void response.sendStatus(identity === 'unavailable' ? 503 : 403);
      const allowed = await authorize();
      if (allowed !== 'allowed')
        return void response.sendStatus(allowed === 'unavailable' ? 503 : 403);
      if (!request.is('application/json')) return void response.sendStatus(415);
      next();
    },
    express.json({ limit: '9kb', inflate: false }),
    async (request, response) => {
      const parsed = body.safeParse(request.body);
      if (!parsed.success) return void response.sendStatus(400);
      const peer = await review(parsed.data.token);
      if (!peer) return void response.sendStatus(403);
      response.json({ peer });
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
