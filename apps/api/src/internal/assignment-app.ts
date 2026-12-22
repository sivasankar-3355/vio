import express from 'express';
import helmet from 'helmet';
import type { Logger } from 'pino';
import { requestLogger } from '../config/logger';
import { AppError } from '../errors/app-error';
import { handleError, notFound } from '../middleware/errors';
import type { createScanAssignmentService } from '../scans/assignment-service';
import { scanIdentifier } from '../scans/scan-policy';
import {
  assignmentVerificationRoute,
  authorizeAssignmentVerification,
} from './assignment-api-policy';
import { createIssuerBootstrapVerifier } from './issuer-bootstrap';
import { verifiedScanAssignment, verifyScanAssignmentRequest } from './scan-contracts';

const badRequest = new AppError(400, 'VALIDATION_ERROR', 'Invalid request');
const forbidden = new AppError(403, 'FORBIDDEN', 'Operation not permitted');
const unavailable = new AppError(503, 'SERVICE_UNAVAILABLE', 'Service unavailable');

export function createAssignmentApp(
  logger: Logger,
  assignments: Pick<ReturnType<typeof createScanAssignmentService>, 'verify'>,
  authenticate = createIssuerBootstrapVerifier(),
  authorize = authorizeAssignmentVerification,
) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('trust proxy');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.use(requestLogger(logger), helmet(), (_request, response, next) => {
    response.set('Cache-Control', 'no-store');
    next();
  });
  app.post(
    assignmentVerificationRoute,
    async (request, _response, next) => {
      const id = scanIdentifier.safeParse(request.params.scanId);
      if (
        !id.success ||
        request.originalUrl !== assignmentVerificationRoute.replace(':scanId', id.data)
      ) {
        throw badRequest;
      }
      const result = await authenticate(request.headersDistinct.authorization ?? []);
      if (result === 'unavailable') throw unavailable;
      if (result !== 'authenticated')
        throw new AppError(401, 'UNAUTHENTICATED', 'Authentication required');

      const decision = await authorize(id.data);
      if (decision === 'unavailable') throw unavailable;
      if (decision !== 'allowed') throw forbidden;
      if (!request.is('application/json'))
        throw new AppError(415, 'UNSUPPORTED_CONTENT_TYPE', 'Expected application/json');
      next();
    },
    express.json({ limit: '1kb', inflate: false }),
    async (request, response) => {
      const input = verifyScanAssignmentRequest.safeParse(request.body);
      if (!input.success) throw badRequest;
      const scope = verifiedScanAssignment.parse(
        await assignments.verify(request.params.scanId, input.data),
      );
      response.json(scope);
    },
  );
  app.use(notFound, handleError);
  return app;
}
