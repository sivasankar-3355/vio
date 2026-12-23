import { OPERATION_SCOPE_ROUTE } from '@vio/shared-types';
import express from 'express';
import helmet from 'helmet';
import type { Logger } from 'pino';
import { requestLogger } from '../config/logger';
import { AppError } from '../errors/app-error';
import { handleError, notFound } from '../middleware/errors';
import type { createScanAssignmentService } from '../scans/assignment-service';
import { scanIdentifier } from '../scans/scan-policy';
import { authorizeOperationScope } from './assignment-api-policy';
import { createToolGatewayBootstrapVerifier } from './issuer-bootstrap';
import { operationScopeRequest, verifiedScanAssignment } from './scan-contracts';

export function createOperationScopeApp(
  logger: Logger,
  assignments: Pick<ReturnType<typeof createScanAssignmentService>, 'scopeForOperation'>,
  authenticate = createToolGatewayBootstrapVerifier(),
  authorize = authorizeOperationScope,
) {
  const app = express();
  app.disable('x-powered-by');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.use(requestLogger(logger), helmet(), (_request, response, next) => {
    response.set('Cache-Control', 'no-store');
    next();
  });
  app.post(
    OPERATION_SCOPE_ROUTE,
    async (request, _response, next) => {
      const id = scanIdentifier.safeParse(request.params.scanId);
      if (!id.success || request.originalUrl !== OPERATION_SCOPE_ROUTE.replace(':scanId', id.data))
        throw new AppError(400, 'VALIDATION_ERROR', 'Invalid request');

      const auth = await authenticate(request.headersDistinct.authorization ?? []);
      if (auth === 'unavailable')
        throw new AppError(503, 'SERVICE_UNAVAILABLE', 'Service unavailable');
      if (auth !== 'authenticated')
        throw new AppError(401, 'UNAUTHENTICATED', 'Authentication required');

      const decision = await authorize(id.data);
      if (decision === 'unavailable')
        throw new AppError(503, 'SERVICE_UNAVAILABLE', 'Service unavailable');
      if (decision !== 'allowed') throw new AppError(403, 'FORBIDDEN', 'Operation not permitted');
      if (!request.is('application/json'))
        throw new AppError(415, 'UNSUPPORTED_CONTENT_TYPE', 'Expected application/json');
      next();
    },
    express.json({ limit: '1kb', inflate: false }),
    async (request, response) => {
      const input = operationScopeRequest.safeParse(request.body);
      if (!input.success) throw new AppError(400, 'VALIDATION_ERROR', 'Invalid request');
      try {
        const scope = verifiedScanAssignment.parse(
          await assignments.scopeForOperation(request.params.scanId, input.data),
        );
        response.json(scope);
      } catch (error) {
        if (error instanceof AppError && error.status === 403) throw error;
        throw new AppError(503, 'SERVICE_UNAVAILABLE', 'Service unavailable');
      }
    },
  );
  app.use(notFound, handleError);
  return app;
}
