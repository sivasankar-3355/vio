import { Router } from 'express';
import { z } from 'zod';
import { cancelScan, createScan, getScan, listScans } from '../controllers/scans';
import { AppError } from '../errors/app-error';
import { validateRequest } from '../middleware/validate-request';
import { scanHistoryRequestQuery } from '../scans/scan-history';
import { scanCreationInput, scanIdentifier } from '../scans/scan-policy';
import type { createScanService } from '../scans/scan-service';

const scanRequest = z.object({ body: scanCreationInput, query: z.literal('') });
const scanIdRequest = z.object({
  params: z.strictObject({ scanId: scanIdentifier }),
  query: z.literal(''),
});

export function createScanRouter(scans: ReturnType<typeof createScanService>): Router {
  const router = Router();
  router.post(
    '/scans',
    (request, _response, next) => {
      const mediaType = request.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase();
      if (mediaType !== 'application/json') {
        next(new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json'));
        return;
      }
      next();
    },
    validateRequest(scanRequest, { rawQuery: true }),
    createScan(scans),
  );
  router.get(
    '/scans',
    validateRequest(z.object({ query: scanHistoryRequestQuery }), { rawQuery: true }),
    listScans(scans),
  );
  router.get('/scans/:scanId', validateRequest(scanIdRequest, { rawQuery: true }), getScan(scans));
  router.post(
    '/scans/:scanId/cancel',
    (request, _response, next) => {
      const length = request.get('Content-Length');
      // Reject framed payloads even when the JSON parser skips their media type.
      if (
        (length !== undefined && length !== '0') ||
        request.get('Transfer-Encoding') !== undefined
      ) {
        next(new AppError(400, 'VALIDATION_ERROR', 'Invalid request'));
        return;
      }
      next();
    },
    validateRequest(scanIdRequest, { rawQuery: true }),
    cancelScan(scans),
  );
  return router;
}
