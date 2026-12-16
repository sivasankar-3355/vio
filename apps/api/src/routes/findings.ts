import { Router, type RequestHandler } from 'express';
import { z } from 'zod';
import type { FindingRepository } from '../findings/finding-repository';
import { findingRequestQuery, type FindingQuery } from '../findings/finding-query';
import { validateRequest } from '../middleware/validate-request';
import { scanIdentifier } from '../scans/scan-policy';
import type { createScanService } from '../scans/scan-service';

const request = z.object({ query: findingRequestQuery });
const scanRequest = request.extend({ params: z.strictObject({ scanId: scanIdentifier }) });

type Locals = { validated: { params?: { scanId: string }; query: FindingQuery } };
type ListHandler = RequestHandler<
  { scanId?: string },
  Awaited<ReturnType<FindingRepository['list']>>,
  unknown,
  unknown,
  Locals
>;

export function createFindingRouter(
  scans: Pick<ReturnType<typeof createScanService>, 'details'>,
  findings: FindingRepository,
): Router {
  const router = Router();
  const list: ListHandler = async (_request, response) => {
    const { params, query } = response.locals.validated;
    const scanId = params?.scanId;
    if (scanId !== undefined) await scans.details(scanId);
    const page = await findings.list(query, scanId);
    response.set('Cache-Control', 'no-store').json(page);
  };
  router.get('/findings', validateRequest(request, { rawQuery: true }), list);
  router.get('/scans/:scanId/findings', validateRequest(scanRequest, { rawQuery: true }), list);
  return router;
}
