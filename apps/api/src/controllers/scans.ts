import type { ScanId, ScanStatus } from '@vio/shared-types';
import type { RequestHandler } from 'express';
import type { z } from 'zod';
import type { scanCreationInput } from '../scans/scan-policy';
import type { createScanService } from '../scans/scan-service';

interface ScanCreationResponse {
  scanId: ScanId;
  repositoryUrl: string;
  status: ScanStatus;
  createdAt: string;
}

type ScanCreationHandler = RequestHandler<
  Record<string, never>,
  ScanCreationResponse,
  unknown,
  unknown,
  { validated: { body: z.output<typeof scanCreationInput> } }
>;

export function createScan(scans: ReturnType<typeof createScanService>): ScanCreationHandler {
  return async (_request, response) => {
    const scan = await scans.create(response.locals.validated.body);
    const body: ScanCreationResponse = {
      scanId: scan.scanId,
      repositoryUrl: scan.repository.canonicalUrl,
      status: scan.status,
      createdAt: scan.createdAt.toISOString(),
    };
    response.status(201).json(body);
  };
}
