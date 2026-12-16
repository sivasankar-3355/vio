import type { ScanId, ScanStatus } from '@vio/shared-types';
import type { RequestHandler } from 'express';
import type { z } from 'zod';
import type { ScanHistoryQuery } from '../scans/scan-history';
import type { ScanSummary } from '../scans/scan-repository';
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

interface ScanDetailsResponse extends ScanCreationResponse {
  startedAt?: string;
  completedAt?: string;
  commitSha?: string;
}

interface ScanHistoryResponse {
  data: ScanDetailsResponse[];
  page: number;
  limit: number;
  hasNextPage: boolean;
}

function toDetails(scan: ScanSummary): ScanDetailsResponse {
  return {
    scanId: scan.scanId,
    repositoryUrl: scan.repositoryUrl,
    status: scan.status,
    createdAt: scan.createdAt.toISOString(),
    ...(scan.startedAt && { startedAt: scan.startedAt.toISOString() }),
    ...(scan.completedAt && { completedAt: scan.completedAt.toISOString() }),
    ...(scan.commitSha && { commitSha: scan.commitSha }),
  };
}

export function listScans(scans: ReturnType<typeof createScanService>): RequestHandler<
  Record<string, never>,
  ScanHistoryResponse,
  unknown,
  unknown,
  {
    validated: { query: ScanHistoryQuery };
  }
> {
  return async (_request, response) => {
    const { data, page, limit, hasNextPage } = await scans.list(response.locals.validated.query);
    response.json({ data: data.map(toDetails), page, limit, hasNextPage });
  };
}

export function getScan(scans: ReturnType<typeof createScanService>): RequestHandler<
  { scanId: string },
  ScanDetailsResponse,
  unknown,
  unknown,
  {
    validated: { params: { scanId: ScanId } };
  }
> {
  return async (_request, response) => {
    const scan = await scans.details(response.locals.validated.params.scanId);
    response.json(toDetails(scan));
  };
}

export function cancelScan(
  scans: ReturnType<typeof createScanService>,
): RequestHandler<
  { scanId: string },
  ScanDetailsResponse,
  unknown,
  unknown,
  { validated: { params: { scanId: ScanId } } }
> {
  return async (_request, response) => {
    const { scanId, repository, status, createdAt, startedAt, completedAt, snapshot } =
      await scans.cancel(response.locals.validated.params.scanId);
    response.json(
      toDetails({
        scanId,
        repositoryUrl: repository.canonicalUrl,
        status,
        createdAt,
        startedAt,
        completedAt,
        commitSha: snapshot?.commitSha,
      }),
    );
  };
}
