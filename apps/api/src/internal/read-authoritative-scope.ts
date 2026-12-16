import type { AuthoritativeScanScopeResponse } from '@vio/shared-types';
import { AppError } from '../errors/app-error';
import { scanIdentifier } from '../scans/scan-policy';
import type { ScanRepository } from '../scans/scan-repository';
import { authoritativeScanScopeResponse } from './scan-contracts';

/** Internal projection only. A future transport must independently authorize disclosure. */
export async function readAuthoritativeScope(
  scans: Pick<ScanRepository, 'findById'>,
  input: unknown,
): Promise<AuthoritativeScanScopeResponse> {
  const id = scanIdentifier.safeParse(input);
  if (!id.success) throw new AppError(400, 'INVALID_SCAN_ID', 'Invalid scan identifier');

  const { scanId, repository, allowedActions, status, snapshot } = await scans.findById(id.data);
  const result = authoritativeScanScopeResponse.safeParse({
    scanId,
    repository,
    allowedActions,
    status,
    ...(snapshot !== undefined && { snapshot }),
  });
  if (!result.success || result.data.scanId !== id.data) {
    throw new AppError(503, 'SCAN_STORAGE_ERROR', 'Scan storage unavailable');
  }
  return result.data;
}
