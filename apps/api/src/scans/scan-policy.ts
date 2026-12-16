import { SCAN_ACTION_IDS, type ScanScope, type ScanStatus } from '@vio/shared-types';
import { z } from 'zod';
import { AppError } from '../errors/app-error';
import { parseGitHubRepositoryUrl } from '../validators/repository-url';

export const scanIdentifier = z.uuidv4().refine((value) => value === value.toLowerCase());

export const scanCreationInput = z.strictObject({ repositoryUrl: z.string() });

export function buildScanScope(input: unknown): ScanScope {
  const request = scanCreationInput.safeParse(input);
  if (!request.success) {
    throw new AppError(400, 'INVALID_SCAN_INPUT', 'Expected only a repository URL');
  }
  const repository = parseGitHubRepositoryUrl(request.data.repositoryUrl);
  if (!repository) {
    throw new AppError(400, 'INVALID_REPOSITORY_URL', 'Invalid GitHub repository URL');
  }
  return { repository, allowedActions: SCAN_ACTION_IDS };
}

const transitions: Record<ScanStatus, readonly ScanStatus[]> = {
  ACCEPTED: ['INITIALIZING', 'FAILED', 'CANCELLED'],
  INITIALIZING: ['RUNNING', 'FAILED', 'CANCELLING'],
  RUNNING: ['COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLING'],
  CANCELLING: ['CANCELLED', 'FAILED'],
  CANCELLED: [],
  COMPLETED: [],
  PARTIALLY_COMPLETED: [],
  FAILED: [],
};

export function canTransition(from: ScanStatus, to: ScanStatus): boolean {
  return transitions[from].includes(to);
}

export function isTerminal(status: ScanStatus): boolean {
  return transitions[status].length === 0;
}
