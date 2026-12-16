import { INTERNAL_API_ERRORS, SCAN_ACTION_IDS } from '@vio/shared-types';
import { describe, expect, it, vi } from 'vitest';
import { readAuthoritativeScope } from '../src/internal/read-authoritative-scope';
import {
  authoritativeScanScopeResponse,
  internalApiErrorResponse,
  scanInitiationRequest,
  scanTransitionRequest,
  scanTransitionResponse,
  snapshotBindingRequest,
  snapshotBindingResponse,
} from '../src/internal/scan-contracts';
import { canTransition } from '../src/scans/scan-policy';
import type { ScanRecord, ScanRepository } from '../src/scans/scan-repository';

const scanId = '79db5800-f0e2-4e01-aed6-01e6b1ca1434';
const checkoutExecutionId = '4f965ed1-f453-4954-8130-ec45cc0da41c';
const snapshot = { commitSha: 'a'.repeat(40), artifactId: '26a41ba8-dc6e-4e21-a243-d0f28c96193e' };
const repository = {
  canonicalUrl: 'https://github.com/example/project',
  owner: 'example',
  repository: 'project',
};
const scope = {
  scanId,
  repository,
  allowedActions: SCAN_ACTION_IDS,
  status: 'INITIALIZING' as const,
};
const change = { expected: 'INITIALIZING', next: 'RUNNING' };
const binding = { ...snapshot, checkoutExecutionId };
const error = {
  code: 'FORBIDDEN',
  message: INTERNAL_API_ERRORS.FORBIDDEN,
  requestId: scanId,
};

describe('internal scan DTOs', () => {
  it('accepts the existing scope, state, commit and association representations', () => {
    expect(authoritativeScanScopeResponse.parse(scope)).toEqual(scope);
    expect(authoritativeScanScopeResponse.parse({ ...scope, snapshot })).toEqual({
      ...scope,
      snapshot,
    });
    expect(scanTransitionRequest.parse(change)).toEqual(change);
    expect(scanTransitionResponse.parse({ scanId, status: 'RUNNING' })).toEqual({
      scanId,
      status: 'RUNNING',
    });
    expect(snapshotBindingRequest.parse(binding)).toEqual(binding);
    expect(snapshotBindingResponse.parse({ scanId, snapshot })).toEqual({ scanId, snapshot });
    expect(scanInitiationRequest.parse({ scanId })).toEqual({ scanId });
    expect(internalApiErrorResponse.parse({ error })).toEqual({ error });
  });

  it('distinguishes payload validation from lifecycle policy', () => {
    const invalid = scanTransitionRequest.parse({ expected: 'COMPLETED', next: 'RUNNING' });
    expect(canTransition(invalid.expected, invalid.next)).toBe(false);
    const valid = scanTransitionRequest.parse(change);
    expect(canTransition(valid.expected, valid.next)).toBe(true);
  });

  it.each([
    ['unknown state', { ...change, next: 'PENDING' }],
    ['operator', { ...change, $set: { status: 'COMPLETED' } }],
    ['repository', { ...change, repository }],
    ['scope', { ...change, scope }],
    ['target', { ...change, scanId }],
    ['time', { ...change, completedAt: '2000-01-01T00:00:00Z' }],
  ])('rejects transition input with %s', (_label, value) => {
    expect(scanTransitionRequest.safeParse(value).success).toBe(false);
  });

  it.each([
    { ...scope, _id: scanId },
    { ...scope, status: 'PENDING' },
    { ...scope, allowedActions: ['repository-checkout', '*'] },
    { ...scope, allowedActions: SCAN_ACTION_IDS.slice(1) },
    { ...scope, repository: { ...repository, owner: 'unrelated' } },
    { ...scope, repository: { ...repository, canonicalUrl: repository.canonicalUrl + '.git' } },
    { ...scope, snapshot: { ...snapshot, storageId: 'private' } },
    { ...scope, snapshot: { ...snapshot, artifactId: 'unsafe reference' } },
  ])('rejects malformed or overshared scope responses', (value) => {
    expect(authoritativeScanScopeResponse.safeParse(value).success).toBe(false);
  });

  it.each([
    { ...binding, checkoutExecutionId: 'unknown' },
    { ...binding, checkoutExecutionId: { $ne: null } },
    { ...binding, commitSha: 'A'.repeat(40) },
    { ...binding, commitSha: 'a'.repeat(39) + '\n' },
    { ...binding, artifactId: 'opaque-but-not-an-artifact-uuid' },
    { ...binding, validated: true },
    { ...binding, repository },
    { ...binding, scanId },
  ])('rejects malformed or overspecified binding requests', (value) => {
    expect(snapshotBindingRequest.safeParse(value).success).toBe(false);
  });

  it.each(['invalid', scanId.toUpperCase(), { $ne: null }, [scanId]])(
    'rejects invalid scan identifiers in initiation and response DTOs',
    (value) => {
      expect(scanInitiationRequest.safeParse({ scanId: value }).success).toBe(false);
      expect(scanTransitionResponse.safeParse({ scanId: value, status: 'RUNNING' }).success).toBe(
        false,
      );
      expect(snapshotBindingResponse.safeParse({ scanId: value, snapshot }).success).toBe(false);
    },
  );

  it('keeps initiation limited to the scan identifier', () => {
    expect(
      scanInitiationRequest.safeParse({ scanId, repository, allowedActions: ['*'] }).success,
    ).toBe(false);
    expect(
      scanInitiationRequest.safeParse({ scanId, credential: 'untrusted-credential' }).success,
    ).toBe(false);
  });

  it('rejects arbitrary or mismatched error details and extra fields', () => {
    expect(
      internalApiErrorResponse.safeParse({ error: { ...error, message: 'raw provider failure' } })
        .success,
    ).toBe(false);
    expect(
      internalApiErrorResponse.safeParse({ error: { ...error, code: 'SERVICE_UNAVAILABLE' } })
        .success,
    ).toBe(false);
    expect(
      internalApiErrorResponse.safeParse({ error: { ...error, stack: 'private' } }).success,
    ).toBe(false);
    expect(
      internalApiErrorResponse.safeParse({ error: { ...error, requestId: 'wrong-id' } }).success,
    ).toBe(false);
  });
});

describe('internal scope projection', () => {
  const record: ScanRecord = {
    ...scope,
    snapshot,
    createdAt: new Date(0),
    updatedAt: new Date(0),
  };

  it('reads exactly one scan and returns only the authorization context', async () => {
    const findById = vi.fn<ScanRepository['findById']>().mockResolvedValue(record);
    await expect(readAuthoritativeScope({ findById }, scanId)).resolves.toEqual({
      ...scope,
      snapshot,
    });
    expect(findById).toHaveBeenCalledExactlyOnceWith(scanId);
  });

  it('rejects invalid IDs before a database call', async () => {
    const findById = vi.fn<ScanRepository['findById']>();
    await expect(readAuthoritativeScope({ findById }, { $ne: null })).rejects.toMatchObject({
      code: 'INVALID_SCAN_ID',
    });
    expect(findById).not.toHaveBeenCalled();
  });

  it('fails safely if the persisted projection has the wrong association or invalid scope', async () => {
    const findById = vi.fn<ScanRepository['findById']>();
    findById.mockResolvedValueOnce({ ...record, scanId: checkoutExecutionId });
    findById.mockResolvedValueOnce({ ...record, allowedActions: [] });
    for (let index = 0; index < 2; index += 1) {
      await expect(readAuthoritativeScope({ findById }, scanId)).rejects.toMatchObject({
        status: 503,
        code: 'SCAN_STORAGE_ERROR',
      });
    }
  });
});
