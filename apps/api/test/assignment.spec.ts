import { createHash, randomUUID } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { createLogger } from '../src/config/logger';
import {
  assignmentCredential,
  generateAssignmentCredential,
  matchesAssignmentCredential,
} from '../src/scans/assignment-credentials';
import { assignmentSeed, type AssignmentMetadata } from '../src/scans/assignment-policy';
import { createScanAssignmentService } from '../src/scans/assignment-service';
import { buildScanScope } from '../src/scans/scan-policy';
import type { ScanAssignmentRepository, ScanRecord } from '../src/scans/scan-repository';

const scanId = randomUUID();
const assignmentId = randomUUID();
const issued = generateAssignmentCredential();
const scan: ScanRecord = {
  ...buildScanScope({ repositoryUrl: 'https://github.com/example/application' }),
  scanId,
  status: 'INITIALIZING',
  createdAt: new Date(),
  updatedAt: new Date(),
};
const assignment: AssignmentMetadata = {
  assignmentId,
  credentialHash: issued.hash,
  workloadId: 'orchestrator',
  status: 'ACTIVE',
  assignedAt: new Date(),
  expiresAt: new Date(Date.now() + 1800_000),
};
const request = { workloadId: 'orchestrator', assignmentCredential: issued.credential };
const denial = { status: 403, code: 'FORBIDDEN', message: 'Operation not permitted' };

function fixtures() {
  const store: ScanAssignmentRepository = {
    establishAssignment: vi.fn(async () => assignment.expiresAt),
    findForAssignment: vi.fn(async () => ({ scan, assignment })),
    revokeAssignment: vi.fn(async () => true),
  };
  return { store, service: createScanAssignmentService(store, 1800) };
}

describe('scan assignment credentials', () => {
  it('uses unique 32-byte credentials and SHA-256 fixed-length digests', () => {
    const credentials = Array.from({ length: 20 }, generateAssignmentCredential);
    expect(new Set(credentials.map(({ credential }) => credential)).size).toBe(20);
    for (const { credential, hash } of credentials) {
      expect(Buffer.from(credential, 'base64url')).toHaveLength(32);
      expect(assignmentCredential.safeParse(credential).success).toBe(true);
      expect(hash).toBe(createHash('sha256').update(credential, 'ascii').digest('hex'));
      expect(matchesAssignmentCredential(credential, hash)).toBe(true);
      expect(matchesAssignmentCredential(credential, issued.hash)).toBe(false);
    }
  });

  it('rejects noncanonical encodings and malformed digests', () => {
    for (const credential of ['A'.repeat(42), 'B'.repeat(43), issued.credential + '=', {}]) {
      expect(matchesAssignmentCredential(credential, issued.hash)).toBe(false);
    }
    for (const hash of [issued.hash + '\n', 'G'.repeat(64), issued.hash.slice(1), {}]) {
      expect(matchesAssignmentCredential(issued.credential, hash)).toBe(false);
    }
  });
});

describe('scan assignment service', () => {
  it('persists only the digest and returns the raw credential through the trusted handoff', async () => {
    const { store, service } = fixtures();
    const handoff = await service.establish(scanId);
    expect(handoff.scanId).toBe(scanId);
    expect(handoff.assignmentExpiresAt).toBe(assignment.expiresAt.toISOString());
    const [storedId, input] = vi.mocked(store.establishAssignment).mock.calls[0];
    expect(storedId).toBe(scanId);
    const { assignmentId, ...seed } = assignmentSeed.parse(input);
    expect(assignmentId).not.toBe(scanId);
    expect(seed).toEqual({
      credentialHash: createHash('sha256')
        .update(handoff.assignmentCredential, 'ascii')
        .digest('hex'),
      lifetimeSeconds: 1800,
    });
    expect(store.establishAssignment).toHaveBeenCalledTimes(1);
  });

  it('returns only verified assignment and authoritative scope fields', async () => {
    const { service } = fixtures();
    expect(await service.verify(scanId, request)).toEqual({
      scanId,
      assignmentId,
      workloadId: 'orchestrator',
      assignmentExpiresAt: assignment.expiresAt.toISOString(),
      status: 'INITIALIZING',
      repository: scan.repository,
      allowedActions: scan.allowedActions,
    });
  });

  it('denies bad requests before reads, including unexpected claims', async () => {
    const { store, service } = fixtures();
    for (const input of [
      { ...request, workloadId: 'api' },
      { ...request, assignmentCredential: { $ne: null } },
      { ...request, assignmentId },
    ]) {
      await expect(service.verify(scanId, input)).rejects.toMatchObject(denial);
    }
    await expect(service.verify({ $ne: null }, request)).rejects.toMatchObject(denial);
    expect(store.findForAssignment).not.toHaveBeenCalled();
  });

  it('denies missing, expired, revoked, cross-scan, terminal or mismatched assignments', async () => {
    const { store, service } = fixtures();
    const other = generateAssignmentCredential();
    await expect(
      service.verify(scanId, { ...request, assignmentCredential: other.credential }),
    ).rejects.toMatchObject(denial);
    for (const record of [
      null,
      { scan },
      { scan, assignment: { ...assignment, expiresAt: new Date(0), assignedAt: new Date(-1) } },
      { scan, assignment: { ...assignment, status: 'REVOKED', revokedAt: new Date() } },
      { scan, assignment: { ...assignment, status: 'EXPIRED' } },
      { scan: { ...scan, scanId: randomUUID() }, assignment },
      { scan: { ...scan, status: 'COMPLETED' }, assignment },
      { scan: { ...scan, status: 'CANCELLING' }, assignment },
    ] satisfies Awaited<ReturnType<ScanAssignmentRepository['findForAssignment']>>[]) {
      vi.mocked(store.findForAssignment).mockResolvedValueOnce(record);
      await expect(service.verify(scanId, request)).rejects.toMatchObject(denial);
    }
  });

  it('redacts assignment secrets from operational log fields', () => {
    const logs: string[] = [];
    const logger = createLogger('info', { write: (line) => logs.push(line) });
    logger.info({
      assignmentCredential: issued.credential,
      credentialHash: issued.hash,
      scan: { assignment: { credentialHash: issued.hash, assignmentId } },
      assignment: { credentialHash: issued.hash, assignmentId },
      request,
    });
    expect(logs.join('')).toContain(assignmentId);
    expect(logs.join('')).not.toContain(issued.credential);
    expect(logs.join('')).not.toContain(issued.hash);
  });
});
