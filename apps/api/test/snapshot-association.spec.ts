import { randomUUID } from 'node:crypto';
import type { SnapshotReference } from '@vio/shared-types';
import { describe, expect, it } from 'vitest';
import { describeRepositorySnapshot } from '../src/scans/snapshot-association';

const now = new Date('2026-01-01T00:00:00Z');
const checkout = {
  executionId: randomUUID(),
  scanId: randomUUID(),
  action: 'repository-checkout',
  workerType: 'repository-checkout',
  repository: {
    canonicalUrl: 'https://github.com/vio-labs/project',
    owner: 'vio-labs',
    repository: 'project',
  },
} as const;

const artifact = {
  artifactId: randomUUID(),
  scanId: checkout.scanId,
  executionId: checkout.executionId,
  type: 'repository-snapshot',
  status: 'AVAILABLE',
  commitSha: '1'.repeat(40),
  createdAt: now,
};

describe('checkout snapshot association', () => {
  it('preserves the existing scan snapshot reference and the approved repository identity', () => {
    const snapshot = describeRepositorySnapshot(artifact, checkout, now);
    expect(snapshot).not.toBeNull();
    if (!snapshot) throw new Error('Missing snapshot');
    const reference: SnapshotReference = {
      artifactId: snapshot.artifactId,
      commitSha: snapshot.commitSha,
    };
    expect(snapshot).toEqual({
      ...reference,
      scanId: artifact.scanId,
      checkoutExecutionId: artifact.executionId,
      repository: checkout.repository,
      createdAt: now,
    });
    expect(reference).toEqual({ artifactId: artifact.artifactId, commitSha: artifact.commitSha });
  });

  it.each([
    { scanId: 'bad' },
    { scanId: randomUUID() },
    { executionId: { $ne: null } },
    { executionId: randomUUID() },
    { artifactId: 'internal-gridfs-id' },
    { commitSha: 'a'.repeat(39) + '\n' },
    { commitSha: 'abc123' },
    { type: 'scanner-report' },
    { status: 'VALIDATING' },
    { status: 'EXPIRED' },
    { expiresAt: now },
    { repository: { ...checkout.repository, owner: 'unexpected' } },
  ])('rejects an invalid, unrelated or unavailable snapshot candidate %#', (fields) => {
    expect(describeRepositorySnapshot({ ...artifact, ...fields }, checkout, now)).toBeNull();
  });

  it('verifies the canonical repository and requires the approved checkout operation', () => {
    for (const repository of [
      { ...checkout.repository, owner: 'unrelated' },
      { ...checkout.repository, canonicalUrl: checkout.repository.canonicalUrl + '.git' },
      { ...checkout.repository, canonicalUrl: 'https://elsewhere.test/vio-labs/project' },
    ]) {
      expect(describeRepositorySnapshot(artifact, { ...checkout, repository }, now)).toBeNull();
    }
    expect(
      describeRepositorySnapshot(artifact, { ...checkout, workerType: 'sast' }, now),
    ).toBeNull();
    expect(
      describeRepositorySnapshot(artifact, { ...checkout, snapshot: artifact }, now),
    ).toBeNull();
  });
});
