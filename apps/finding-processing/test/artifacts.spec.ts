import { randomUUID } from 'node:crypto';
import { ARTIFACT_STATUSES, type ArtifactStatus } from '@vio/shared-types';
import { describe, expect, it } from 'vitest';
import {
  artifactChange,
  artifactDocument,
  artifactInput,
  canTransitionArtifact,
} from '../src/persistence/artifact-schemas';
import { artifactFixtures } from './artifact-fixtures';

const { snapshot, report, archive, json } = artifactFixtures();
const now = new Date();
const uploading = {
  ...snapshot,
  _id: randomUUID(),
  status: 'UPLOADING',
  createdAt: now,
  updatedAt: now,
};
const available = { ...uploading, status: 'AVAILABLE', validated: archive, validatedAt: now };
const finalization = { expected: 'VALIDATING', next: 'AVAILABLE', validated: archive };

describe('artifact records', () => {
  it('accepts checkout and scanner associations and their respective content metadata', () => {
    expect(artifactInput.safeParse(snapshot).success).toBe(true);
    expect(artifactInput.safeParse(report).success).toBe(true);
    expect(artifactDocument.safeParse(uploading).success).toBe(true);
    expect(artifactDocument.safeParse(available).success).toBe(true);
    expect(artifactDocument.safeParse({ ...available, ...report, validated: json }).success).toBe(
      true,
    );
    expect(artifactDocument.safeParse({ ...available, validated: json }).success).toBe(false);
  });

  it.each([
    { scanId: { $ne: null } },
    { executionId: 'missing' },
    { type: 'arbitrary-upload' },
    { workerType: 'sast' },
    { workerType: 'unknown' },
    { storage: {} },
    { status: 'AVAILABLE' },
    { artifactId: randomUUID() },
  ])('rejects invalid or caller-controlled creation fields %#', (fields) => {
    expect(artifactInput.safeParse({ ...snapshot, ...fields }).success).toBe(false);
  });

  it.each([
    { storage: { ...archive.storage, bucket: 'user-bucket' } },
    { storage: { ...archive.storage, database: 'other' } },
    { storage: { ...archive.storage, fileId: 'not-object-id' } },
    { checksum: { algorithm: 'md5', digest: 'f'.repeat(64) } },
    { checksum: { algorithm: 'sha256', digest: 'F'.repeat(64) } },
    { checksum: { algorithm: 'sha256', digest: 'a'.repeat(63) + '\n' } },
    { size: { storedBytes: -1 } },
    { size: { storedBytes: Number.MAX_SAFE_INTEGER + 1 } },
    { size: { storedBytes: 10, expandedBytes: 20, fileCount: 1.5 } },
    { size: { storedBytes: 0, expandedBytes: -1 } },
    { commitSha: 'a'.repeat(39) + '\n' },
    { archiveFormat: 'unknown' },
    { contentType: 'text/html' },
  ])('rejects invalid verified metadata %#', (fields) => {
    expect(
      artifactChange.safeParse({ ...finalization, validated: { ...archive, ...fields } }).success,
    ).toBe(false);
  });

  it('requires verified integrity, type, timestamps and state to agree', () => {
    expect(artifactChange.safeParse({ expected: 'VALIDATING', next: 'AVAILABLE' }).success).toBe(
      false,
    );
    expect(artifactDocument.safeParse({ ...available, validated: undefined }).success).toBe(false);
    expect(artifactDocument.safeParse({ ...available, validatedAt: undefined }).success).toBe(
      false,
    );
    expect(artifactDocument.safeParse({ ...available, expiresAt: now }).success).toBe(false);
    expect(artifactDocument.safeParse({ ...uploading, status: 'AVAILABLE' }).success).toBe(false);
    expect(
      artifactDocument.safeParse({ ...uploading, status: 'DELETED', deletedAt: now }).success,
    ).toBe(false);
    expect(artifactDocument.safeParse({ ...uploading, status: 'REJECTED' }).success).toBe(false);
  });

  it.each([
    ['UPLOADING', ['VALIDATING', 'REJECTED']],
    ['VALIDATING', ['AVAILABLE', 'REJECTED']],
    ['AVAILABLE', ['EXPIRED']],
    ['REJECTED', ['DELETED']],
    ['EXPIRED', ['DELETED']],
    ['DELETED', []],
  ] satisfies [ArtifactStatus, ArtifactStatus[]][])(
    'enforces transitions from %s',
    (from, allowed) => {
      expect(ARTIFACT_STATUSES.filter((to) => canTransitionArtifact(from, to))).toEqual(allowed);
    },
  );

  it('requires a trusted cleanup confirmation and prevents lifecycle writes from editing immutable fields', () => {
    const deletion = { expected: 'REJECTED', next: 'DELETED' };
    expect(artifactChange.safeParse(deletion).success).toBe(false);
    expect(artifactChange.safeParse({ ...deletion, binaryCleanupConfirmed: true }).success).toBe(
      true,
    );
    expect(
      artifactChange.safeParse({ ...deletion, binaryCleanupConfirmed: true, scanId: randomUUID() })
        .success,
    ).toBe(false);
    expect(artifactChange.safeParse({ ...finalization, expected: 'AVAILABLE' }).success).toBe(
      false,
    );
    expect(
      artifactChange.safeParse({ expected: 'AVAILABLE', next: 'EXPIRED', validated: archive })
        .success,
    ).toBe(false);
    expect(
      artifactChange.safeParse({
        expected: 'UPLOADING',
        next: 'REJECTED',
        failureCode: 'raw error text',
      }).success,
    ).toBe(false);
  });
});
