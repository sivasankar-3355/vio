import { isProtectedScanner } from '@vio/shared-types';
import { mongo, type Connection } from 'mongoose';
import { createArtifactRepository } from './artifact-repository';
import { ScannerIntakeError } from './scanner-intake';

const retentionMs = 30 * 60 * 1000;

/** Control-plane fixture operations. No automatic retries or cleanup are enabled on startup. */
export function createResultRecovery(
  connection: Pick<Connection, 'db'>,
  publish: (id: string) => Promise<void>,
) {
  const db = connection.db;
  if (!db) throw new ScannerIntakeError('unavailable');
  const repo = createArtifactRepository(connection);
  const writeConcern = { w: 'majority', journal: true } as const;
  const files = db.collection('artifacts.files', { writeConcern });
  const chunks = db.collection('artifacts.chunks', { writeConcern });

  async function removeBytes(artifactId: string, file: string) {
    const fileId = new mongo.ObjectId(file);
    const match = { _id: fileId, 'metadata.artifactId': artifactId };
    const deleted = await files.deleteOne(match, { timeoutMS: 5000 });
    if (!deleted.deletedCount && (await files.findOne({ _id: fileId }, { timeoutMS: 5000 })))
      throw new ScannerIntakeError('conflict');
    await chunks.deleteMany({ files_id: fileId }, { timeoutMS: 5000 });
  }

  return {
    async cleanSnapshot(
      scanId: string,
      artifactId: string,
      release: (scanId: string, artifactId: string) => Promise<boolean>,
    ) {
      const snapshot = await repo.findById(scanId, artifactId);
      if (
        !snapshot ||
        snapshot.type !== 'repository-snapshot' ||
        snapshot.validated?.type !== 'repository-snapshot' ||
        !snapshot.expiresAt ||
        Date.now() - +snapshot.expiresAt < retentionMs
      )
        return false;
      if (snapshot.status === 'DELETED') return true;
      if (
        (snapshot.status !== 'AVAILABLE' && snapshot.status !== 'EXPIRED') ||
        (await release(scanId, artifactId)) !== true
      )
        return false;
      if (snapshot.status === 'AVAILABLE')
        await repo.transition(scanId, artifactId, { expected: 'AVAILABLE', next: 'EXPIRED' });
      await removeBytes(artifactId, snapshot.validated.storage.fileId);
      await repo.transition(scanId, artifactId, {
        expected: 'EXPIRED',
        next: 'DELETED',
        binaryCleanupConfirmed: true,
      });
      return true;
    },

    async republish(scanId: string, artifactId: string) {
      const artifact = await repo.findById(scanId, artifactId);
      if (
        artifact?.type !== 'scanner-report' ||
        artifact.status !== 'AVAILABLE' ||
        !artifact.receipt ||
        artifact.summary ||
        !artifact.expiresAt ||
        +artifact.expiresAt <= Date.now()
      )
        return false;
      await publish(artifactId);
      return true;
    },

    async clean(scanId: string, artifactId: string, mayDiscardIncomplete?: () => Promise<boolean>) {
      let artifact = await repo.findById(scanId, artifactId);
      if (
        !artifact ||
        artifact.type !== 'scanner-report' ||
        !isProtectedScanner(artifact.workerType)
      )
        return false;
      if (artifact.status === 'DELETED') return true;

      if (artifact.status === 'UPLOADING' || artifact.status === 'VALIDATING') {
        // The grace period exceeds upload, authority lookup and processing deadlines.
        if (Date.now() - +artifact.updatedAt < retentionMs || !artifact.stagedFileId) return false;
        artifact = await repo.transition(scanId, artifactId, {
          expected: artifact.status,
          next: 'REJECTED',
          failureCode: 'UPLOAD_INTERRUPTED',
        });
      }
      if (artifact.status === 'AVAILABLE') {
        if (
          !artifact.expiresAt ||
          +artifact.expiresAt > Date.now() ||
          (!artifact.summary && (await mayDiscardIncomplete?.()) !== true)
        )
          return false;
        artifact = await repo.transition(scanId, artifactId, {
          expected: 'AVAILABLE',
          next: 'EXPIRED',
        });
      }
      if (artifact.status !== 'EXPIRED' && artifact.status !== 'REJECTED') return false;
      const file = artifact.validated?.storage.fileId ?? artifact.stagedFileId;
      if (!file) return false;
      await removeBytes(artifactId, file);
      await repo.transition(scanId, artifactId, {
        expected: artifact.status,
        next: 'DELETED',
        binaryCleanupConfirmed: true,
      });
      return true;
    },
  };
}
