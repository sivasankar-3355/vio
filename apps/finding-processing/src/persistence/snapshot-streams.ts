import { type Readable, type Writable } from 'node:stream';
import { finished, pipeline } from 'node:stream/promises';
import {
  inspectSnapshotArchive,
  snapshotIntegrity,
  snapshotLimits,
  SnapshotArchiveError,
} from '@vio/repository-utils';
import {
  WORKER_SERVICE_ACCOUNTS,
  type ActiveWorkerExecution,
  type WorkerExecutionBinding,
} from '@vio/shared-types';
import { mongo, type Connection } from 'mongoose';
import { z } from 'zod';
import { matchesCurrentWorker, matchesWorkerSnapshot } from '../worker-snapshot-access';
import { createArtifactRepository } from './artifact-repository';
import { uuid } from './schemas';

const uploadManifest = z.strictObject({
  commitSha: z
    .string()
    .length(40)
    .regex(/^[0-9a-f]+$/),
  digest: z
    .string()
    .length(64)
    .regex(/^[0-9a-f]+$/),
  storedBytes: z.int().positive().max(snapshotLimits.storedBytes),
});
const chunkBytes = 64 * 1024;
const retentionMs = 30 * 60 * 1000;

class SnapshotAccessError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

function deny(): never {
  throw new SnapshotAccessError('SNAPSHOT_ACCESS_DENIED');
}

/** Unmounted. The caller must authenticate the credential for this receiving service first.
 * Lookup is independently wired by trusted code, never constructed from the upload body. */
export function createSnapshotStreams(
  connection: Pick<Connection, 'db'>,
  readActiveExecution: (executionId: string) => Promise<ActiveWorkerExecution | null>,
) {
  const db = connection.db;
  if (!db) throw new SnapshotAccessError('SNAPSHOT_STORAGE_UNAVAILABLE');
  const repository = createArtifactRepository(connection);
  const bucket = new mongo.GridFSBucket(db, {
    bucketName: 'artifacts',
    chunkSizeBytes: chunkBytes,
    writeConcern: { w: 'majority', journal: true },
    timeoutMS: snapshotLimits.timeoutMs,
  });
  const files = db.collection('artifacts.files', {
    writeConcern: { w: 'majority', journal: true },
  });
  const chunks = db.collection('artifacts.chunks', {
    writeConcern: { w: 'majority', journal: true },
  });

  async function requireCheckout(worker: WorkerExecutionBinding) {
    if (!uuid.safeParse(worker.executionId).success || !uuid.safeParse(worker.scanId).success)
      deny();
    const active = await readActiveExecution(worker.executionId);
    if (
      !matchesCurrentWorker(worker, active) ||
      active.action !== 'repository-checkout' ||
      active.serviceAccount !== WORKER_SERVICE_ACCOUNTS['repository-checkout'] ||
      active.snapshot !== undefined
    )
      deny();
  }

  async function requireDownload(worker: WorkerExecutionBinding, artifactId: string) {
    if (
      !uuid.safeParse(worker.scanId).success ||
      !uuid.safeParse(worker.executionId).success ||
      !uuid.safeParse(artifactId).success
    )
      deny();
    const active = await readActiveExecution(worker.executionId);
    if (
      !matchesCurrentWorker(worker, active) ||
      active.snapshot?.artifactId !== artifactId ||
      active.serviceAccount !== WORKER_SERVICE_ACCOUNTS[active.action]
    )
      deny();

    const artifact = await repository.findById(worker.scanId, artifactId);
    if (
      artifact?.status !== 'AVAILABLE' ||
      !artifact.expiresAt ||
      +artifact.expiresAt <= Date.now() ||
      artifact.validated?.type !== 'repository-snapshot' ||
      !matchesWorkerSnapshot(worker, active, {
        scanId: artifact.scanId,
        artifactId,
        commitSha: artifact.validated.commitSha,
        type: artifact.validated.type,
        status: artifact.status,
      })
    )
      deny();
    return { active, artifact: { expiresAt: artifact.expiresAt, validated: artifact.validated } };
  }

  return {
    async upload(worker: WorkerExecutionBinding, input: unknown, source: Readable) {
      const manifest = uploadManifest.safeParse(input);
      if (!manifest.success) deny();
      await requireCheckout(worker);
      const { commitSha, digest, storedBytes } = manifest.data;
      const { scanId, executionId } = worker;
      const artifactId = executionId;
      if (!(await repository.reserveCheckoutSnapshot(scanId, executionId))) {
        const existing = await repository.findById(scanId, artifactId);
        if (
          existing?.executionId === executionId &&
          existing.status === 'AVAILABLE' &&
          existing.expiresAt &&
          +existing.expiresAt > Date.now() &&
          existing.validated?.type === 'repository-snapshot' &&
          existing.validated.commitSha === commitSha &&
          existing.validated.checksum.digest === digest &&
          existing.validated.size.storedBytes === storedBytes
        ) {
          await requireCheckout(worker);
          return { artifactId, commitSha };
        }
        throw new SnapshotAccessError('SNAPSHOT_UPLOAD_CONFLICT');
      }

      const fileId = new mongo.ObjectId();
      let stage: 'UPLOADING' | 'VALIDATING' = 'UPLOADING';
      let publishing = false;
      try {
        const upload = bucket.openUploadStreamWithId(fileId, artifactId, {
          metadata: { artifactId },
        });
        const settled = finished(upload, { cleanup: true });
        // Hold one Mongo write at a time and wait for it on interruption before cleaning up.
        void settled.catch(() => undefined);
        const interrupted = new AbortController();
        const signal = AbortSignal.any([
          interrupted.signal,
          AbortSignal.timeout(snapshotLimits.timeoutMs),
        ]);
        let pendingWrite: Promise<void> | undefined;
        try {
          const integrity = snapshotIntegrity(digest, storedBytes);
          await pipeline(
            source,
            integrity.stream,
            async (content: AsyncIterable<Buffer>) => {
              for await (const buffer of content) {
                for (let offset = 0; offset < buffer.length; offset += chunkBytes) {
                  signal.throwIfAborted();
                  pendingWrite = new Promise<void>((resolve, reject) => {
                    upload.write(buffer.subarray(offset, offset + chunkBytes), (error) =>
                      error ? reject(error) : resolve(),
                    );
                  });
                  await pendingWrite;
                }
              }
            },
            { signal },
          );
          upload.end();
          await settled;
        } finally {
          interrupted.abort();
          await pendingWrite?.catch(() => undefined);
          upload.destroy();
          await settled.catch(() => undefined);
        }
        await repository.transition(scanId, artifactId, { expected: stage, next: 'VALIDATING' });
        stage = 'VALIDATING';
        const size = await inspectSnapshotArchive(bucket.openDownloadStream(fileId), manifest.data);
        await requireCheckout(worker);
        publishing = true;
        await repository.transition(scanId, artifactId, {
          expected: stage,
          next: 'AVAILABLE',
          expiresAt: new Date(Date.now() + retentionMs),
          validated: {
            type: 'repository-snapshot',
            storage: { bucket: 'artifacts', fileId: fileId.toHexString() },
            checksum: { algorithm: 'sha256', digest },
            commitSha,
            contentType: 'application/gzip',
            archiveFormat: 'tar.gz',
            size: {
              storedBytes: size.storedBytes,
              expandedBytes: size.expandedBytes,
              fileCount: size.fileCount,
            },
          },
        });
        return { artifactId, commitSha };
      } catch (error) {
        // A failed acknowledgement is ambiguous. Never remove bytes a committed AVAILABLE row
        // might reference. A controlled reconciliation step must resolve this case.
        if (publishing) throw new SnapshotAccessError('SNAPSHOT_PUBLICATION_UNCONFIRMED');
        const failureCode =
          error instanceof SnapshotArchiveError ? error.code : 'UPLOAD_INTERRUPTED';
        try {
          await files.deleteOne({ _id: fileId }, { timeoutMS: 5000 });
          await chunks.deleteMany({ files_id: fileId }, { timeoutMS: 5000 });
          await repository.transition(scanId, artifactId, {
            expected: stage,
            next: 'REJECTED',
            failureCode,
          });
          await repository.transition(scanId, artifactId, {
            expected: 'REJECTED',
            next: 'DELETED',
            binaryCleanupConfirmed: true,
          });
        } catch {
          throw new SnapshotAccessError('SNAPSHOT_CLEANUP_UNCONFIRMED');
        }
        throw new SnapshotAccessError(failureCode);
      }
    },

    async readBindingArtifact(worker: WorkerExecutionBinding) {
      await requireCheckout(worker);
      const artifact = await repository.findById(worker.scanId, worker.executionId);
      if (
        artifact?.status !== 'AVAILABLE' ||
        artifact.executionId !== worker.executionId ||
        artifact.validated?.type !== 'repository-snapshot' ||
        !artifact.expiresAt ||
        +artifact.expiresAt <= Date.now()
      )
        deny();
      return {
        scanId: artifact.scanId,
        executionId: artifact.executionId,
        artifactId: artifact.artifactId,
        type: artifact.validated.type,
        status: artifact.status,
        commitSha: artifact.validated.commitSha,
        createdAt: artifact.createdAt,
        expiresAt: artifact.expiresAt,
      };
    },

    async describeForWorker(worker: WorkerExecutionBinding, artifactId: string) {
      const { artifact } = await requireDownload(worker, artifactId);
      return {
        digest: artifact.validated.checksum.digest,
        storedBytes: artifact.validated.size.storedBytes,
        commitSha: artifact.validated.commitSha,
      };
    },

    async download(worker: WorkerExecutionBinding, artifactId: string, destination: Writable) {
      const { artifact, active } = await requireDownload(worker, artifactId);
      const cutoff = Math.min(+artifact.expiresAt, Date.parse(active.expiresAt)) - Date.now();
      if (cutoff <= 0) deny();
      const { checksum, storage, size } = artifact.validated;
      const integrity = snapshotIntegrity(checksum.digest, size.storedBytes);
      await pipeline(
        bucket.openDownloadStream(new mongo.ObjectId(storage.fileId)),
        integrity.stream,
        destination,
        { signal: AbortSignal.timeout(Math.min(cutoff, snapshotLimits.timeoutMs)) },
      );
      const { digest, storedBytes } = integrity.result();
      return { digest, storedBytes, commitSha: artifact.validated.commitSha };
    },
  };
}
