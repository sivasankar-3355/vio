import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { SAST_MAX_REPORT_BYTES, SCA_REPORT_LIMIT, sastReport, scaReport } from '@vio/scanner-sdk';
import type { ProtectedScanner, ScannerWorkerAuthority } from '@vio/shared-types';
import { mongo, type Connection } from 'mongoose';
import { createArtifactRepository } from './artifact-repository';

export class ScannerIntakeError extends Error {
  constructor(readonly code: 'invalid' | 'denied' | 'conflict' | 'unavailable') {
    super('Scanner result rejected');
  }
}

export function scannerReportId(executionId: string, attempt: number, scanner: ProtectedScanner) {
  const bytes = createHash('sha256')
    .update(`vio:${scanner}-report:1:${executionId}:${attempt}`, 'ascii')
    .digest();
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  const hex = bytes.subarray(0, 16).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function createScannerIntake(
  connection: Pick<Connection, 'db'>,
  current: (expected: ScannerWorkerAuthority) => Promise<boolean>,
  publish: (artifactId: string) => Promise<void>,
) {
  if (!connection.db) throw new ScannerIntakeError('unavailable');
  const db = connection.db;
  const repo = createArtifactRepository(connection);
  const writeConcern = { w: 'majority', journal: true } as const;
  const bucket = new mongo.GridFSBucket(db, {
    bucketName: 'artifacts',
    chunkSizeBytes: 65536,
    writeConcern,
    timeoutMS: 5000,
  });
  const files = db.collection('artifacts.files', { writeConcern });
  const chunks = db.collection('artifacts.chunks', { writeConcern });

  async function requireCurrent(worker: ScannerWorkerAuthority) {
    if (Date.parse(worker.expiresAt) <= Date.now() || (await current(worker)) !== true)
      throw new ScannerIntakeError('denied');
  }

  return async (worker: ScannerWorkerAuthority, value: unknown) => {
    const parsed = (worker.action === 'sast' ? sastReport : scaReport).safeParse(value);
    if (!parsed.success) throw new ScannerIntakeError('invalid');
    const report = parsed.data;
    if (
      report.scanId !== worker.scanId ||
      report.executionId !== worker.executionId ||
      report.attempt !== worker.attempt ||
      report.artifactId !== worker.snapshot.artifactId ||
      report.commitSha !== worker.snapshot.commitSha
    )
      throw new ScannerIntakeError('denied');
    const bytes = Buffer.from(JSON.stringify(report));
    if (bytes.length > (worker.action === 'sast' ? SAST_MAX_REPORT_BYTES : SCA_REPORT_LIMIT))
      throw new ScannerIntakeError('invalid');

    await requireCurrent(worker);
    const id = scannerReportId(worker.executionId, worker.attempt, worker.action);
    const digest = createHash('sha256').update(bytes).digest('hex');
    const fileId = new mongo.ObjectId();
    if (
      !(await repo.reserveScannerReport(
        report.scanId,
        report.executionId,
        id,
        worker.action,
        fileId.toHexString(),
      ))
    ) {
      const existing = await repo.findById(report.scanId, id);
      if (
        existing?.status !== 'AVAILABLE' ||
        existing.executionId !== report.executionId ||
        existing.workerType !== worker.action ||
        existing.receipt?.assignmentId !== worker.assignmentId ||
        existing.receipt.attempt !== worker.attempt ||
        existing.receipt.jobUid !== worker.jobUid ||
        existing.receipt.podUid !== worker.podUid ||
        existing.validated?.type !== 'scanner-report' ||
        existing.validated.checksum.digest !== digest
      )
        throw new ScannerIntakeError('conflict');
    } else {
      let stage: 'UPLOADING' | 'VALIDATING' = 'UPLOADING';
      let publishingMetadata = false;
      try {
        await pipeline(
          Readable.from([bytes]),
          bucket.openUploadStreamWithId(fileId, id, { metadata: { artifactId: id } }),
        );
        await repo.transition(report.scanId, id, { expected: stage, next: 'VALIDATING' });
        stage = 'VALIDATING';
        await requireCurrent(worker);
        publishingMetadata = true;
        await repo.transition(report.scanId, id, {
          expected: stage,
          next: 'AVAILABLE',
          expiresAt: new Date(Date.now() + 30 * 60_000),
          workerType: worker.action,
          receipt: {
            assignmentId: worker.assignmentId,
            attempt: worker.attempt,
            jobUid: worker.jobUid,
            podUid: worker.podUid,
            snapshot: worker.snapshot,
            expiresAt: worker.expiresAt,
          },
          validated: {
            type: 'scanner-report',
            storage: { bucket: 'artifacts', fileId: fileId.toHexString() },
            checksum: { algorithm: 'sha256', digest },
            contentType: 'application/json',
            size: { storedBytes: bytes.length },
          },
        });
      } catch {
        if (!publishingMetadata) {
          try {
            await files.deleteOne({ _id: fileId }, { timeoutMS: 5000 });
            await chunks.deleteMany({ files_id: fileId }, { timeoutMS: 5000 });
            await repo.transition(report.scanId, id, {
              expected: stage,
              next: 'REJECTED',
              failureCode: 'UPLOAD_INTERRUPTED',
            });
            await repo.transition(report.scanId, id, {
              expected: 'REJECTED',
              next: 'DELETED',
              binaryCleanupConfirmed: true,
            });
          } catch {
            // Leave ambiguous or failed cleanup for controlled reconciliation.
          }
        }
        throw new ScannerIntakeError('unavailable');
      }
    }
    await requireCurrent(worker);
    try {
      await publish(id);
    } catch {
      // A retry uses the same verified digest and reference; it never creates a new report.
      throw new ScannerIntakeError('unavailable');
    }
    return id;
  };
}
