import { createHash } from 'node:crypto';
import { addAbortSignal } from 'node:stream';
import { isDeepStrictEqual } from 'node:util';
import { normalizeSastReport, normalizeScaReport } from '@vio/finding-normalizer';
import { visitSnapshotArchive, snapshotLimits } from '@vio/repository-utils';
import { isProtectedScanner, type ProtectedScanner } from '@vio/shared-types';
import { assessRisk, compareRisk } from '@vio/risk-engine';
import {
  isSastSource,
  isScaLock,
  readNpmLock,
  scaReport,
  scaDatabase,
  SCA_REPORT_LIMIT,
  type ScaReport,
  SAST_MAX_REPORT_BYTES,
  sastReport,
  sastRules,
  type SastReport,
} from '@vio/scanner-sdk';
import { mongo, type Connection } from 'mongoose';
import { z } from 'zod';
import { createArtifactRepository } from './artifact-repository';
import { createFindingRepository } from './finding-repository';
import { resultAuthority, resultSummary } from './result-contracts';
import { ScannerIntakeError, scannerReportId } from './scanner-intake';
import { uuid } from './schemas';

const queueMessage = z.strictObject({ artifactId: uuid });
type Summary = z.infer<typeof resultSummary>;
type Audit = (event: {
  scanId: string;
  executionId: string;
  artifactId: string;
  decision: 'ALLOW' | 'DENY';
}) => Promise<void>;

function deny(): never {
  throw new ScannerIntakeError('denied');
}

function unavailable(): never {
  throw new ScannerIntakeError('unavailable');
}

/** Fixture composition supplies a private Dispatcher reader and authenticated audit writer. */
export function createScannerCollector(
  connection: Pick<Connection, 'db'>,
  readAuthority: (executionId: string) => Promise<unknown>,
  audit: Audit,
  approvedDatabase?: unknown,
) {
  if (!connection.db) return unavailable();
  const artifacts = createArtifactRepository(connection);
  const findings = createFindingRepository(connection);
  const bucket = new mongo.GridFSBucket(connection.db, {
    bucketName: 'artifacts',
    timeoutMS: snapshotLimits.timeoutMs,
  });

  async function readReport(
    scanner: ProtectedScanner,
    file: string,
    storedBytes: number,
    digest: string,
  ) {
    if (
      storedBytes <= 0 ||
      storedBytes > (scanner === 'sast' ? SAST_MAX_REPORT_BYTES : SCA_REPORT_LIMIT)
    )
      return deny();
    const buffer = Buffer.alloc(storedBytes);
    let offset = 0;
    const stream = addAbortSignal(
      AbortSignal.timeout(5000),
      bucket.openDownloadStream(new mongo.ObjectId(file)),
    );
    try {
      for await (const chunk of stream.iterator()) {
        if (!Buffer.isBuffer(chunk) || offset + chunk.length > storedBytes) return deny();
        offset += chunk.copy(buffer, offset);
      }
    } finally {
      stream.destroy();
    }
    if (offset !== storedBytes || createHash('sha256').update(buffer).digest('hex') !== digest)
      return deny();
    const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer));
    return scanner === 'sast' ? sastReport.parse(value) : scaReport.parse(value);
  }

  async function verifySource(report: SastReport | ScaReport) {
    const snapshot = await artifacts.findById(report.scanId, report.artifactId);
    if (
      snapshot?.status !== 'AVAILABLE' ||
      !snapshot.expiresAt ||
      +snapshot.expiresAt <= Date.now() ||
      snapshot.validated?.type !== 'repository-snapshot' ||
      snapshot.validated.commitSha !== report.commitSha
    )
      return deny();
    const { storage, checksum, size } = snapshot.validated;
    if (report.tool === 'osv-scanner') {
      if (report.scannedFiles > 0) {
        const approved = scaDatabase.safeParse(approvedDatabase);
        if (!approved.success || !isDeepStrictEqual(report.database, approved.data)) return deny();
      }
      const targets = new Map(
        report.checkedLocks.map((path) => [
          path,
          report.findings.filter((finding) => finding.path === path),
        ]),
      );
      const manifest = await visitSnapshotArchive(
        bucket.openDownloadStream(new mongo.ObjectId(storage.fileId)),
        { digest: checksum.digest, storedBytes: size.storedBytes },
        (path, bytes) => {
          const target = targets.get(path);
          if (!target) return;
          if (!isScaLock(path)) return deny();
          const lock = readNpmLock(bytes);
          if (
            !lock.coordinates.size ||
            (report.outcome === 'scanned' && lock.incomplete) ||
            target.some(
              ({ name, version, placements }) =>
                !isDeepStrictEqual(
                  lock.coordinates.get(JSON.stringify([name, version])),
                  placements,
                ),
            )
          )
            return deny();
          targets.delete(path);
        },
      );
      if (targets.size || report.scannedFiles + report.omittedFiles > manifest.fileCount)
        return deny();
      return;
    }
    const lines = new Map<string, number>();
    const targets = new Set(report.findings.map(({ path }) => path));
    let eligible = 0;
    const manifest = await visitSnapshotArchive(
      bucket.openDownloadStream(new mongo.ObjectId(storage.fileId)),
      { digest: checksum.digest, storedBytes: size.storedBytes },
      (path, bytes) => {
        if (!isSastSource(path, bytes.length)) return;
        eligible++;
        if (!targets.has(path)) return;
        let count = 1;
        for (const byte of bytes) if (byte === 10) count++;
        lines.set(path, count - Number(bytes.at(-1) === 10));
      },
    );
    if (
      report.scannedFiles + report.omittedFiles !== manifest.fileCount ||
      (report.outcome === 'scanned' && report.omittedFiles !== 0) ||
      report.scannedFiles > eligible ||
      (report.outcome === 'unsupported' && eligible !== 0) ||
      lines.size > report.scannedFiles ||
      report.findings.some(({ path, endLine }) => endLine > (lines.get(path) ?? 0))
    )
      return deny();
  }

  return async (message: unknown): Promise<Summary> => {
    const { artifactId } = queueMessage.parse(message);
    const artifact = await artifacts.findScannerReport(artifactId);
    if (
      !artifact?.receipt ||
      artifact.validated?.type !== 'scanner-report' ||
      !isProtectedScanner(artifact.workerType)
    )
      return deny();
    const { scanId, executionId, receipt, validated, workerType } = artifact;
    const correlation = { scanId, executionId, artifactId };
    async function current() {
      const verified = resultAuthority.safeParse(await readAuthority(executionId));
      if (!verified.success) return unavailable();
      const execution = verified.data;
      if (
        execution.scanId !== scanId ||
        execution.action !== workerType ||
        execution.executionId !== executionId ||
        execution.assignmentId !== receipt.assignmentId ||
        execution.attempt !== receipt.attempt ||
        execution.jobUid !== receipt.jobUid ||
        execution.podUid !== receipt.podUid ||
        !isDeepStrictEqual(execution.snapshot, receipt.snapshot) ||
        +receipt.acceptedAt >= Date.parse(execution.expiresAt) ||
        +receipt.acceptedAt < Date.parse(execution.startedAt) ||
        (execution.completedAt && +receipt.acceptedAt > Date.parse(execution.completedAt)) ||
        artifactId !== scannerReportId(executionId, execution.attempt, workerType)
      )
        return deny();
      if (execution.status === 'RUNNING') return unavailable();
      return execution;
    }

    try {
      const execution = await current();
      if (artifact.summary) return artifact.summary;
      if (
        artifact.status !== 'AVAILABLE' ||
        !artifact.expiresAt ||
        +artifact.expiresAt <= Date.now()
      )
        return unavailable();
      const report = await readReport(
        workerType,
        validated.storage.fileId,
        validated.size.storedBytes,
        validated.checksum.digest,
      );
      if (
        report.scanId !== scanId ||
        report.executionId !== executionId ||
        report.attempt !== receipt.attempt ||
        report.artifactId !== receipt.snapshot.artifactId ||
        report.commitSha !== receipt.snapshot.commitSha ||
        Date.parse(report.finishedAt) > +receipt.acceptedAt
      )
        return deny();
      await verifySource(report);
      const records = (
        report.tool === 'semgrep'
          ? normalizeSastReport(
              {
                ...report,
                findings: report.findings.map((match) => ({
                  ...match,
                  ...sastRules[match.ruleId],
                })),
              },
              artifactId,
            )
          : normalizeScaReport(report, artifactId)
      ).sort(compareRisk);
      const outcome =
        execution.status !== 'COMPLETED'
          ? 'failed'
          : report.outcome === 'scanned'
            ? 'processed'
            : report.outcome === 'partial' || report.outcome === 'unsupported'
              ? report.outcome
              : 'failed';
      await current();
      await audit({ ...correlation, decision: 'ALLOW' });
      for (const record of records) {
        await current();
        await findings.upsertScannerFinding({
          ...record,
          risk: assessRisk(record.severity, receipt.acceptedAt),
        });
      }
      await current();
      const summary: Summary = {
        outcome,
        scannedFiles: report.scannedFiles,
        omittedFiles: report.omittedFiles,
        findingCount: records.length,
        ...(report.tool === 'osv-scanner' && { scannerOutcome: report.outcome }),
      };
      const updated = await artifacts.recordScannerSummary(scanId, artifactId, workerType, summary);
      if (updated?.summary) return updated.summary;
      const recovered = await artifacts.findScannerReport(artifactId);
      if (!isDeepStrictEqual(recovered?.summary, summary)) return unavailable();
      return summary;
    } catch (error) {
      if (error instanceof ScannerIntakeError && error.code === 'denied')
        await audit({ ...correlation, decision: 'DENY' });
      throw error;
    }
  };
}
