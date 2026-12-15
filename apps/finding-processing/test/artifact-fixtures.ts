import { randomBytes, randomUUID } from 'node:crypto';

export function artifactFixtures(scanId = randomUUID(), executionId = randomUUID()) {
  const association = { scanId, executionId };
  const snapshot = {
    ...association,
    type: 'repository-snapshot',
    workerType: 'repository-checkout',
  };
  const report = { ...association, type: 'scanner-report', workerType: 'sast' };
  const integrity = {
    storage: { bucket: 'artifacts', fileId: randomBytes(12).toString('hex') },
    checksum: { algorithm: 'sha256', digest: 'f'.repeat(64) },
    size: { storedBytes: 100 },
  };
  const archive = {
    ...integrity,
    type: snapshot.type,
    commitSha: 'a'.repeat(40),
    contentType: 'application/gzip',
    archiveFormat: 'tar.gz',
  };
  const json = { ...integrity, type: report.type, contentType: 'application/json' };
  return { snapshot, report, archive, json };
}
