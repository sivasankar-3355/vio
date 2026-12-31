import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import type { Readable } from 'node:stream';
import { visitSnapshotArchive } from '@vio/repository-utils';
import {
  OSV_VERSION,
  SCA_DATABASE_MAX_AGE,
  SCA_REPORT_LIMIT,
  isDependencyFile,
  isScaLock,
  readNpmLock,
  scaDatabase,
  scaReport,
  scannerExecution,
  type ScaFinding,
  type ScaReport,
} from '@vio/scanner-sdk';
import { maxInventory, maxLocks, readOsvOutput } from './osv-output';

const databaseRoot = '/opt/vio/osv-db';
const databaseFile = join(databaseRoot, 'osv-scalibr/npm/all.zip');
const databaseLimit = 256 * 1024 * 1024;
const executable = '/opt/vio/osv-scanner';
const maxOutput = 4 * 1024 * 1024;
const maxNormalizedBytes = 2 * 1024 * 1024;

type Lock = ReturnType<typeof readNpmLock>;
type Failure = 'tool-error' | 'size-limit' | 'deadline';
type Run = { status: 'ok'; code: 0 | 1; output: string } | { status: Failure };

async function run(root: string, locks: readonly string[]): Promise<Run> {
  const args = [
    'scan',
    'source',
    '--offline',
    '--no-resolve',
    '--format=json',
    '--all-packages',
    '--verbosity=error',
    ...locks.flatMap((lock) => ['--lockfile', join(root, lock)]),
  ];
  return new Promise((resolve) => {
    const child = spawn(executable, args, {
      cwd: root,
      detached: true,
      env: {
        HOME: root,
        TMPDIR: root,
        PATH: '/usr/bin:/bin',
        LANG: 'C.UTF-8',
        OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: databaseRoot,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let failure: Failure | undefined;
    const chunks: Buffer[] = [];
    let size = 0;
    function stop(reason: Failure) {
      failure ??= reason;
      if (child.pid) {
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {
          /* Already exited. */
        }
      }
    }
    const timer = setTimeout(() => stop('deadline'), 25_000);
    child.stdout.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxOutput) stop('size-limit');
      else if (!failure) chunks.push(chunk);
    });
    // Error diagnostics can contain repository data. Reject them without recording the text.
    child.stderr.on('data', () => stop('tool-error'));
    child.on('error', () => stop('tool-error'));
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve(
        failure || (code !== 0 && code !== 1)
          ? { status: failure ?? 'tool-error' }
          : { status: 'ok', code, output: Buffer.concat(chunks).toString('utf8') },
      );
    });
  });
}

async function databaseMatches(digest: string) {
  try {
    const info = await stat(databaseFile);
    if (!info.isFile() || info.size <= 0 || info.size > databaseLimit) return false;
    const hash = createHash('sha256');
    let size = 0;
    const stream = createReadStream(databaseFile, { signal: AbortSignal.timeout(5000) });
    for await (const chunk of stream) {
      if (!Buffer.isBuffer(chunk)) return false;

      size += chunk.length;
      if (size > databaseLimit) return false;
      hash.update(chunk);
    }
    return size === info.size && hash.digest('hex') === digest;
  } catch {
    return false;
  }
}

export async function scanDependencies(
  source: Readable,
  integrity: { digest: string; storedBytes: number },
  execution: unknown,
  scratch: string,
  approvedDatabase: unknown,
) {
  const scope = scannerExecution.parse(execution);
  const root = await mkdtemp(join(scratch, 'vio-sca-'));
  const startedAt = new Date().toISOString();
  const database = scaDatabase.safeParse(approvedDatabase).data;
  const report = (
    outcome: ScaReport['outcome'],
    scannedFiles: number,
    omittedFiles: number,
    findings: ScaFinding[] = [],
    checkedLocks: string[] = [],
    limitations: ScaReport['limitations'] = [],
  ) =>
    scaReport.parse({
      ...scope,
      schemaVersion: 1,
      tool: 'osv-scanner',
      toolVersion: OSV_VERSION,
      ...(database && { database }),
      startedAt,
      finishedAt: new Date().toISOString(),
      outcome,
      scannedFiles,
      omittedFiles,
      findings,
      checkedLocks,
      limitations,
    });
  try {
    const candidates = new Set<string>();
    const locks = new Map<string, Lock>();
    const limitations = new Set<ScaReport['limitations'][number]>();
    let bounded = true;
    let entries = 0;
    let normalizedBytes = 0;
    await visitSnapshotArchive(source, integrity, async (path, bytes) => {
      if (!isDependencyFile(path)) return;
      candidates.add(path);
      if (!isScaLock(path) || !bounded) return;
      let lock;
      try {
        lock = readNpmLock(bytes);
      } catch {
        limitations.add('malformed-lockfile');
        return;
      }
      if (!lock.coordinates.size) {
        limitations.add('unresolved-package');
        return;
      }
      entries += lock.coordinates.size;
      normalizedBytes += Buffer.byteLength(lock.sanitized);
      if (
        locks.size >= maxLocks ||
        entries > maxInventory ||
        normalizedBytes > maxNormalizedBytes
      ) {
        bounded = false;
        return;
      }
      const file = join(root, path);
      await mkdir(dirname(file), { recursive: true, mode: 0o700 });
      await writeFile(file, lock.sanitized, { flag: 'wx', mode: 0o600 });
      locks.set(path, lock);
      if (lock.incomplete) limitations.add('unresolved-package');
    });
    for (const path of locks.keys()) {
      const manifest = path.replace(/package-lock\.json$/, 'package.json');
      candidates.delete(manifest);
    }
    const total = candidates.size;
    if ([...candidates].some((path) => !isScaLock(path))) limitations.add('unsupported-input');
    if (!bounded) return report('size-limit', 0, total);
    if (!locks.size) return report('unsupported', 0, total, [], [], [...limitations].sort());
    if (!database) return report('database-unavailable', 0, total);
    const age = Date.parse(startedAt) - Date.parse(database.publishedAt);
    if (age < 0 || age > SCA_DATABASE_MAX_AGE) return report('database-stale', 0, total);
    if (!(await databaseMatches(database.digest))) return report('database-unavailable', 0, total);
    const result = await run(root, [...locks.keys()].sort());
    if (result.status !== 'ok') return report(result.status, 0, total);
    try {
      const checked = readOsvOutput(result.output, root, locks);
      if ((result.code === 1) !== (checked.findings.length > 0 || checked.incomplete))
        return report('tool-error', 0, total);
      const omitted = total - locks.size;
      // Partially parsed locks also count as omitted evidence, without inflating the file total.
      if (checked.incomplete) limitations.add('unsupported-advisory');
      const partial = limitations.size > 0 || omitted > 0;
      const output = report(
        partial ? 'partial' : 'scanned',
        locks.size,
        omitted,
        checked.findings,
        [...locks.keys()].sort(),
        [...limitations].sort(),
      );
      return Buffer.byteLength(JSON.stringify(output)) <= SCA_REPORT_LIMIT
        ? output
        : report('size-limit', 0, total);
    } catch {
      return report('tool-error', 0, total);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}
