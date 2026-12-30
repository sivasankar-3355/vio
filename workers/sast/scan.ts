import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import type { Readable } from 'node:stream';
import { visitSnapshotArchive } from '@vio/repository-utils';
import {
  SAST_MAX_FINDINGS,
  SAST_RULESET,
  SAST_VERSION,
  sastExecution,
  sastPath,
  sastReport,
  sastRuleId,
} from '@vio/scanner-sdk';
import { z } from 'zod';

const maxStdout = 1024 * 1024;
const maxInputFile = 256 * 1024;
const supported = /\.(?:py|js|jsx|ts|tsx)$/;
const scannerOutput = z.object({
  version: z.literal(SAST_VERSION),
  results: z
    .array(
      z.object({
        check_id: sastRuleId,
        path: sastPath,
        start: z.object({ line: z.int().min(1).max(1000000) }),
        end: z.object({ line: z.int().min(1).max(1000000) }),
      }),
    )
    .max(SAST_MAX_FINDINGS),
  errors: z.array(z.unknown()).max(1000),
  paths: z.object({
    scanned: z.array(sastPath).max(2000),
    skipped: z.array(z.unknown()).optional(),
  }),
});

export function parseSemgrepOutput(input: string, selected: ReadonlySet<string>) {
  if (Buffer.byteLength(input) > maxStdout) throw new Error('Scanner output exceeds limit');
  const raw: unknown = JSON.parse(input);
  const result = scannerOutput.parse(raw);
  const scanned = new Set(result.paths.scanned);
  if (
    scanned.size !== result.paths.scanned.length ||
    [...scanned].some((path) => !selected.has(path))
  )
    throw new Error('Unexpected scanner path');
  const findings = new Map<
    string,
    { ruleId: z.infer<typeof sastRuleId>; path: string; startLine: number; endLine: number }
  >();
  for (const match of result.results) {
    if (!scanned.has(match.path) || match.end.line < match.start.line)
      throw new Error('Invalid scanner finding');
    const finding = {
      ruleId: match.check_id,
      path: match.path,
      startLine: match.start.line,
      endLine: match.end.line,
    };
    findings.set(JSON.stringify(finding), finding);
  }
  return {
    findings: [...findings.values()].sort((left, right) =>
      JSON.stringify(left).localeCompare(JSON.stringify(right), 'en'),
    ),
    scannedFiles: scanned.size,
    partial: result.errors.length > 0 || (result.paths.skipped?.length ?? 0) > 0,
  };
}

const flags = [
  'scan',
  '--config',
  '/opt/vio/rules.yaml',
  '--json',
  '--metrics=off',
  '--disable-version-check',
  '--no-git-ignore',
  '--no-rewrite-rule-ids',
  '--disable-nosem',
  '--max-target-bytes',
  String(maxInputFile),
  '--jobs',
  '1',
  '--timeout',
  '5',
  '--max-memory',
  '256',
  '--quiet',
  '.',
];
type Outcome =
  | { status: 'ok'; output: string }
  | { status: 'tool-error' | 'deadline' | 'size-limit' };

export async function runSemgrep(directory: string): Promise<Outcome> {
  return new Promise((resolve) => {
    const child = spawn('/usr/bin/semgrep', flags, {
      detached: true,
      cwd: directory,
      env: { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: '/tmp', TMPDIR: '/tmp', LANG: 'C.UTF-8' },
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    let failure: Exclude<Outcome['status'], 'ok'> | undefined;
    const buffers: Buffer[] = [];
    let size = 0;
    function stop() {
      if (!child.pid) return;
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        // The process group may already have exited.
      }
    }
    const timer = setTimeout(() => {
      failure ??= 'deadline';
      stop();
    }, 20000);
    child.stdout.on('data', (chunk: Buffer) => {
      if (failure) return;
      size += chunk.length;
      if (size > maxStdout) {
        failure = 'size-limit';
        stop();
      } else {
        buffers.push(chunk);
      }
    });
    child.on('error', () => {
      failure ??= 'tool-error';
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (failure || code !== 0) resolve({ status: failure ?? 'tool-error' });
      else resolve({ status: 'ok', output: Buffer.concat(buffers).toString('utf8') });
    });
  });
}

export async function scanSnapshot(
  source: Readable,
  integrity: { digest: string; storedBytes: number },
  execution: unknown,
  scratch: string,
  execute = runSemgrep,
) {
  const scope = sastExecution.parse(execution);
  const root = await mkdtemp(join(scratch, 'vio-sast-'));
  const startedAt = new Date().toISOString();
  const report = (
    outcome: z.infer<typeof sastReport>['outcome'],
    scannedFiles: number,
    omittedFiles: number,
    findings: z.infer<typeof sastReport>['findings'],
  ) =>
    sastReport.parse({
      ...scope,
      schemaVersion: 1,
      tool: 'semgrep',
      toolVersion: SAST_VERSION,
      ruleset: SAST_RULESET,
      startedAt,
      finishedAt: new Date().toISOString(),
      outcome,
      scannedFiles,
      omittedFiles,
      findings,
    });
  try {
    const selected = new Set<string>();
    const archive = await visitSnapshotArchive(source, integrity, async (path, bytes) => {
      if (
        !supported.test(path) ||
        bytes.length === 0 ||
        bytes.length > maxInputFile ||
        !sastPath.safeParse(path).success
      )
        return;
      const file = join(root, path);
      await mkdir(dirname(file), { recursive: true, mode: 0o700 });
      await writeFile(file, bytes, { flag: 'wx', mode: 0o600 });
      selected.add(path);
    });
    if (!selected.size) return report('unsupported', 0, archive.fileCount, []);
    const result = await execute(root);
    if (result.status !== 'ok') return report(result.status, 0, archive.fileCount, []);
    try {
      const checked = parseSemgrepOutput(result.output, selected);
      if (!checked.scannedFiles) return report('tool-error', 0, archive.fileCount, []);
      return report(
        checked.partial || checked.scannedFiles !== archive.fileCount ? 'partial' : 'scanned',
        checked.scannedFiles,
        archive.fileCount - checked.scannedFiles,
        checked.findings,
      );
    } catch {
      return report('tool-error', 0, archive.fileCount, []);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}
