import { z } from 'zod';
import { OSV_ADVISORY_ID } from '@vio/shared-types';
import { scannerExecution, scannerPath } from './source';

export const OSV_VERSION = '2.8.1';
export const SCA_REPORT_LIMIT = 256 * 1024;
export const SCA_FINDING_LIMIT = 250;
export const SCA_LOCK_LIMIT = 512 * 1024;
export const SCA_DATABASE_MAX_AGE = 7 * 24 * 60 * 60 * 1000;

export const packageName = z
  .string()
  .max(120)
  .regex(/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/);
export const packageVersion = z
  .string()
  .max(80)
  .regex(
    /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/,
  );
export const advisoryId = z.string().max(60).regex(OSV_ADVISORY_ID);
export const OSV_REPORTED_SEVERITIES = ['CRITICAL', 'HIGH', 'MODERATE', 'MEDIUM', 'LOW'] as const;
const nodePath =
  /^node_modules\/(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*(?:\/node_modules\/(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*)*$/;
const placement = z.strictObject({
  path: z.string().max(512).regex(nodePath),
  relationship: z.enum(['direct', 'transitive', 'unknown']),
});
const rangeEvent = z.strictObject({
  type: z.enum(['introduced', 'fixed', 'last_affected', 'limit']),
  version: z.union([packageVersion, z.literal('0')]),
});
export const scaFinding = z
  .strictObject({
    path: scannerPath,
    ecosystem: z.literal('npm'),
    name: packageName,
    version: packageVersion,
    placements: z.array(placement).min(1).max(16),
    reportedSeverity: z.enum(OSV_REPORTED_SEVERITIES).optional(),
    ids: z.array(advisoryId).min(1).max(16),
    ranges: z.array(z.array(rangeEvent).min(1).max(16)).max(16),
    vectors: z
      .array(
        z
          .string()
          .max(160)
          .regex(/^CVSS:(?:3\.[01]|4\.0)(?:\/[A-Z]+:[A-Z0-9.]+)+$/),
      )
      .max(16),
  })
  .refine(({ ids }) => ids.every((id, index) => !index || ids[index - 1] < id));

export const scaDatabase = z.strictObject({
  digest: z.string().regex(/^[a-f0-9]{64}$/),
  publishedAt: z.iso.datetime({ precision: 3 }),
});

export const SCA_OUTCOMES = [
  'scanned',
  'partial',
  'unsupported',
  'tool-error',
  'deadline',
  'size-limit',
  'database-unavailable',
  'database-stale',
] as const;

export const scaReport = scannerExecution
  .extend({
    schemaVersion: z.literal(1),
    tool: z.literal('osv-scanner'),
    toolVersion: z.literal(OSV_VERSION),
    database: scaDatabase.optional(),
    startedAt: z.iso.datetime({ precision: 3 }),
    finishedAt: z.iso.datetime({ precision: 3 }),
    outcome: z.enum(SCA_OUTCOMES),
    checkedLocks: z.array(scannerPath).max(32),
    limitations: z
      .array(
        z.enum([
          'unsupported-input',
          'malformed-lockfile',
          'unresolved-package',
          'unsupported-advisory',
        ]),
      )
      .max(4),
    scannedFiles: z.int().min(0).max(2000),
    omittedFiles: z.int().min(0).max(2000),
    findings: z.array(scaFinding).max(SCA_FINDING_LIMIT),
  })
  .refine((report) => {
    if (
      new Set(report.checkedLocks).size !== report.scannedFiles ||
      report.checkedLocks.length !== report.scannedFiles ||
      new Set(report.limitations).size !== report.limitations.length ||
      report.findings.some(({ path }) => !report.checkedLocks.includes(path))
    )
      return false;
    if (report.outcome === 'scanned' && report.limitations.length) return false;
    if (report.startedAt > report.finishedAt || report.scannedFiles + report.omittedFiles > 2000)
      return false;
    if (report.outcome !== 'scanned' && report.outcome !== 'partial')
      return report.scannedFiles === 0 && report.findings.length === 0;
    if (
      !report.database ||
      !report.scannedFiles ||
      (report.outcome === 'scanned' && report.omittedFiles !== 0)
    )
      return false;
    const age = Date.parse(report.startedAt) - Date.parse(report.database.publishedAt);
    const keys = report.findings.flatMap(({ path, name, version, ids }) =>
      ids.map((id) => JSON.stringify([path, name, version, id])),
    );
    return age >= 0 && age <= SCA_DATABASE_MAX_AGE && new Set(keys).size === keys.length;
  });

export type ScaReport = z.infer<typeof scaReport>;
export type ScaFinding = z.infer<typeof scaFinding>;

const dependencyFiles = new Set([
  'package.json',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'bun.lockb',
  'requirements.txt',
  'pyproject.toml',
  'poetry.lock',
  'uv.lock',
  'Pipfile',
  'Pipfile.lock',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'gradle.lockfile',
  'go.mod',
  'go.sum',
  'Cargo.toml',
  'Cargo.lock',
  'Gemfile',
  'Gemfile.lock',
  'composer.json',
  'composer.lock',
  'packages.lock.json',
  'packages.config',
  'mix.exs',
  'mix.lock',
  'deno.lock',
]);

export function isDependencyFile(path: string) {
  const name = path.split('/').at(-1) ?? '';
  return dependencyFiles.has(name) || /\.(?:csproj|fsproj)$/.test(name);
}

export function isScaLock(path: string) {
  return path.split('/').at(-1) === 'package-lock.json' && scannerPath.safeParse(path).success;
}

const npmLock = z.object({
  lockfileVersion: z.union([z.literal(2), z.literal(3)]),
  packages: z.record(z.string(), z.unknown()),
});
const nodeEntry = z.object({
  name: packageName.optional(),
  version: packageVersion,
  link: z.literal(false).optional(),
  resolved: z.string().max(2048).optional(),
});

const dependencyMap = z.record(z.string(), z.unknown()).optional();
const rootPackage = z.object({
  dependencies: dependencyMap,
  devDependencies: dependencyMap,
  optionalDependencies: dependencyMap,
  peerDependencies: dependencyMap,
});

export function readNpmLock(bytes: Uint8Array) {
  if (bytes.byteLength > SCA_LOCK_LIMIT) throw new Error('Lockfile exceeds coverage limit');
  const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const { lockfileVersion, packages } = npmLock.parse(value);
  const entries = Object.entries(packages);
  if (entries.length > 2000 || !Object.hasOwn(packages, ''))
    throw new Error('Unsupported lockfile inventory');
  const root = rootPackage.parse(packages['']);
  const direct = new Set(Object.values(root).flatMap((entries) => Object.keys(entries ?? {})));
  let incomplete = false;
  const coordinates = new Map<string, z.infer<typeof placement>[]>();
  const selected: Record<string, { name: string; version: string }> = {};
  for (const path of Object.keys(packages).sort()) {
    if (!path) continue;
    const entry = nodeEntry.safeParse(packages[path]);
    const localName = packageName.safeParse(path.split('node_modules/').at(-1));
    if (
      path.length > 512 ||
      !nodePath.test(path) ||
      !entry.success ||
      !localName.success ||
      (entry.data.name && entry.data.name !== localName.data) ||
      (entry.data.resolved && !/^https:\/\/[^\s]+\.tgz$/.test(entry.data.resolved))
    ) {
      incomplete = true;
      continue;
    }
    const name = localName.data;
    const pkg = { name, version: entry.data.version };
    selected[path] = pkg;
    const key = JSON.stringify([name, pkg.version]);
    const placements = coordinates.get(key) ?? [];
    if (placements.length >= 16) {
      incomplete = true;
      continue;
    }
    const relationship =
      path !== `node_modules/${name}` ? 'transitive' : direct.has(name) ? 'direct' : 'unknown';
    placements.push({ path, relationship });
    coordinates.set(key, placements);
  }
  return {
    coordinates,
    incomplete,
    // Registry URLs, install hooks, root manifest and other untrusted metadata are deliberately omitted.
    sanitized: JSON.stringify({ lockfileVersion, packages: { '': {}, ...selected } }),
  };
}
