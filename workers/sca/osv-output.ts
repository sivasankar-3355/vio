import { join } from 'node:path';
import {
  OSV_REPORTED_SEVERITIES,
  SCA_FINDING_LIMIT,
  advisoryId,
  packageName,
  packageVersion,
  scaFinding,
  type readNpmLock,
  type ScaFinding,
} from '@vio/scanner-sdk';
import { z } from 'zod';

export const maxLocks = 32;
export const maxInventory = 4000;

type Lock = ReturnType<typeof readNpmLock>;

const osvOutput = z.object({
  results: z
    .array(
      z.object({
        source: z.object({ path: z.string(), type: z.literal('lockfile') }),
        packages: z
          .array(
            z.object({
              package: z.object({
                name: packageName,
                version: packageVersion,
                ecosystem: z.literal('npm'),
              }),
              vulnerabilities: z
                .array(
                  z.object({
                    id: advisoryId,
                    database_specific: z.object({ severity: z.string().optional() }).nullish(),
                    aliases: z.array(advisoryId).max(64).nullish(),
                    affected: z
                      .array(
                        z.object({
                          package: z.object({ ecosystem: z.string(), name: z.string() }),
                          ranges: z
                            .array(
                              z.object({
                                type: z.string(),
                                events: z.array(z.record(z.string(), z.string())).max(16),
                              }),
                            )
                            .max(32)
                            .nullish(),
                        }),
                      )
                      .max(128)
                      .nullish(),
                    severity: z
                      .array(z.object({ type: z.string(), score: z.string() }))
                      .max(16)
                      .nullish(),
                  }),
                )
                .max(64)
                .nullish(),
            }),
          )
          .max(maxInventory),
      }),
    )
    .max(maxLocks),
});

type Advisory = NonNullable<
  z.infer<typeof osvOutput>['results'][number]['packages'][number]['vulnerabilities']
>[number];

function advisoryGroups(advisories: readonly Advisory[]) {
  const groups: { ids: Set<string>; matches: Advisory[] }[] = [];
  for (const advisory of advisories) {
    const ids = new Set([advisory.id, ...(advisory.aliases ?? [])]);
    const matches = [advisory];
    for (let i = groups.length - 1; i >= 0; i--) {
      const group = groups[i];
      if (![...group.ids].some((id) => ids.has(id))) continue;
      group.ids.forEach((id) => ids.add(id));
      matches.push(...group.matches);
      groups.splice(i, 1);
    }
    groups.push({ ids, matches });
  }
  return groups;
}

export function readOsvOutput(output: string, root: string, locks: ReadonlyMap<string, Lock>) {
  const value: unknown = JSON.parse(output);
  const { results } = osvOutput.parse(value);
  const seenFiles = new Set<string>();
  const findings: ScaFinding[] = [];
  let incomplete = false;
  for (const { source, packages } of results) {
    const path = source.path.slice(root.length + 1);
    const expected = locks.get(path);
    if (!expected || source.path !== join(root, path) || seenFiles.has(path))
      throw new Error('Unexpected OSV source');
    seenFiles.add(path);
    const byCoordinate = new Map<
      string,
      { package: (typeof packages)[number]['package']; advisories: Advisory[] }
    >();
    for (const { package: pkg, vulnerabilities } of packages) {
      const key = JSON.stringify([pkg.name, pkg.version]);
      const group = byCoordinate.get(key) ?? { package: pkg, advisories: [] };
      group.advisories.push(...(vulnerabilities ?? []));
      if (group.advisories.length > 128) throw new Error('Too many advisories for a package');
      byCoordinate.set(key, group);
    }
    for (const [key, { package: pkg, advisories }] of byCoordinate) {
      const placements = expected.coordinates.get(key);
      if (!placements) throw new Error('Unexpected OSV package');
      for (const group of advisoryGroups(advisories)) {
        const ranges = new Set<string>();
        const vectors = new Set<string>();
        for (const advisory of group.matches) {
          for (const affected of advisory.affected ?? []) {
            if (affected.package.name !== pkg.name || affected.package.ecosystem !== 'npm')
              continue;
            for (const range of affected.ranges ?? []) {
              if (range.type !== 'SEMVER') continue;
              const events = range.events.map((event) => {
                const [entry, extra] = Object.entries(event);
                return entry && !extra ? { type: entry[0], version: entry[1] } : null;
              });
              ranges.add(JSON.stringify(events));
            }
          }
          for (const { type, score } of advisory.severity ?? []) {
            if (type === 'CVSS_V3' || type === 'CVSS_V4') vectors.add(score);
          }
        }
        const reportedSeverity = OSV_REPORTED_SEVERITIES.find((severity) =>
          group.matches.some((advisory) => advisory.database_specific?.severity === severity),
        );
        const checked = scaFinding.safeParse({
          ...pkg,
          placements,
          ...(reportedSeverity && { reportedSeverity }),
          path,
          ids: [...group.ids].sort(),
          ranges: [...ranges].sort().map((range): unknown => JSON.parse(range)),
          vectors: [...vectors].sort(),
        });
        if (!checked.success) incomplete = true;
        else findings.push(checked.data);
        if (findings.length > SCA_FINDING_LIMIT) throw new Error('Too many advisories');
      }
    }
    if (byCoordinate.size !== expected.coordinates.size)
      throw new Error('Incomplete OSV inventory');
  }
  if (seenFiles.size !== locks.size) throw new Error('Incomplete OSV sources');
  const unique = new Map(findings.map((finding) => [JSON.stringify(finding), finding]));
  return {
    findings: [...unique.keys()].sort().map((key) => scaFinding.parse(unique.get(key))),
    incomplete,
  };
}
