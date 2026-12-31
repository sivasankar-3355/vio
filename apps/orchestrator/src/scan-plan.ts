import { isScaLock } from '@vio/scanner-sdk';
import { SCAN_ACTION_IDS, type ScannerId } from '@vio/shared-types';
import { z } from 'zod';

export const scanners = SCAN_ACTION_IDS.filter(
  (action): action is ScannerId => action !== 'repository-checkout',
);
const scanner = z.enum(scanners);
export const scanId = z.uuidv4().refine((value) => value === value.toLowerCase());
export const snapshot = z.strictObject({
  artifactId: scanId,
  commitSha: z
    .string()
    .regex(/^[0-9a-f]{40}$/)
    .length(40),
});
const count = z.number().int().min(0).max(2000);
const evidence = z
  .array(
    z.strictObject({
      name: z.string().min(1).max(100),
      fileCount: count.min(1),
      paths: z.array(z.string().min(1).max(100)).max(10),
    }),
  )
  .max(100);
const inventorySchema = snapshot
  .extend({
    scanId,
    fileCount: count,
    unclassifiedFileCount: count,
    languages: evidence,
    ecosystems: evidence,
    apiSpecifications: evidence,
    infrastructure: evidence,
    aiFrameworks: evidence,
    unsupported: evidence,
    incompleteInspection: evidence,
    candidates: z
      .array(
        z.strictObject({
          action: scanner.exclude(['secrets']),
          signal: z.enum(['detected', 'not-observed']),
        }),
      )
      .length(6),
    limitations: z.array(z.string().max(300)).max(10),
  })
  .superRefine((report, ctx) => {
    if (
      report.unclassifiedFileCount > report.fileCount ||
      new Set(report.candidates.map(({ action }) => action)).size !== 6 ||
      [
        report.languages,
        report.ecosystems,
        report.apiSpecifications,
        report.infrastructure,
        report.aiFrameworks,
        report.unsupported,
        report.incompleteInspection,
      ].some((items) =>
        items.some(
          (item) => item.fileCount > report.fileCount || item.paths.length > item.fileCount,
        ),
      )
    ) {
      ctx.addIssue({ code: 'custom', message: 'Inconsistent inventory' });
    }
  });
const modelProposal = z
  .strictObject({ order: z.array(scanner).max(scanners.length) })
  .refine(({ order }) => new Set(order).size === order.length);

type Applicability = 'detected' | 'uncertain' | 'not-applicable';
type Mode = 'planned' | 'unavailable' | 'out-of-scope' | 'not-applicable';
type Evidence = 'supported-lock-observed' | 'other-dependency-input' | 'not-observed';
type Entry = Readonly<{
  action: ScannerId;
  applicability: Applicability;
  mode: Mode;
  dependencyEvidence?: Evidence;
}>;

export function preparePlan(
  input: unknown,
  expected: { scanId: string } & z.infer<typeof snapshot>,
  allowed: readonly ScannerId[],
  available: readonly ScannerId[],
) {
  const report = inventorySchema.parse(input);
  if (
    report.scanId !== expected.scanId ||
    report.artifactId !== expected.artifactId ||
    report.commitSha !== expected.commitSha
  )
    throw new Error('Inventory association unavailable');

  const detected = new Set<ScannerId>();
  if (report.fileCount > 0) detected.add('secrets');
  if (report.languages.length > 0) detected.add('sast');
  if (report.ecosystems.length > 0) detected.add('sca');
  if (report.apiSpecifications.length > 0) detected.add('api-security');
  if (report.infrastructure.some(({ name }) => name === 'Terraform')) detected.add('iac');
  if (report.infrastructure.some(({ name }) => name !== 'Terraform')) detected.add('container');
  if (report.aiFrameworks.length > 0) detected.add('ai-security');
  if (
    report.candidates.some(({ action, signal }) => (signal === 'detected') !== detected.has(action))
  ) {
    throw new Error('Inventory signals unavailable');
  }

  const dependencyEvidence: Evidence = report.ecosystems.some(
    ({ name, paths }) => name === 'npm' && paths.some(isScaLock),
  )
    ? 'supported-lock-observed'
    : report.ecosystems.length
      ? 'other-dependency-input'
      : 'not-observed';
  const entries = scanners.map((action): Entry => {
    const applicability = detected.has(action)
      ? 'detected'
      : report.fileCount === 0
        ? 'not-applicable'
        : 'uncertain';
    const mode =
      applicability === 'not-applicable'
        ? 'not-applicable'
        : !allowed.includes(action)
          ? 'out-of-scope'
          : !available.includes(action) || (action === 'iac' && applicability !== 'detected')
            ? 'unavailable'
            : 'planned';
    return Object.freeze({
      action,
      applicability,
      mode,
      ...(action === 'sca' && { dependencyEvidence }),
    });
  });

  return {
    // Only fixed enums reach the advisory model. Paths, identity and repository text stay outside.
    signals: Object.freeze(entries),
    finish(recommendation?: unknown) {
      const proposal = modelProposal.safeParse(recommendation);
      const requested = proposal.success ? proposal.data.order : [];
      const planned = entries.filter(({ mode }) => mode === 'planned');
      const effective = [
        ...requested.flatMap((action) => planned.filter((entry) => entry.action === action)),
        ...planned.filter(({ action }) => !requested.includes(action)),
      ];
      return {
        requested,
        effective: effective.map(({ action }) => action),
        entries,
        source: proposal.success ? 'advisory-order' : 'deterministic-fallback',
      } as const;
    },
  };
}
