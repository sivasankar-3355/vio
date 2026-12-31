import { z } from 'zod';

export const SAST_RULESET = 'vio-sast-v1';
export const SAST_VERSION = '1.189.0';
export const SAST_MAX_REPORT_BYTES = 256 * 1024;
export const SAST_MAX_FINDINGS = 250;
export const SAST_MAX_SOURCE_BYTES = 256 * 1024;

export const sastRules = Object.freeze({
  'vio-python-shell-enabled': { severity: 'high', cwe: 'CWE-78' },
  'vio-python-sql-string-format': { severity: 'high', cwe: 'CWE-89' },
  'vio-browser-inner-html': { severity: 'medium', cwe: 'CWE-79' },
} as const);
export const sastRuleId = z
  .enum(Object.keys(sastRules))
  .refine((key): key is keyof typeof sastRules => Object.hasOwn(sastRules, key));
const id = z.uuidv4().refine((value) => value === value.toLowerCase());
const hex = z
  .string()
  .length(40)
  .refine((value) => !/[^0-9a-f]/.test(value));
export const sastExecution = z.strictObject({
  scanId: id,
  executionId: id,
  attempt: z.int().min(1).max(9),
  artifactId: id,
  commitSha: hex,
});

export const sastPath = z
  .string()
  .min(1)
  .max(100)
  .refine((value) => !/[^A-Za-z0-9._/-]/.test(value))
  .refine((value) =>
    value
      .split('/')
      .every(
        (segment) =>
          segment !== '' && segment !== '.' && segment !== '..' && segment.toLowerCase() !== '.git',
      ),
  );
export function isSastSource(path: string, byteLength: number) {
  return (
    /\.(?:py|js|jsx|ts|tsx)$/.test(path) &&
    Number.isSafeInteger(byteLength) &&
    byteLength > 0 &&
    byteLength <= SAST_MAX_SOURCE_BYTES &&
    sastPath.safeParse(path).success
  );
}

const line = z.int().min(1).max(1000000);
const finding = z
  .strictObject({ ruleId: sastRuleId, path: sastPath, startLine: line, endLine: line })
  .refine(({ startLine, endLine }) => endLine >= startLine);
export const sastReport = sastExecution
  .extend({
    schemaVersion: z.literal(1),
    tool: z.literal('semgrep'),
    toolVersion: z.literal(SAST_VERSION),
    ruleset: z.literal(SAST_RULESET),
    startedAt: z.iso.datetime({ precision: 3 }),
    finishedAt: z.iso.datetime({ precision: 3 }),
    outcome: z.enum(['scanned', 'partial', 'unsupported', 'tool-error', 'deadline', 'size-limit']),
    scannedFiles: z.int().min(0).max(2000),
    omittedFiles: z.int().min(0).max(2000),
    findings: z.array(finding).max(SAST_MAX_FINDINGS),
  })
  .refine((report) => {
    if (report.startedAt > report.finishedAt || report.scannedFiles + report.omittedFiles > 2000)
      return false;
    if (report.outcome === 'scanned' || report.outcome === 'partial')
      return (
        report.scannedFiles > 0 &&
        new Set(report.findings.map((f) => JSON.stringify(f))).size === report.findings.length
      );
    return report.scannedFiles === 0 && report.findings.length === 0;
  });
export type SastReport = z.infer<typeof sastReport>;
