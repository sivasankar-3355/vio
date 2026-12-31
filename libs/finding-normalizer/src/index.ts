import { createHash } from 'node:crypto';
import type { SecurityFinding, VulnerabilitySeverity } from '@vio/shared-types';

const descriptions = {
  'vio-python-shell-enabled': [
    'Python subprocess uses shell execution',
    'The registered Semgrep rule matched subprocess shell execution.',
  ],
  'vio-python-sql-string-format': [
    'Python SQL query uses string formatting',
    'The registered Semgrep rule matched string formatting in a SQL query.',
  ],
  'vio-browser-inner-html': [
    'Browser code assigns to innerHTML',
    'The registered Semgrep rule matched an assignment to innerHTML.',
  ],
} as const;

type RuleId = keyof typeof descriptions;
type CheckedSastReport = {
  scanId: string;
  executionId: string;
  artifactId: string;
  commitSha: string;
  toolVersion: string;
  ruleset: string;
  findings: readonly {
    ruleId: RuleId;
    path: string;
    startLine: number;
    endLine: number;
    severity: VulnerabilitySeverity;
    cwe: string;
  }[];
};

/** Only accepts a validated report from the registered scanner adapter. */
export function normalizeSastReport(report: CheckedSastReport, reportId: string) {
  return report.findings.map(({ ruleId, path, startLine, endLine, severity, cwe }) => {
    const [title, description] = descriptions[ruleId];
    const fingerprint = createHash('sha256')
      .update(
        JSON.stringify([
          'sast:v1',
          report.scanId,
          report.commitSha,
          ruleId,
          path,
          startLine,
          endLine,
        ]),
      )
      .digest('hex');
    return {
      scanId: report.scanId,
      executionId: report.executionId,
      snapshot: { artifactId: report.artifactId, commitSha: report.commitSha },
      category: 'sast',
      title,
      description,
      severity,
      originalSeverity: severity,
      provenance: {
        scannerId: 'sast',
        scannerVersion: report.toolVersion,
        rulesetVersion: report.ruleset,
        ruleId,
      },
      location: { kind: 'source', file: { path, startLine, endLine } },
      classification: { cwe: [cwe] },
      evidence: [{ kind: 'artifact', artifactId: reportId }],
      fingerprint,
    } satisfies Omit<SecurityFinding, 'findingId' | 'createdAt' | 'updatedAt'>;
  });
}

/** Receives advisory identifiers and coordinates already checked against the accepted report. */
export function normalizeScaReport(report: import('@vio/scanner-sdk').ScaReport, reportId: string) {
  const database = report.database;
  if (!database) return [];
  const severities = {
    CRITICAL: 'critical',
    HIGH: 'high',
    MODERATE: 'medium',
    MEDIUM: 'medium',
    LOW: 'low',
  } as const;
  return report.findings.map(({ path, ecosystem, name, version, ids, reportedSeverity }) => {
    const cve = ids.filter((id) => id.startsWith('CVE-'));
    const ghsa = ids.filter((id) => id.startsWith('GHSA-'));
    const osv = ids.filter((id) => !id.startsWith('CVE-') && !id.startsWith('GHSA-'));
    const ruleId = ghsa[0] ?? osv[0] ?? ids[0];
    const fingerprint = createHash('sha256')
      .update(
        JSON.stringify([
          'sca:v1',
          report.scanId,
          report.commitSha,
          path,
          ecosystem,
          name,
          version,
          ids,
          database.digest,
        ]),
      )
      .digest('hex');
    return {
      scanId: report.scanId,
      executionId: report.executionId,
      snapshot: { artifactId: report.artifactId, commitSha: report.commitSha },
      category: 'sca',
      title: 'Known dependency advisory',
      description:
        'The resolved lockfile version matched an advisory in the pinned OSV database. Confirm the affected range and any fix with the package maintainer before upgrading, then validate the updated dependency.',
      severity: reportedSeverity ? severities[reportedSeverity] : null,
      ...(reportedSeverity && { originalSeverity: reportedSeverity }),
      provenance: {
        scannerId: 'sca',
        scannerVersion: report.toolVersion,
        vulnerabilityDatabaseVersion: database.digest,
        ruleId,
      },
      location: {
        kind: 'dependency',
        ecosystem,
        packageName: name,
        installedVersion: version,
        manifest: { path },
      },
      classification: {
        ...(cve.length && { cve }),
        ...(ghsa.length && { ghsa }),
        ...(osv.length && { osv }),
      },
      evidence: [{ kind: 'artifact', artifactId: reportId }],
      fingerprint,
    } satisfies Omit<SecurityFinding, 'findingId' | 'createdAt' | 'updatedAt'>;
  });
}
