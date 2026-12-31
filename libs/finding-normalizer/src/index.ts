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
