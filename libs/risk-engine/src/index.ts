import type { FindingConfidence, FindingSeverity, RiskAssessment } from '@vio/shared-types';

const order = ['critical', 'high', 'medium', 'low', 'informational'] as const;

export function assessRisk(
  severity: FindingSeverity,
  evaluatedAt: Date,
  confidence?: FindingConfidence,
): RiskAssessment | undefined {
  if (severity === null) return undefined;
  return {
    priority: severity,
    evaluationVersion: 'severity-ordinal-v1',
    evaluatedAt,
    ...(confidence && { factors: { confidence } }),
  };
}

export function compareRisk(
  left: { severity: FindingSeverity; fingerprint: string },
  right: { severity: FindingSeverity; fingerprint: string },
) {
  const rank = (severity: FindingSeverity) =>
    severity === null ? order.length : order.indexOf(severity);
  return (
    rank(left.severity) - rank(right.severity) ||
    Number(left.fingerprint > right.fingerprint) - Number(left.fingerprint < right.fingerprint)
  );
}
