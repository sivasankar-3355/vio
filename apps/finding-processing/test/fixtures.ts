export const file = { path: 'src/example.ts', startLine: 2, endLine: 3 };

export function findingFixture(scanId: string, executionId: string) {
  return {
    scanId,
    executionId,
    category: 'sast',
    severity: 'high',
    originalSeverity: 'ERROR',
    title: 'Example finding',
    description: 'Synthetic issue for persistence verification',
    snapshot: { commitSha: 'a'.repeat(40), artifactId: 'example-snapshot' },
    provenance: { scannerId: 'sast' },
    location: { kind: 'source', file },
    evidence: [{ kind: 'source-snippet', text: 'const example = 42;' }],
    fingerprint: 'b'.repeat(64),
  };
}

export function recommendationFixture(scanId: string, findingId: string) {
  return {
    scanId,
    findingId,
    summary: 'Review the affected code',
    recommendation: 'Apply the suggested change only after review.',
    source: 'remediation-agent',
    codeExample: { language: 'typescript', text: 'const example = 0;' },
  };
}
