import {
  FINDING_CONFIDENCES,
  OSV_ADVISORY_ID,
  type FindingLocation,
  type VulnerabilityClassification,
} from '@vio/shared-types';
import { z } from 'zod';
import { scanIdentifier } from '../scans/scan-policy';
import { findingCategory, findingSeverity } from './finding-query';

const text = (max: number) => z.string().min(1).max(max);
const line = z.int().min(1).max(2_147_483_647);
const path = text(1024).refine(
  (value) =>
    !/[\\:%]/.test(value) &&
    Array.from(value).every((character) => {
      const code = character.charCodeAt(0);
      return code >= 32 && code !== 127;
    }) &&
    value.split('/').every((part) => part !== '' && part !== '.' && part !== '..'),
);
const file = z.object({
  path,
  startLine: line.optional(),
  endLine: line.optional(),
  startColumn: line.optional(),
  endColumn: line.optional(),
});
const sourceFile = file.extend({ startLine: line });
const secretLocation = z.object({
  kind: z.literal('secret'),
  file: z.object({ path, startLine: line }),
});
const location = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('source'), file: sourceFile }),
  z.object({
    kind: z.literal('dependency'),
    ecosystem: text(64),
    packageName: text(256),
    installedVersion: text(128),
    manifest: file,
    fixedVersion: text(128).optional(),
  }),
  z.object({
    kind: z.literal('api'),
    endpoint: text(512),
    method: z.enum([
      'GET',
      'HEAD',
      'POST',
      'PUT',
      'PATCH',
      'DELETE',
      'OPTIONS',
      'TRACE',
      'CONNECT',
    ]),
    file,
  }),
  z.object({
    kind: z.literal('container'),
    file,
    image: text(512).optional(),
    imageDigest: text(71).optional(),
    package: z.object({ name: text(256), version: text(128) }).optional(),
  }),
  z.object({
    kind: z.literal('iac'),
    file,
    resourceType: text(128),
    resourceId: text(256),
    policyId: text(256),
  }),
  z.object({ kind: z.literal('ai'), file, componentId: text(256), ruleId: text(256) }),
]) satisfies z.ZodType<Exclude<FindingLocation, { kind: 'secret' }>>;

const references = z.array(text(80)).max(16).optional();
const classification = z.object({
  cve: references,
  cwe: references,
  ghsa: references,
  osv: references,
  owasp: references,
  cvss: z
    .object({
      version: z.enum(['2.0', '3.0', '3.1', '4.0']),
      score: z.number().min(0).max(10),
      vector: text(512),
    })
    .optional(),
}) satisfies z.ZodType<VulnerabilityClassification>;

const evidence = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('source-snippet'), text: text(2048) }),
  z.object({ kind: z.literal('configuration'), text: text(2048) }),
  z.object({ kind: z.literal('vulnerability'), classification }),
]);
export const recommendation = z.object({
  _id: scanIdentifier,
  scanId: scanIdentifier,
  findingId: scanIdentifier,
  summary: text(240),
  recommendation: text(8192),
  source: z.literal('remediation-agent'),
  location: file.optional(),
  codeExample: z.object({ language: text(40).optional(), text: text(4096) }).optional(),
});

const base = z.object({
  _id: scanIdentifier,
  scanId: scanIdentifier,
  category: findingCategory,
  severity: findingSeverity.nullable(),
  confidence: z.enum(FINDING_CONFIDENCES).optional(),
  snapshot: z.object({ commitSha: z.string().regex(/^[0-9a-f]{40}$/) }),
  provenance: z.object({ scannerId: findingCategory, ruleId: text(256).optional() }),
});
const secretFinding = base.extend({ location: secretLocation });
const otherFinding = base.extend({
  title: text(200),
  description: text(4096),
  originalSeverity: text(128).optional(),
  classification: classification.optional(),
  location,
  evidence: z.array(z.unknown()).max(8),
  provenance: base.shape.provenance.extend({
    scannerVersion: text(128).optional(),
    rulesetVersion: text(128).optional(),
    vulnerabilityDatabaseVersion: text(128).optional(),
    detectedAt: z.date().optional(),
  }),
});

export function toFindingResponse(input: unknown, matches: ReadonlyMap<string, Recommendation>) {
  const record = base.parse(input);
  if (record.category !== record.provenance.scannerId) {
    throw new Error('Unexpected finding provenance');
  }
  const fields = {
    findingId: record._id,
    scanId: record.scanId,
    category: record.category,
    severity: record.severity,
    confidence: record.confidence,
    commitSha: record.snapshot.commitSha,
  };
  if (record.category === 'secrets') {
    const secret = secretFinding.parse(input);
    return {
      ...fields,
      title: 'Secret finding',
      provenance: secret.provenance,
      location: secret.location,
      evidence: [{ kind: 'redacted-secret', text: '[REDACTED]' }] as const,
      remediations: [],
    };
  }
  const finding = otherFinding.parse(input);
  const selected = matches.get(finding._id);
  const advisory = z.string().max(60).regex(OSV_ADVISORY_ID).safeParse(finding.provenance.ruleId);
  const safeEvidence = finding.evidence
    .map((entry) => evidence.safeParse(entry))
    .flatMap((entry) => (entry.success ? [entry.data] : []))
    .slice(0, 2);

  return {
    ...fields,
    title: finding.title,
    description: finding.description,
    originalSeverity: finding.originalSeverity,
    provenance: finding.provenance,
    classification: finding.classification,
    ...(finding.category === 'sca' &&
      advisory.success && {
        advisoryUrl: `https://osv.dev/vulnerability/${advisory.data}`,
      }),
    location: finding.location,
    evidence: safeEvidence,
    remediations:
      selected?.scanId === finding.scanId && selected.findingId === finding._id
        ? [toRecommendationResponse(selected)]
        : [],
  };
}

export const findingIdentity = base.pick({ _id: true, scanId: true, category: true });
export type Recommendation = z.output<typeof recommendation>;
export type FindingResponse = ReturnType<typeof toFindingResponse>;

function toRecommendationResponse(row: Recommendation) {
  return {
    remediationId: row._id,
    summary: row.summary,
    recommendation: row.recommendation,
    source: row.source,
    location: row.location,
    codeExample: row.codeExample,
  };
}
