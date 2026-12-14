import {
  FINDING_CONFIDENCES,
  SCAN_ACTION_IDS,
  VULNERABILITY_SEVERITIES,
  type FileLocation,
  type FindingCategory,
  type FindingLocation,
  type RemediationRecommendation,
  type SecurityFinding,
} from '@vio/shared-types';
import { z } from 'zod';

export const uuid = z.uuidv4().refine((id) => id === id.toLowerCase());
const boundedText = (length: number) =>
  z
    .string()
    .min(1)
    .max(length)
    .refine((value) => !value.includes('\0') && value.trim().length > 0);
const label = (length: number) => boundedText(length).refine((value) => !/[\r\n\t]/.test(value));
const token = (length: number) =>
  z
    .string()
    .min(1)
    .max(length)
    .refine((value) => !/[^!-~]/.test(value));
const hex = (length: number) =>
  z
    .string()
    .length(length)
    .refine((value) => !/[^0-9a-f]/.test(value));
export const fingerprint = hex(64);
const artifactId = token(256);
const snapshot = z.strictObject({ commitSha: hex(40), artifactId });
const [, ...categories] = SCAN_ACTION_IDS;
const category = z.enum(categories);
const severity = z.enum(VULNERABILITY_SEVERITIES);
const confidence = z.enum(FINDING_CONFIDENCES);

const path = boundedText(1024).refine(
  (value) =>
    !/[\\:%]/.test(value) &&
    Array.from(value).every((character) => {
      const code = character.charCodeAt(0);
      return code >= 32 && code !== 127;
    }) &&
    value.split('/').every((part) => part !== '' && part !== '.' && part !== '..'),
);
const position = z.int().min(1).max(2_147_483_647);
const fileShape = {
  path,
  startLine: position.optional(),
  endLine: position.optional(),
  startColumn: position.optional(),
  endColumn: position.optional(),
};

function orderedRange(file: FileLocation): boolean {
  const { startLine, endLine, startColumn, endColumn } = file;
  if (startLine === undefined) {
    return endLine === undefined && startColumn === undefined && endColumn === undefined;
  }
  if (endLine !== undefined && endLine < startLine) return false;
  if (endColumn === undefined) return true;
  return (
    startColumn !== undefined &&
    ((endLine !== undefined && endLine > startLine) || endColumn >= startColumn)
  );
}

const file = z.strictObject(fileShape).refine(orderedRange);
const sourceFile = z.strictObject({ ...fileShape, startLine: position }).refine(orderedRange);
const location = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('source'), file: sourceFile }),
  z.strictObject({
    kind: z.literal('dependency'),
    ecosystem: token(64),
    packageName: label(256),
    installedVersion: label(128),
    manifest: file,
    fixedVersion: label(128).optional(),
  }),
  z.strictObject({
    kind: z.literal('secret'),
    secretType: label(128),
    file: sourceFile,
    scannerFingerprint: fingerprint.optional(),
  }),
  z.strictObject({
    kind: z.literal('api'),
    endpoint: label(512).refine(
      (value) => value.startsWith('/') && !value.startsWith('//') && !/[?#\\\s]/.test(value),
    ),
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
  z.strictObject({
    kind: z.literal('container'),
    file,
    image: token(512).optional(),
    imageDigest: token(71)
      .regex(/^sha256:[0-9a-f]{64}$/)
      .optional(),
    package: z.strictObject({ name: label(256), version: label(128) }).optional(),
  }),
  z.strictObject({
    kind: z.literal('iac'),
    file,
    resourceType: token(128),
    resourceId: token(256),
    policyId: token(256),
  }),
  z.strictObject({
    kind: z.literal('ai'),
    file,
    componentId: token(256),
    ruleId: token(256),
  }),
]);
const categoryLocation = {
  sast: 'source',
  sca: 'dependency',
  secrets: 'secret',
  'api-security': 'api',
  container: 'container',
  iac: 'iac',
  'ai-security': 'ai',
} satisfies Record<FindingCategory, FindingLocation['kind']>;

const cvss = z
  .strictObject({
    version: z.enum(['2.0', '3.0', '3.1', '4.0']),
    score: z.number().min(0).max(10),
    vector: token(512),
  })
  .refine(({ version, score, vector }) => {
    if (!Number.isInteger(score * 10)) return false;
    const prefix = `CVSS:${version}/`;
    if (version !== '2.0' && !vector.startsWith(prefix)) return false;
    const metrics = vector.startsWith(prefix) ? vector.slice(prefix.length) : vector;
    const pairs = metrics.split('/');
    const names = pairs.map((pair) => pair.split(':')[0].toUpperCase());
    const base =
      version === '4.0'
        ? ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA']
        : version === '2.0'
          ? ['AV', 'AC', 'AU', 'C', 'I', 'A']
          : ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
    return (
      base.every((name) => names.includes(name)) &&
      pairs.every((pair) => /^(?:Au|[A-Z][A-Z0-9]{0,4}):[A-Z0-9]{1,3}$/.test(pair)) &&
      new Set(names).size === names.length
    );
  });

const references = (format: RegExp) => z.array(token(80).regex(format)).min(1).max(16).optional();
const classification = z
  .strictObject({
    cve: references(/^CVE-[0-9]{4}-[0-9]{4,}$/),
    cwe: references(/^CWE-[1-9][0-9]*$/),
    ghsa: references(/^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$/),
    osv: references(/^[A-Z][A-Z0-9]*-[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*$/),
    owasp: references(
      /^OWASP-(?:TOP10-[0-9]{4}:A|API-[0-9]{4}:API|LLM-[0-9]{4}:LLM)(?:0[1-9]|10)$/,
    ),
    cvss: cvss.optional(),
  })
  .refine((value) => Object.values(value).some((field) => field !== undefined));

const evidence = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('source-snippet'), text: boundedText(2048) }),
  z.strictObject({ kind: z.literal('configuration'), text: boundedText(2048) }),
  z.strictObject({ kind: z.literal('vulnerability'), classification }),
  z.strictObject({ kind: z.literal('artifact'), artifactId }),
  z.strictObject({ kind: z.literal('redacted-secret'), text: z.literal('[REDACTED]') }),
]);

const risk = z.strictObject({
  priority: severity,
  score: z.number().min(0).max(100).optional(),
  evaluationVersion: token(128),
  evaluatedAt: z.date(),
  factors: z
    .strictObject({
      cvssScore: z.number().min(0).max(10).optional(),
      confidence: confidence.optional(),
      exploitability: z.enum(['confirmed', 'unverified']).optional(),
      exposure: z.enum(['confirmed', 'unverified']).optional(),
      assetImportance: z.enum(['high', 'medium', 'low']).optional(),
    })
    .optional(),
});

export const findingInput = z
  .strictObject({
    scanId: uuid,
    executionId: uuid,
    snapshot,
    category,
    title: label(200),
    description: boundedText(4096),
    severity: severity.nullable(),
    originalSeverity: label(128).optional(),
    confidence: confidence.optional(),
    provenance: z.strictObject({
      scannerId: category,
      scannerVersion: label(128).optional(),
      ruleId: label(256).optional(),
      rulesetVersion: label(128).optional(),
      vulnerabilityDatabaseVersion: label(128).optional(),
      detectedAt: z.date().optional(),
    }),
    classification: classification.optional(),
    location,
    evidence: z.array(evidence).max(8),
    fingerprint,
    risk: risk.optional(),
  })
  .refine(
    (record) =>
      record.category === record.provenance.scannerId &&
      categoryLocation[record.category] === record.location.kind &&
      (record.category === 'secrets'
        ? record.evidence.length === 1 && record.evidence[0].kind === 'redacted-secret'
        : record.evidence.every(({ kind }) => kind !== 'redacted-secret')),
  ) satisfies z.ZodType<Omit<SecurityFinding, 'findingId' | 'createdAt' | 'updatedAt'>>;

export const recommendationInput = z.strictObject({
  scanId: uuid,
  findingId: uuid,
  summary: label(240),
  recommendation: boundedText(8192),
  location: file.optional(),
  codeExample: z
    .strictObject({ language: token(40).optional(), text: boundedText(4096) })
    .optional(),
  source: z.literal('remediation-agent'),
  model: z
    .strictObject({ provider: token(64), name: token(128), version: token(128).optional() })
    .optional(),
}) satisfies z.ZodType<
  Omit<RemediationRecommendation, 'remediationId' | 'createdAt' | 'updatedAt'>
>;

const timestamps = { createdAt: z.date(), updatedAt: z.date() };
export const findingDocument = findingInput
  .safeExtend({ _id: uuid, ...timestamps })
  .refine(({ createdAt, updatedAt }) => updatedAt >= createdAt);
export const recommendationDocument = recommendationInput
  .extend({ _id: uuid, ...timestamps })
  .refine(({ createdAt, updatedAt }) => updatedAt >= createdAt);
