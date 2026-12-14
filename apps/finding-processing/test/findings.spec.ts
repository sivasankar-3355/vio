import { randomUUID } from 'node:crypto';
import mongoose from 'mongoose';
import { describe, expect, it, vi } from 'vitest';
import { createFindingRepository } from '../src/persistence/finding-repository';
import { findingInput, recommendationInput } from '../src/persistence/schemas';
import { file, findingFixture, recommendationFixture } from './fixtures';

const base = findingFixture(randomUUID(), randomUUID());
const recommendation = recommendationFixture(base.scanId, randomUUID());
const redacted = [{ kind: 'redacted-secret', text: '[REDACTED]' }];
const secret = {
  ...base,
  category: 'secrets',
  provenance: { scannerId: 'secrets' },
  location: { kind: 'secret', file, secretType: 'example-key' },
  evidence: redacted,
};

describe('finding input', () => {
  it.each([
    ['sast', { kind: 'source', file }],
    [
      'sca',
      {
        kind: 'dependency',
        ecosystem: 'npm',
        packageName: '@example/tool',
        installedVersion: '1.0.0',
        manifest: { path: 'package-lock.json' },
        fixedVersion: '1.0.1',
      },
    ],
    ['secrets', secret.location],
    ['api-security', { kind: 'api', endpoint: '/checks/{id}', method: 'POST', file }],
    [
      'container',
      {
        kind: 'container',
        file: { path: 'Dockerfile' },
        imageDigest: `sha256:${'a'.repeat(64)}`,
        package: { name: 'example', version: '1.0.0' },
      },
    ],
    [
      'iac',
      {
        kind: 'iac',
        file: { path: 'infra/main.tf' },
        resourceType: 'example_resource',
        resourceId: 'example_resource.test',
        policyId: 'policy-1',
      },
    ],
    ['ai-security', { kind: 'ai', file, componentId: 'example', ruleId: 'rule-1' }],
  ])('accepts %s with its category-specific location', (category, location) => {
    expect(
      findingInput.safeParse({
        ...base,
        category,
        location,
        provenance: { scannerId: category },
        evidence: category === 'secrets' ? redacted : base.evidence,
      }).success,
    ).toBe(true);
  });

  it.each([
    { category: 'repository-checkout' },
    { category: 'dast' },
    { severity: 'unknown' },
    { confidence: 'certain' },
    { provenance: undefined },
    { provenance: {} },
    { provenance: { scannerId: 'sca' } },
    { executionId: { $ne: null } },
    { scanId: 'scan-1' },
    { category: 'container', provenance: { scannerId: 'container' } },
    { snapshot: { commitSha: 'moving-branch', artifactId: 'example-snapshot' } },
    { title: 'x'.repeat(201) },
    { rawReport: {} },
    { createdAt: new Date() },
    { fingerprint: 'b'.repeat(63) },
    { evidence: [{ kind: 'artifact', artifactId: 'bad id' }] },
  ])('rejects an invalid field or unexpected input %#', (change) => {
    expect(findingInput.safeParse({ ...base, ...change }).success).toBe(false);
  });

  it('preserves unknown severity and absent source metadata without adding risk or confidence', () => {
    const parsed = findingInput.parse({
      ...base,
      originalSeverity: undefined,
      severity: null,
      evidence: [],
    });
    expect(parsed).toMatchObject({ severity: null, provenance: { scannerId: 'sast' } });
    expect(parsed.originalSeverity).toBeUndefined();
    expect(parsed.provenance.scannerVersion).toBeUndefined();
    expect(parsed.provenance.detectedAt).toBeUndefined();
    expect(parsed.risk).toBeUndefined();
    expect(parsed.confidence).toBeUndefined();
  });

  it('preserves structured classification and an explicitly supplied risk evaluation', () => {
    const classification = {
      cve: ['CVE-2025-12345'],
      cwe: ['CWE-79'],
      ghsa: ['GHSA-vp9c-fpxx-744v'],
      osv: ['PYSEC-2024-12'],
      owasp: ['OWASP-TOP10-2021:A03', 'OWASP-LLM-2025:LLM01'],
      cvss: { version: '3.1', score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
    };
    const risk = {
      priority: 'medium',
      score: 53,
      evaluationVersion: 'test-version',
      factors: { confidence: 'low', exploitability: 'unverified' },
      evaluatedAt: new Date(),
    };
    expect(findingInput.parse({ ...base, classification, risk })).toMatchObject({
      classification,
      severity: 'high',
      risk,
    });
  });

  it.each([
    { cve: ['CVE-01-1'] },
    { cwe: ['CWE-0'] },
    { ghsa: ['GHSA-0000-0000-0000'] },
    { osv: ['https://example.invalid/id'] },
    { owasp: ['OWASP-API-2023:A01'] },
    { cvss: { version: '3.1', score: 9, vector: 'CVSS:4.0/AV:N' } },
    { cvss: { version: '3.1', score: 9, vector: 'CVSS:3.1/AV:N' } },
    { cvss: { version: '4.0', score: 10.1, vector: 'CVSS:4.0/AV:N' } },
  ])('rejects malformed classification %#', (classification) => {
    expect(findingInput.safeParse({ ...base, classification }).success).toBe(false);
  });
});

describe('location and evidence', () => {
  it.each([
    '/etc/example',
    '../secret',
    'a/../secret',
    'a/%2e%2e/example',
    'C:/secrets',
    'a\\b.ts',
    'a//b.ts',
    './src/example.ts',
    'a.ts\0',
  ])('rejects noncanonical path %j', (path) => {
    expect(
      findingInput.safeParse({ ...base, location: { kind: 'source', file: { ...file, path } } })
        .success,
    ).toBe(false);
  });

  it.each([
    { startLine: 0 },
    { endLine: 1 },
    { startLine: 2.5 },
    { startLine: undefined },
    { endColumn: 2 },
    { endLine: 2, startColumn: 3, endColumn: 2 },
  ])('rejects an invalid span %#', (range) => {
    expect(
      findingInput.safeParse({ ...base, location: { kind: 'source', file: { ...file, ...range } } })
        .success,
    ).toBe(false);
  });

  it('requires the literal marker and rejects free-form secret evidence', () => {
    expect(findingInput.parse(secret).evidence).toEqual(redacted);
    for (const evidence of [
      [],
      [{ kind: 'redacted-secret', text: 'example-unredacted' }],
      [{ ...redacted[0], rawSecret: 'synthetic-value' }],
      [{ kind: 'source-snippet', text: 'example-unredacted' }],
      [...redacted, ...redacted],
    ]) {
      expect(findingInput.safeParse({ ...secret, evidence }).success).toBe(false);
    }
  });

  it('bounds both snippet length and evidence entry count', () => {
    const snippet = { kind: 'source-snippet', text: 'x'.repeat(2048) };
    expect(findingInput.safeParse({ ...base, evidence: Array(8).fill(snippet) }).success).toBe(
      true,
    );
    expect(findingInput.safeParse({ ...base, evidence: Array(9).fill(snippet) }).success).toBe(
      false,
    );
    expect(
      findingInput.safeParse({ ...base, evidence: [{ ...snippet, text: 'x'.repeat(2049) }] })
        .success,
    ).toBe(false);
  });
});

describe('remediation input', () => {
  it('accepts a recommendation with optional source location and model provenance', () => {
    const input = {
      ...recommendation,
      location: file,
      model: { provider: 'ollama', name: 'qwen' },
    };
    expect(recommendationInput.parse(input)).toEqual(input);
  });

  it.each([
    { findingId: { $ne: null } },
    { scanId: 'foreign' },
    { recommendation: 'x'.repeat(8193) },
    { codeExample: { text: 'x'.repeat(4097) } },
    { severity: 'low' },
    { source: 'operator' },
    { recommendationId: randomUUID() },
    { resolved: true },
    { provenance: {} },
    { updatedAt: new Date() },
  ])('rejects invalid associations, oversize text and unauthorized fields %#', (change) => {
    expect(recommendationInput.safeParse({ ...recommendation, ...change }).success).toBe(false);
  });
});

describe('recommendation repository association', () => {
  it('rejects a missing or cross-scan finding before inserting a recommendation', async () => {
    const client = new mongoose.mongo.MongoClient('mongodb://127.0.0.1:27017/vio');
    const findOne = vi
      .spyOn(mongoose.mongo.Collection.prototype, 'findOne')
      .mockResolvedValue(null);
    const insert = vi.spyOn(mongoose.mongo.Collection.prototype, 'insertOne');
    try {
      const repository = createFindingRepository({ db: client.db() });
      await expect(repository.createRecommendation(recommendation)).rejects.toMatchObject({
        code: 'FINDING_ASSOCIATION_NOT_FOUND',
      });
      expect(findOne).toHaveBeenCalledWith({
        _id: recommendation.findingId,
        scanId: recommendation.scanId,
      });
      expect(insert).not.toHaveBeenCalled();
    } finally {
      findOne.mockRestore();
      insert.mockRestore();
      await client.close();
    }
  });
});
