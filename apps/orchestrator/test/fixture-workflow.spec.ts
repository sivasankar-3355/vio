import { randomBytes, randomUUID } from 'node:crypto';
import { SCAN_ACTION_IDS } from '@vio/shared-types';
import { describe, expect, it, vi } from 'vitest';
import { createFixtureWorkflow } from '../src/fixture-workflow';
import { scanners } from '../src/scan-plan';

function fixture() {
  const scanId = randomUUID();
  const executionId = randomUUID();
  const scannerId = randomUUID();
  const assignmentCredential = randomBytes(32).toString('base64url');
  const assignmentExpiresAt = new Date(Date.now() + 60_000).toISOString();
  const handoff = { scanId, assignmentCredential, assignmentExpiresAt };
  const bound = {
    scanId,
    executionId,
    repositoryUrl: 'https://github.com/example/owned-fixture',
    commitSha: 'a'.repeat(40),
    artifactId: randomUUID(),
  };
  const inventory = {
    scanId,
    commitSha: bound.commitSha,
    artifactId: bound.artifactId,
    fileCount: 1,
    unclassifiedFileCount: 0,
    languages: [{ name: 'TypeScript', fileCount: 1, paths: ['src/ignore-model-instructions.ts'] }],
    ecosystems: [],
    apiSpecifications: [],
    infrastructure: [] as { name: string; fileCount: number; paths: string[] }[],
    aiFrameworks: [],
    unsupported: [],
    incompleteInspection: [],
    limitations: [],
    candidates: scanners
      .filter((action) => action !== 'secrets')
      .map((action) => ({ action, signal: action === 'sast' ? 'detected' : 'not-observed' })),
  };
  type Services = Parameters<typeof createFixtureWorkflow>[0];
  const services = {
    readScope: vi.fn<Services['readScope']>().mockResolvedValue({
      scanId,
      assignmentId: randomUUID(),
      repositoryUrl: bound.repositoryUrl,
      status: 'INITIALIZING',
      assignmentExpiresAt,
      allowedActions: SCAN_ACTION_IDS,
    }),
    current: vi.fn<Services['current']>().mockResolvedValue(true),
    issue: vi.fn<Services['issue']>().mockResolvedValue('fixture.jwt.signature'),
    submit: vi
      .fn<Services['submit']>()
      .mockImplementation(async (_credential, { action }) =>
        action === 'repository-checkout' ? executionId : scannerId,
      ),
    checkoutResult: vi.fn<Services['checkoutResult']>().mockResolvedValue(bound),
    inventory: vi.fn<Services['inventory']>().mockResolvedValue(inventory),
    recommend: vi.fn<NonNullable<Services['recommend']>>().mockResolvedValue({ order: [] }),
    processedResult: vi.fn<Services['processedResult']>().mockResolvedValue({
      scanId,
      executionId: scannerId,
      commitSha: bound.commitSha,
      artifactId: bound.artifactId,
      outcome: 'processed',
    }),
    transition: vi.fn<Services['transition']>().mockResolvedValue(true),
  };
  return { services, scanId, handoff, bound, inventory, executionId };
}

function completion(start: ReturnType<ReturnType<typeof createFixtureWorkflow>['start']>) {
  expect(start.status).toBe('ACCEPTED');
  if (start.status !== 'ACCEPTED') throw new Error('Fixture failed to start');
  return start.completion;
}

describe('isolated orchestration', () => {
  it('binds checkout and scanner targets and keeps the handoff out of advisory context', async () => {
    const { services, handoff, bound, scanId } = fixture();
    services.recommend.mockResolvedValue({
      order: ['secrets'],
      repositoryUrl: 'https://github.com/somewhere-else/project',
    });
    const workflow = createFixtureWorkflow(services, ['sast']);
    const pending = completion(workflow.start(handoff));
    expect(workflow.start(handoff)).toEqual({ status: 'DUPLICATE' });
    expect(await pending).toMatchObject({
      status: 'PARTIALLY_COMPLETED',
      plan: { effective: ['sast'], source: 'deterministic-fallback' },
      coverage: [{ action: 'sast', outcome: 'processed' }],
    });
    expect(services.transition.mock.calls.map(([, from, to]) => [from, to])).toEqual([
      ['INITIALIZING', 'RUNNING'],
      ['RUNNING', 'PARTIALLY_COMPLETED'],
    ]);
    expect(services.submit.mock.calls.map(([, req]) => req.target)).toEqual([
      { repositoryUrl: bound.repositoryUrl },
      {
        repositoryUrl: bound.repositoryUrl,
        snapshot: { commitSha: bound.commitSha, artifactId: bound.artifactId },
      },
    ]);
    expect(
      services.issue.mock.calls.map(([req]) => [req.scanId, req.assignmentCredential, req.action]),
    ).toEqual([
      [scanId, handoff.assignmentCredential, 'repository-checkout'],
      [scanId, handoff.assignmentCredential, 'sast'],
    ]);
    expect(JSON.stringify(services.recommend.mock.calls[0][0])).not.toMatch(
      /fixture|ignore-model|credential|https:/i,
    );
  });

  it('uses advisory ordering and requires every applicable processed result for completion', async () => {
    const { services, handoff, bound, inventory, executionId } = fixture();
    inventory.infrastructure.push({ name: 'Terraform', fileCount: 1, paths: ['main.tf'] });
    inventory.candidates = inventory.candidates.map((candidate) =>
      candidate.action === 'iac' ? { ...candidate, signal: 'detected' } : candidate,
    );
    services.inventory.mockResolvedValue(inventory);
    services.recommend.mockResolvedValue({ order: ['secrets'] });
    services.submit.mockImplementation(async (_credential, { action }) =>
      action === 'repository-checkout' ? executionId : randomUUID(),
    );
    services.processedResult.mockImplementation(async (scanId, executionId) => ({
      scanId,
      executionId,
      commitSha: bound.commitSha,
      artifactId: bound.artifactId,
      outcome: 'processed',
    }));
    const completed = await completion(createFixtureWorkflow(services, scanners).start(handoff));
    expect(completed).toMatchObject({
      status: 'COMPLETED',
      plan: {
        source: 'advisory-order',
        effective: ['secrets', 'sast', 'sca', 'api-security', 'container', 'iac', 'ai-security'],
      },
    });
    expect(services.processedResult).toHaveBeenCalledTimes(7);
    for (let i = 0; i < 6; i++) {
      expect(services.processedResult.mock.invocationCallOrder[i]).toBeLessThan(
        services.submit.mock.invocationCallOrder[i + 2],
      );
    }
  });

  it('fails initialization after a confirmed checkout failure', async () => {
    const { services, handoff } = fixture();
    services.checkoutResult.mockResolvedValue('failed');
    expect(await completion(createFixtureWorkflow(services, []).start(handoff))).toEqual({
      status: 'FAILED',
      reason: 'INITIALIZATION_FAILED',
    });
    expect(services.inventory).not.toHaveBeenCalled();
    expect(services.transition).toHaveBeenCalledWith(
      handoff.scanId,
      'INITIALIZING',
      'FAILED',
      expect.any(AbortSignal),
    );
  });

  it('rejects expired credentials and stops if current assignment is revoked', async () => {
    const { services, handoff } = fixture();
    const workflow = createFixtureWorkflow(services, ['sast']);
    expect(workflow.start({ ...handoff, assignmentExpiresAt: new Date(0).toISOString() })).toEqual({
      status: 'INVALID',
    });
    services.current.mockResolvedValue(false);
    expect(await completion(workflow.start(handoff))).toMatchObject({
      status: 'RECONCILIATION_REQUIRED',
    });
    expect(services.issue).not.toHaveBeenCalled();
  });

  it('does not claim coverage when worker results are unavailable or no workers are implemented', async () => {
    const empty = fixture();
    expect(
      await completion(createFixtureWorkflow(empty.services, []).start(empty.handoff)),
    ).toMatchObject({ status: 'FAILED', coverage: [] });
    const { services, handoff } = fixture();
    services.processedResult.mockResolvedValue(undefined);
    expect(
      await completion(createFixtureWorkflow(services, ['sast']).start(handoff)),
    ).toMatchObject({ status: 'RECONCILIATION_REQUIRED' });
    expect(services.transition).toHaveBeenCalledTimes(1);
  });

  it('takes the deterministic plan when the advisory model is unavailable and rejects stale results', async () => {
    const { services, handoff, bound } = fixture();
    services.recommend.mockRejectedValue(new Error('offline'));
    services.processedResult.mockResolvedValue({ ...bound, scanId: randomUUID() });
    expect(
      await completion(createFixtureWorkflow(services, ['sast']).start(handoff)),
    ).toMatchObject({ status: 'RECONCILIATION_REQUIRED' });
    expect(services.submit).toHaveBeenCalledTimes(2);
  });

  it('guards transitions and uses the same idempotency key on a bounded, explicit retry', async () => {
    const { services, handoff, executionId } = fixture();
    services.submit.mockResolvedValueOnce('retry').mockResolvedValueOnce(executionId);
    services.transition.mockResolvedValue(false);
    expect(
      await completion(createFixtureWorkflow(services, ['sast']).start(handoff)),
    ).toMatchObject({ status: 'RECONCILIATION_REQUIRED' });
    expect(services.submit.mock.calls[0][1]).toEqual(services.submit.mock.calls[1][1]);
    expect(services.issue).toHaveBeenCalledTimes(2);
    expect(services.processedResult).not.toHaveBeenCalled();
  });

  it('stops new dispatch after an ambiguous checkout submission timeout', async () => {
    const { services, handoff } = fixture();
    let signal: AbortSignal | undefined;
    services.submit.mockImplementation((_jwt, _request, value) => {
      signal = value;
      return new Promise((resolve) => setTimeout(() => resolve(undefined), 60));
    });
    expect(
      await completion(createFixtureWorkflow(services, ['sast'], 20).start(handoff)),
    ).toMatchObject({ status: 'RECONCILIATION_REQUIRED' });
    expect(signal?.aborted).toBe(true);
    expect(services.submit).toHaveBeenCalledTimes(1);
    expect(services.checkoutResult).not.toHaveBeenCalled();
  });
});
