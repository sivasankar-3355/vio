import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { SCAN_ACTION_IDS, type ExecutionState, type WorkerJobReference } from '@vio/shared-types';
import { expect, it, vi } from 'vitest';
import { createFixtureDispatcher } from '../src/dispatch';
import type { DispatchGrant } from '../src/dispatch-contracts';
import { buildFixtureJob } from '../src/worker-jobs';

function setup() {
  const grant: DispatchGrant = {
    executionId: randomUUID(),
    scanId: randomUUID(),
    action: 'sast',
    workerType: 'sast',
    repository: {
      canonicalUrl: 'https://github.com/example/project',
      owner: 'example',
      repository: 'project',
    },
    requestingWorkload: 'orchestrator',
    authorizedAt: new Date(Date.now() - 1000),
    expiresAt: new Date(Date.now() + 30_000),
    approval: { assignmentId: randomUUID() },
    snapshot: { commitSha: 'a'.repeat(40), artifactId: randomUUID() },
  };
  const scope = {
    executionId: grant.executionId,
    scanId: grant.scanId,
    action: grant.action,
    repository: grant.repository,
    assignmentId: grant.approval.assignmentId,
    workloadId: 'orchestrator',
    status: 'RUNNING',
    assignmentExpiresAt: new Date(Date.now() + 60_000).toISOString(),
    snapshot: grant.snapshot,
  };
  let state: ExecutionState = {
    executionId: grant.executionId,
    status: 'QUEUED',
    attemptCount: 0,
    updatedAt: new Date(),
  };
  const states = {
    findById: vi.fn(async () => state),
    ensureQueued: vi.fn(async () => state),
    claimQueued: vi.fn(async () => {
      if (state.status !== 'QUEUED')
        throw Object.assign(new Error(), { code: 'EXECUTION_CLAIM_CONFLICT' });
      state = { ...state, status: 'DISPATCHING', attemptCount: 1, claimedAt: new Date() };
      return state;
    }),
    recordCreatedJob: vi.fn(
      async (_id: string, _attempt: number, job: unknown, deadlineAt: Date) => {
        state = { ...state, job: job as WorkerJobReference, deadlineAt };
        return true;
      },
    ),
    recordObservedWorker: vi.fn(
      async (_id: string, _attempt: number, job: unknown, deadlineAt: Date) => {
        state = { ...state, job: job as WorkerJobReference, deadlineAt, status: 'RUNNING' };
        return true;
      },
    ),
  };
  const readScope = vi.fn(async (): Promise<unknown> => scope);
  const readGrant = vi.fn(async (): Promise<unknown> => grant);
  return {
    grant,
    scope,
    readScope,
    readGrant,
    states,
    dispatcher: createFixtureDispatcher(readGrant, readScope, states),
  };
}

it('claims only one delivery and requires the recorded Job and its actual Pod controller UID', async () => {
  const { dispatcher, grant, states, readScope } = setup();
  const id = grant.executionId;
  const results = await Promise.all(
    Array.from({ length: 5 }, () => dispatcher.prepare({ executionId: id })),
  );
  expect(results.filter((result) => result.outcome === 'prepared')).toHaveLength(1);
  expect(results.filter((result) => result.outcome === 'duplicate')).toHaveLength(4);
  const job = buildFixtureJob(grant, 1);
  const apiJob = { ...job, metadata: { ...job.metadata, uid: randomUUID() } };
  const pod = {
    apiVersion: 'v1',
    kind: 'Pod',
    metadata: {
      name: 'fixture-pod',
      namespace: 'vio-workers',
      uid: randomUUID(),
      labels: job.metadata.labels,
      ownerReferences: [
        {
          apiVersion: 'batch/v1',
          kind: 'Job',
          controller: true,
          name: job.metadata.name,
          uid: apiJob.metadata.uid,
        },
      ],
    },
    spec: { serviceAccountName: 'sast-worker' },
    status: { phase: 'Running' },
  };
  expect(await dispatcher.recordObservation(id, apiJob, pod)).toBe(false);
  const unsafeJob = structuredClone(apiJob);
  unsafeJob.spec.template.spec.containers[0].securityContext.privileged = true;
  expect(await dispatcher.recordCreateResponse(id, unsafeJob)).toBe(false);
  expect(await dispatcher.recordCreateResponse(id, apiJob)).toBe(true);
  expect(await dispatcher.recordCreateResponse(id, apiJob)).toBe(false);
  expect(
    await dispatcher.recordObservation(
      id,
      { ...apiJob, metadata: { ...apiJob.metadata, uid: randomUUID() } },
      pod,
    ),
  ).toBe(false);
  const foreignPod = structuredClone(pod);
  foreignPod.metadata.ownerReferences[0].uid = randomUUID();
  expect(await dispatcher.recordObservation(id, apiJob, foreignPod)).toBe(false);
  expect(
    await dispatcher.recordObservation(id, apiJob, {
      ...pod,
      spec: { serviceAccountName: 'sca-worker' },
    }),
  ).toBe(false);
  expect(
    await dispatcher.recordObservation(id, apiJob, { ...pod, status: { phase: 'Failed' } }),
  ).toBe(false);
  expect(states.recordObservedWorker).not.toHaveBeenCalled();
  expect(await dispatcher.recordObservation(id, apiJob, pod)).toBe(true);
  expect(await dispatcher.readActiveWorker(id)).toMatchObject({
    executionId: id,
    jobUid: apiJob.metadata.uid,
    podUid: pod.metadata.uid,
    attempt: 1,
    serviceAccount: 'sast-worker',
  });
  expect(await dispatcher.prepare({ executionId: id })).toEqual({ outcome: 'duplicate' });
  readScope.mockResolvedValueOnce(null);
  expect(await dispatcher.readActiveWorker(id)).toBeNull();
});

it('denies malformed messages, legacy or expired grants, revoked assignments and mismatched snapshots', async () => {
  const { dispatcher, grant, scope, readScope, readGrant, states } = setup();
  const message = { executionId: grant.executionId };
  for (const input of [
    null,
    { executionId: { $ne: null } },
    { ...message, assignmentCredential: 'synthetic' },
  ]) {
    expect(await dispatcher.prepare(input)).toEqual({ outcome: 'denied' });
  }
  expect(readGrant).not.toHaveBeenCalled();
  for (const record of [
    null,
    { ...grant, approval: undefined },
    { ...grant, expiresAt: new Date() },
    { ...grant, workerType: 'sca' },
  ]) {
    readGrant.mockResolvedValueOnce(record);
    expect(await dispatcher.prepare(message)).toEqual({ outcome: 'denied' });
  }
  expect(readScope).not.toHaveBeenCalled();
  for (const current of [
    null,
    { ...scope, status: 'CANCELLED' },
    { ...scope, scanId: randomUUID() },
    { ...scope, assignmentId: randomUUID() },
    { ...scope, snapshot: undefined },
    { ...scope, assignmentExpiresAt: new Date().toISOString() },
  ]) {
    readScope.mockResolvedValueOnce(current);
    expect(await dispatcher.prepare(message)).toEqual({ outcome: 'denied' });
  }
  expect(states.ensureQueued).not.toHaveBeenCalled();
  readScope.mockRejectedValueOnce(new Error('fixture dependency unavailable'));
  expect(await dispatcher.prepare(message)).toEqual({ outcome: 'unavailable' });
  readScope.mockResolvedValueOnce(scope).mockResolvedValueOnce(null);
  expect(await dispatcher.prepare(message)).toEqual({ outcome: 'denied' });
});

it.runIf(process.env['VIO_DISPATCHER_KIND_DRY_RUN'] === '1')(
  'validates all fixture Jobs and rejects a privileged Pod through Kind admission',
  () => {
    const { grant } = setup();
    const jobs = SCAN_ACTION_IDS.map((action) =>
      buildFixtureJob(
        {
          ...grant,
          executionId: randomUUID(),
          action,
          workerType: action,
          snapshot: action === 'repository-checkout' ? undefined : grant.snapshot,
        },
        1,
      ),
    );
    const args = [
      '--context',
      'kind-security-lab',
      'create',
      '--dry-run=server',
      '-f',
      '-',
      '-o',
      'name',
    ];
    const admitted = execFileSync('kubectl', args, {
      input: JSON.stringify({ apiVersion: 'v1', kind: 'List', items: jobs }),
      encoding: 'utf8',
    });
    expect(admitted.trim().split('\n')).toHaveLength(8);
    const pod = jobs[0].spec.template;
    pod.spec.containers[0].securityContext.privileged = true;
    pod.spec.containers[0].securityContext.allowPrivilegeEscalation = true;
    expect(() =>
      execFileSync('kubectl', args, {
        input: JSON.stringify({
          apiVersion: 'v1',
          kind: 'Pod',
          metadata: { ...pod.metadata, name: jobs[0].metadata.name, namespace: 'vio-workers' },
          spec: pod.spec,
        }),
        stdio: ['pipe', 'pipe', 'pipe'],
      }),
    ).toThrow(/violates PodSecurity.*restricted/s);
  },
);
