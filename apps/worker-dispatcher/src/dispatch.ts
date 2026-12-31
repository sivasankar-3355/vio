import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import {
  WORKER_SERVICE_ACCOUNTS,
  isProtectedScanner,
  type ActiveWorkerExecution,
  type DispatcherScopeRequest,
  type ScannerWorkerAuthority,
} from '@vio/shared-types';
import { currentScope, dispatchGrant, executionId } from './dispatch-contracts';
import type { createExecutionStateRepository } from './persistence/execution-states';
import {
  buildFixtureJob,
  fixtureDeadlineSeconds,
  observeCreatedJob,
  observeWorker,
  workerJobName,
  workerNamespace,
} from './worker-jobs';

type StateStore = Pick<
  ReturnType<typeof createExecutionStateRepository>,
  'findById' | 'ensureQueued' | 'claimQueued' | 'recordCreatedJob' | 'recordObservedWorker'
>;

const message = z.strictObject({ executionId });

export function createFixtureDispatcher(
  readGrant: (id: string) => Promise<unknown>,
  readScope: (scanId: string, request: DispatcherScopeRequest) => Promise<unknown>,
  states: StateStore,
) {
  async function authorize(id: string, reconcile = false) {
    const parsed = dispatchGrant.safeParse(await readGrant(id));
    if (!parsed.success) return null;
    const grant = parsed.data;
    const now = Date.now();
    if (
      grant.executionId !== id ||
      +grant.authorizedAt > now ||
      (!reconcile && +grant.expiresAt <= now) ||
      grant.action === 'iac'
    )
      return null;
    const scope = currentScope.safeParse(
      await readScope(grant.scanId, {
        executionId: id,
        assignmentId: grant.approval.assignmentId,
        workloadId: grant.requestingWorkload,
        action: grant.action,
      }),
    );
    if (!scope.success) return null;
    const current = scope.data;
    const checkedAt = Date.now();
    if (
      current.executionId !== id ||
      current.scanId !== grant.scanId ||
      current.assignmentId !== grant.approval.assignmentId ||
      current.workloadId !== grant.requestingWorkload ||
      current.action !== grant.action ||
      Date.parse(current.assignmentExpiresAt) <= checkedAt ||
      (!reconcile && +grant.expiresAt <= checkedAt) ||
      !isDeepStrictEqual(current.repository, grant.repository) ||
      !isDeepStrictEqual(current.snapshot, grant.snapshot) ||
      current.status !== (grant.action === 'repository-checkout' ? 'INITIALIZING' : 'RUNNING')
    )
      return null;
    return {
      grant,
      expiresAt: Math.min(+grant.expiresAt, Date.parse(current.assignmentExpiresAt)),
    };
  }

  async function readAuthority(id: string) {
    if (!executionId.safeParse(id).success) return null;
    try {
      const state = await states.findById(id);
      if (
        state?.status !== 'RUNNING' ||
        !state.job?.podUid ||
        !state.deadlineAt ||
        state.job.namespace !== workerNamespace ||
        state.job.name !== workerJobName(id, state.attemptCount) ||
        !z.uuid().safeParse(state.job.uid).success ||
        !z.uuid().safeParse(state.job.podUid).success
      )
        return null;
      const current = await authorize(id);
      if (!current) return null;
      const expiry = Math.min(+state.deadlineAt, current.expiresAt);
      if (!Number.isFinite(expiry) || expiry <= Date.now()) return null;
      const execution = {
        executionId: id,
        scanId: current.grant.scanId,
        attempt: state.attemptCount,
        serviceAccount: WORKER_SERVICE_ACCOUNTS[current.grant.workerType],
        action: current.grant.action,
        jobUid: state.job.uid,
        podUid: state.job.podUid,
        expiresAt: new Date(expiry).toISOString(),
        ...(current.grant.snapshot && { snapshot: current.grant.snapshot }),
      };
      return { execution, assignmentId: current.grant.approval.assignmentId };
    } catch {
      return null;
    }
  }

  return {
    /** In-process fixture lookup. */
    async readActiveWorker(id: string): Promise<ActiveWorkerExecution | null> {
      const bound = await readAuthority(id);
      if (!bound) return null;
      return bound.execution;
    },

    async readScannerAuthority(id: string): Promise<ScannerWorkerAuthority | null> {
      const bound = await readAuthority(id);
      if (!bound) return null;
      const { execution, assignmentId } = bound;
      if (!isProtectedScanner(execution.action) || !execution.snapshot) return null;
      return {
        ...execution,
        assignmentId,
        action: execution.action,
        serviceAccount: WORKER_SERVICE_ACCOUNTS[execution.action],
        snapshot: execution.snapshot,
      };
    },

    async readScannerResultAuthority(id: string) {
      if (!executionId.safeParse(id).success) return null;
      const current = await authorize(id, true);
      if (!current || !isProtectedScanner(current.grant.action) || !current.grant.snapshot)
        return null;
      const state = await states.findById(id);
      if (
        !state?.startedAt ||
        !state.job?.podUid ||
        !state.deadlineAt ||
        state.job.namespace !== workerNamespace ||
        state.job.name !== workerJobName(id, state.attemptCount) ||
        (state.status !== 'RUNNING' &&
          state.status !== 'COMPLETED' &&
          state.status !== 'FAILED' &&
          state.status !== 'TIMED_OUT')
      )
        return null;
      return {
        executionId: id,
        scanId: current.grant.scanId,
        assignmentId: current.grant.approval.assignmentId,
        attempt: state.attemptCount,
        jobUid: state.job.uid,
        podUid: state.job.podUid,
        serviceAccount: WORKER_SERVICE_ACCOUNTS[current.grant.action],
        action: current.grant.action,
        snapshot: current.grant.snapshot,
        expiresAt: new Date(Math.min(+state.deadlineAt, current.expiresAt)).toISOString(),
        status: state.status,
        startedAt: state.startedAt.toISOString(),
        ...(state.completedAt && { completedAt: state.completedAt.toISOString() }),
      };
    },

    /** Produces a dry-run candidate only. This module has no queue consumer or Kubernetes create client. */
    async prepare(input: unknown) {
      const payload = message.safeParse(input);
      if (!payload.success) return { outcome: 'denied' } as const;
      const id = payload.data.executionId;
      try {
        if (!(await authorize(id))) return { outcome: 'denied' } as const;
        if ((await states.ensureQueued(id)).status !== 'QUEUED')
          return { outcome: 'duplicate' } as const;

        let claimed;
        try {
          claimed = await states.claimQueued(id);
        } catch (error) {
          if (
            error instanceof Error &&
            'code' in error &&
            error.code === 'EXECUTION_CLAIM_CONFLICT'
          )
            return { outcome: 'duplicate' } as const;
          throw error;
        }

        const current = await authorize(id);
        if (!current) return { outcome: 'denied' } as const;
        return {
          outcome: 'prepared',
          job: buildFixtureJob(current.grant, claimed.attemptCount),
        } as const;
      } catch {
        return { outcome: 'unavailable' } as const;
      }
    },

    /** Accept only the response of the original fixture create operation, never a lookup by name. */
    async recordCreateResponse(id: string, createResponse: unknown) {
      if (!executionId.safeParse(id).success) return false;
      try {
        const current = await authorize(id);
        const state = current && (await states.findById(id));
        if (!current || state?.status !== 'DISPATCHING' || state.job || !state.claimedAt)
          return false;
        const deadline = new Date(
          Math.min(+state.claimedAt + fixtureDeadlineSeconds * 1000, current.expiresAt),
        );
        const job = observeCreatedJob(
          buildFixtureJob(current.grant, state.attemptCount),
          createResponse,
        );
        return (
          job !== null && (await states.recordCreatedJob(id, state.attemptCount, job, deadline))
        );
      } catch {
        return false;
      }
    },

    /** Reconciles synthetic API observations after a claim. An unknown binding does not trigger another Job. */
    async recordObservation(id: string, apiJob: unknown, apiPod: unknown) {
      if (!executionId.safeParse(id).success) return false;
      try {
        const current = await authorize(id);
        const state = current && (await states.findById(id));
        if (!current || state?.status !== 'DISPATCHING' || !state.job || !state.deadlineAt)
          return false;
        const deadline = new Date(Math.min(+state.deadlineAt, current.expiresAt));
        if (+deadline <= Date.now()) return false;
        const job = observeWorker(
          buildFixtureJob(current.grant, state.attemptCount),
          state.job.uid,
          apiJob,
          apiPod,
        );
        return (
          job !== null && (await states.recordObservedWorker(id, state.attemptCount, job, deadline))
        );
      } catch {
        return false;
      }
    },
  };
}
