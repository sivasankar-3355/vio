import { SCA_OUTCOMES } from '@vio/scanner-sdk';
import { parseGitHubRepositoryUrl } from '@vio/repository-utils';
import {
  SCAN_ACTION_IDS,
  type OperationTokenRequest,
  type ScanActionId,
  type ScannerId,
} from '@vio/shared-types';
import { z } from 'zod';
import { createAssignmentContext, handoffSchema } from './assignment-context';
import { preparePlan, scanId, snapshot } from './scan-plan';

const scope = z.strictObject({
  scanId,
  assignmentId: scanId,
  repositoryUrl: z
    .string()
    .max(200)
    .refine((value) => parseGitHubRepositoryUrl(value)?.canonicalUrl === value),
  status: z.literal('INITIALIZING'),
  assignmentExpiresAt: handoffSchema.shape.assignmentExpiresAt,
  allowedActions: z
    .array(z.enum(SCAN_ACTION_IDS))
    .min(1)
    .max(SCAN_ACTION_IDS.length)
    .refine(
      (actions) =>
        new Set(actions).size === actions.length && actions.includes('repository-checkout'),
    ),
});
const binding = snapshot.extend({
  scanId,
  executionId: scanId,
  repositoryUrl: scope.shape.repositoryUrl,
});
const result = snapshot.extend({
  scanId,
  executionId: scanId,
  scannedFiles: z.int().min(0).max(2000).optional(),
  omittedFiles: z.int().min(0).max(2000).optional(),
  findingCount: z.int().min(0).max(250).optional(),
  scannerOutcome: z.enum(SCA_OUTCOMES).optional(),
  outcome: z.enum(['processed', 'partial', 'failed', 'unsupported', 'denied', 'unavailable']),
});
type Scope = z.infer<typeof scope>;
type Terminal = 'COMPLETED' | 'PARTIALLY_COMPLETED' | 'FAILED';
type Plan = ReturnType<ReturnType<typeof preparePlan>['finish']>;
type Outcome = z.infer<typeof result>['outcome'];
type Coverage = {
  action: ScannerId;
  outcome: Outcome;
  scannerOutcome?: (typeof SCA_OUTCOMES)[number];
};
type Target = { repositoryUrl: string; snapshot?: z.infer<typeof snapshot> };
type RunResult =
  | {
      status: 'FAILED' | 'RECONCILIATION_REQUIRED';
      reason: 'INITIALIZATION_FAILED' | 'CURRENT_STATE_UNAVAILABLE';
    }
  | { status: Terminal; plan: Plan; coverage: readonly Coverage[] };

interface FixtureServices {
  readScope: (request: unknown, signal: AbortSignal) => Promise<unknown>;
  current: (
    scope: Scope,
    status: 'INITIALIZING' | 'RUNNING',
    signal: AbortSignal,
  ) => Promise<boolean>;
  issue: (input: OperationTokenRequest, signal: AbortSignal) => Promise<string>;
  submit: (
    credential: string,
    request: { scanId: string; action: ScanActionId; target: Target; idempotencyKey: string },
    signal: AbortSignal,
  ) => Promise<unknown>;
  checkoutResult: (scanId: string, executionId: string, signal: AbortSignal) => Promise<unknown>;
  inventory: (repositorySnapshot: z.infer<typeof binding>, signal: AbortSignal) => Promise<unknown>;
  recommend?: (
    signals: ReturnType<typeof preparePlan>['signals'],
    signal: AbortSignal,
  ) => Promise<unknown>;
  processedResult: (scanId: string, executionId: string, signal: AbortSignal) => Promise<unknown>;
  transition: (
    scanId: string,
    expected: 'INITIALIZING' | 'RUNNING',
    next: 'RUNNING' | Terminal,
    signal: AbortSignal,
  ) => Promise<boolean>;
}

async function bounded<T>(operation: (signal: AbortSignal) => Promise<T>, milliseconds: number) {
  const signal = AbortSignal.timeout(milliseconds);
  signal.throwIfAborted();
  let abort: (() => void) | undefined;
  try {
    return await Promise.race([
      operation(signal),
      new Promise<never>((_resolve, reject) => {
        abort = () => reject(new Error('Fixture deadline exceeded'));
        signal.addEventListener('abort', abort, { once: true });
        if (signal.aborted) abort();
      }),
    ]);
  } finally {
    if (abort) signal.removeEventListener('abort', abort);
  }
}

/** Isolated fixture control loop. The caller authenticates initiation before invoking start. */
export function createFixtureWorkflow(
  services: FixtureServices,
  capabilities: readonly ScannerId[],
  deadlineMs = 3000,
) {
  const admitted = new Set<string>();
  const maxRuns = 32;
  const deadline = z.number().int().min(1).max(15000).parse(deadlineMs);
  const available = [...capabilities];
  const call = <T>(operation: (signal: AbortSignal) => Promise<T>) => bounded(operation, deadline);
  const reconcile = {
    status: 'RECONCILIATION_REQUIRED',
    reason: 'CURRENT_STATE_UNAVAILABLE',
  } as const;

  async function run(handoff: z.infer<typeof handoffSchema>): Promise<RunResult> {
    let trusted: Scope;
    let phase: 'INITIALIZING' | 'RUNNING' = 'INITIALIZING';
    const operationRequest = createAssignmentContext(handoff);
    try {
      trusted = scope.parse(await call((signal) => services.readScope(handoff, signal)));
      if (
        trusted.scanId !== handoff.scanId ||
        trusted.assignmentExpiresAt !== handoff.assignmentExpiresAt
      )
        return reconcile;
    } catch {
      return reconcile;
    }
    async function requireCurrent() {
      if (
        Date.parse(handoff.assignmentExpiresAt) <= Date.now() ||
        (await call((signal) => services.current(trusted, phase, signal))) !== true
      ) {
        throw new Error('Assignment unavailable');
      }
    }
    async function request(action: ScanActionId, target: Target) {
      if (!trusted.allowedActions.includes(action)) throw new Error('Action unavailable');
      const operation = {
        scanId: trusted.scanId,
        action,
        target,
        idempotencyKey: `scan-${action}`,
      };
      for (let attempt = 0; attempt < 2; attempt++) {
        await requireCurrent();
        try {
          const credential = await call((signal) =>
            services.issue(operationRequest({ action }), signal),
          );
          if (typeof credential !== 'string' || credential.length === 0 || credential.length > 8192)
            throw new Error('Credential unavailable');
          const response = await call((signal) => services.submit(credential, operation, signal));
          if (response === 'retry' && attempt === 0) continue;
          return scanId.parse(response);
        } catch {
          // An ambiguous timed-out mutation is reconciled. Only an explicit transient
          // reply triggers a retry, with a fresh credential and the same idempotency key.
          throw new Error('Operation state unavailable');
        }
      }
      throw new Error('Operation state unavailable');
    }
    let checkout: z.infer<typeof binding>;
    let initializationResolved = false;
    try {
      const executionId = await request('repository-checkout', {
        repositoryUrl: trusted.repositoryUrl,
      });
      const outcome = await call((signal) =>
        services.checkoutResult(trusted.scanId, executionId, signal),
      );
      if (outcome === 'failed') {
        initializationResolved = true;
        throw new Error('Checkout failed');
      }
      checkout = binding.parse(outcome);
      if (
        checkout.scanId !== trusted.scanId ||
        checkout.repositoryUrl !== trusted.repositoryUrl ||
        checkout.executionId !== executionId
      )
        return reconcile;
      initializationResolved = true;
      await requireCurrent();
      const inventory = await call((signal) => services.inventory(checkout, signal));
      const prepared = preparePlan(
        inventory,
        checkout,
        trusted.allowedActions.filter(
          (action): action is ScannerId => action !== 'repository-checkout',
        ),
        available,
      );
      let recommendation: unknown;
      try {
        const recommend = services.recommend;
        if (recommend) recommendation = await call((signal) => recommend(prepared.signals, signal));
      } catch {
        // An offline or slow advisory model never prevents baseline planning.
      }
      const plan = prepared.finish(recommendation);
      await requireCurrent();
      if (!(await call((signal) => services.transition(trusted.scanId, phase, 'RUNNING', signal))))
        return reconcile;
      phase = 'RUNNING';
      const coverage: Coverage[] = [];
      const ids = new Set([checkout.executionId]);
      for (const action of plan.effective) {
        const executionId = await request(action, {
          repositoryUrl: trusted.repositoryUrl,
          snapshot: { artifactId: checkout.artifactId, commitSha: checkout.commitSha },
        });
        if (ids.has(executionId)) return reconcile;
        ids.add(executionId);
        const observed = result.parse(
          await call((signal) => services.processedResult(trusted.scanId, executionId, signal)),
        );
        if (
          observed.scanId !== trusted.scanId ||
          observed.executionId !== executionId ||
          observed.artifactId !== checkout.artifactId ||
          observed.commitSha !== checkout.commitSha
        )
          return reconcile;
        coverage.push({
          action,
          outcome: observed.outcome,
          ...(action === 'sca' &&
            observed.scannerOutcome && { scannerOutcome: observed.scannerOutcome }),
        });
      }
      const completed = coverage.filter(({ outcome }) => outcome === 'processed').length;
      const required = plan.entries.filter(({ mode }) => mode !== 'not-applicable').length;
      const status =
        completed === 0 ? 'FAILED' : completed === required ? 'COMPLETED' : 'PARTIALLY_COMPLETED';
      await requireCurrent();
      if (!(await call((signal) => services.transition(trusted.scanId, phase, status, signal))))
        return reconcile;
      return { status, plan, coverage };
    } catch {
      if (phase === 'INITIALIZING' && initializationResolved) {
        try {
          await requireCurrent();
          if (
            await call((signal) => services.transition(trusted.scanId, phase, 'FAILED', signal))
          ) {
            return { status: 'FAILED', reason: 'INITIALIZATION_FAILED' };
          }
        } catch {
          // No terminal transition when the authoritative assignment or state cannot be checked.
        }
      }
      return reconcile;
    }
  }

  return {
    start(input: unknown) {
      const handoff = handoffSchema.safeParse(input);
      if (!handoff.success || Date.parse(handoff.data.assignmentExpiresAt) <= Date.now())
        return { status: 'INVALID' } as const;
      if (admitted.has(handoff.data.scanId)) return { status: 'DUPLICATE' } as const;
      if (admitted.size >= maxRuns) return { status: 'UNAVAILABLE' } as const;
      admitted.add(handoff.data.scanId);
      return {
        status: 'ACCEPTED',
        scanId: handoff.data.scanId,
        completion: run(handoff.data).catch(() => reconcile),
      } as const;
    },
  };
}
