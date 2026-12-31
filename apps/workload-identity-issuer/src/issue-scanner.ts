import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import {
  OPERATION_TOKEN_ISSUER,
  PROTECTED_SCANNERS,
  WORKER_SERVICE_ACCOUNTS,
  WORKER_TOKEN_ACTIONS,
  WORKER_TOKEN_AUDIENCE,
  WORKER_TOKEN_TYPE,
  type ScannerWorkerAuthority,
} from '@vio/shared-types';
import { SignJWT } from 'jose';
import { z } from 'zod';
import {
  activeWorkerExecution,
  createWorkerBindingVerifier,
  workerBindingRequest,
} from './bootstrap/worker-binding';
import type { loadSigningKeys } from './signing-keys';

const request = workerBindingRequest.extend({ action: z.enum(WORKER_TOKEN_ACTIONS) });
const authority = activeWorkerExecution
  .extend({
    action: z.enum(PROTECTED_SCANNERS),
    serviceAccount: z.enum(['sast-worker', 'sca-worker']),
    assignmentId: z.uuidv4(),
    snapshot: activeWorkerExecution.shape.snapshot.unwrap(),
  })
  .refine(({ action, serviceAccount }) => serviceAccount === WORKER_SERVICE_ACCOUNTS[action]);

export interface ScannerIssuanceContext {
  readonly execution: ScannerWorkerAuthority;
  readonly action: (typeof WORKER_TOKEN_ACTIONS)[number];
  readonly audience: typeof WORKER_TOKEN_AUDIENCE;
}

export function createScannerIssuer(
  keys: Awaited<ReturnType<typeof loadSigningKeys>>,
  read: (executionId: string) => Promise<unknown>,
  authorize: (input: ScannerIssuanceContext) => Promise<boolean>,
  record: (input: ScannerIssuanceContext) => Promise<void>,
  review?: Parameters<typeof createWorkerBindingVerifier>[1],
) {
  return async (bootstrap: unknown, input: unknown): Promise<string | null> => {
    const parsed = request.safeParse(input);
    if (!parsed.success) return null;
    try {
      const { action, ...bindingRequest } = parsed.data;
      const verify = createWorkerBindingVerifier(async (id) => {
        const candidate = authority.parse(await read(id));
        return activeWorkerExecution.strip().parse(candidate);
      }, review);
      const binding = await verify(bootstrap, bindingRequest);
      if (!binding) return null;
      const current = authority.parse(await read(binding.executionId));
      const execution = activeWorkerExecution.strip().parse(current);
      if (!isDeepStrictEqual(execution, binding)) return null;
      const context = { execution: current, action, audience: WORKER_TOKEN_AUDIENCE } as const;
      if ((await authorize(context)) !== true) return null;
      await record(context);
      if (!isDeepStrictEqual(authority.parse(await read(binding.executionId)), current))
        return null;
      const now = Math.floor(Date.now() / 1000);
      const expires = Math.min(now + 60, Math.floor(Date.parse(current.expiresAt) / 1000));
      if (expires <= now) return null;
      return await new SignJWT({ action, binding: current })
        .setIssuer(OPERATION_TOKEN_ISSUER)
        .setAudience(WORKER_TOKEN_AUDIENCE)
        .setSubject(current.serviceAccount)
        .setIssuedAt(now)
        .setExpirationTime(expires)
        .setJti(randomUUID())
        .setProtectedHeader({ alg: 'RS256', typ: WORKER_TOKEN_TYPE, kid: keys.active.kid })
        .sign(keys.activeKey);
    } catch {
      return null;
    }
  };
}
