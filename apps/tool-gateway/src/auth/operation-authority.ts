import { readFile } from 'node:fs/promises';
import { parseGitHubRepositoryUrl } from '@vio/repository-utils';
import {
  ASSIGNED_SCAN_WORKLOAD,
  ASSIGNMENT_SCAN_STATUSES,
  OPERATION_SCOPE_ROUTE,
  SCAN_ACTION_IDS,
  type OperationScopeRequest,
  type VerifiedScanAssignment,
} from '@vio/shared-types';
import { z } from 'zod';
import { action, snapshot, target, uuid } from '../operation-contracts';
import type { AuthenticatedWorkload } from './operation-token';

const scope = z.strictObject({
  scanId: uuid,
  status: z.enum(ASSIGNMENT_SCAN_STATUSES),
  repository: z
    .strictObject({
      canonicalUrl: z.string().max(200),
      owner: z.string().max(39),
      repository: z.string().max(100),
    })
    .refine((repository) => {
      const canonical = parseGitHubRepositoryUrl(repository.canonicalUrl);
      return (
        canonical?.canonicalUrl === repository.canonicalUrl &&
        canonical.owner === repository.owner &&
        canonical.repository === repository.repository
      );
    }),
  allowedActions: z
    .array(action)
    .min(1)
    .max(SCAN_ACTION_IDS.length)
    .refine((actions) => new Set(actions).size === actions.length),
  snapshot: snapshot.optional(),
  assignmentId: uuid,
  workloadId: z.literal(ASSIGNED_SCAN_WORKLOAD),
  assignmentExpiresAt: z.iso.datetime({ precision: 3 }),
}) satisfies z.ZodType<VerifiedScanAssignment>;

export const operation = z.strictObject({ scanId: uuid, action, target });
type Operation = z.infer<typeof operation>;
export const parseOperationAuthority = (input: unknown) => scope.safeParse(input);

const decision = z.strictObject({
  result: z.discriminatedUnion('allow', [
    z.strictObject({ allow: z.literal(true), reasonCode: z.literal('ALLOWED') }),
    z.strictObject({ allow: z.literal(false), reasonCode: z.literal('DENIED') }),
  ]),
  decision_id: z.uuid().optional(),
});

async function post(url: string, body: unknown, signal: AbortSignal, token?: string) {
  const response = await fetch(url, {
    method: 'POST',
    redirect: 'error',
    signal,
    headers: {
      'content-type': 'application/json',
      ...(token && { authorization: `Bearer ${token}` }),
    },
    body: JSON.stringify(body),
  });
  if (response.status === 403) {
    await response.body?.cancel();
    return { outcome: 'denied' } as const;
  }
  if (
    response.status !== 200 ||
    !response.body ||
    response.headers.get('content-type')?.split(';', 1)[0].trim() !== 'application/json'
  ) {
    await response.body?.cancel();
    throw new Error('Authorization service unavailable');
  }
  const reader = response.body.getReader();
  const bytes = new Uint8Array(4096);
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.length > bytes.length) {
        await reader.cancel();
        throw new Error('Authorization response too large');
      }
      bytes.set(value, size);
      size += value.length;
    }
  } finally {
    reader.releaseLock();
  }
  const data: unknown = JSON.parse(
    new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size)),
  );
  return { outcome: 'ok', data } as const;
}

export async function readOperationAuthority(
  credential: AuthenticatedWorkload,
  request: Operation,
) {
  try {
    const signal = AbortSignal.timeout(3000);
    const token = (
      await readFile('/var/run/vio/bootstrap/vio-api-gateway.token', { encoding: 'utf8', signal })
    ).trim();
    if (token.length > 8192 || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token))
      throw new Error('Invalid projected credential');
    const selector: OperationScopeRequest = {
      assignmentId: credential.assignmentId,
      workloadId: credential.workloadId,
      action: request.action,
    };
    const endpoint = 'http://vio-api-operation-scope.vio-app.svc.cluster.local:3003';
    const response = await post(
      endpoint + OPERATION_SCOPE_ROUTE.replace(':scanId', uuid.parse(credential.scanId)),
      selector,
      signal,
      token,
    );
    if (response.outcome === 'denied') return response;
    return { outcome: 'current', data: response.data } as const;
  } catch {
    return { outcome: 'unavailable' } as const;
  }
}

export async function evaluateOperation(
  credential: AuthenticatedWorkload,
  request: Operation,
  current: VerifiedScanAssignment,
) {
  const { repository, status, allowedActions, snapshot: reference, scanId } = current;
  try {
    const response = await post(
      'http://vio-opa.vio-platform.svc.cluster.local:8181/v1/data/vio/operation/decision',
      {
        input: {
          category: 'operation',
          context: {
            credential,
            request,
            scan: {
              scanId,
              repository,
              status,
              allowedActions,
              ...(reference && { snapshot: reference }),
            },
            assignment: {
              scanId,
              assignmentId: current.assignmentId,
              workloadId: current.workloadId,
              status: 'ACTIVE',
              expiresAt: current.assignmentExpiresAt,
            },
          },
        },
      },
      AbortSignal.timeout(3000),
    );
    if (response.outcome !== 'ok') return 'unavailable';
    return decision.parse(response.data).result.allow ? 'allowed' : 'denied';
  } catch {
    return 'unavailable';
  }
}
