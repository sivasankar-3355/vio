import { isDeepStrictEqual } from 'node:util';
import type { Request, RequestHandler, Response } from 'express';
import { z } from 'zod';
import { action, hasOperationSnapshot, target, uuid } from '../operation-contracts';
import {
  extractBearerToken,
  type AuthenticatedWorkload,
  type createOperationTokenVerifier,
} from './operation-token';

const operationRequest = z
  .strictObject({ scanId: uuid, action, target })
  .refine((request) => hasOperationSnapshot(request.action, request.target.snapshot));

export function checkOperationScope(context: AuthenticatedWorkload, input: unknown) {
  const operation = operationRequest.safeParse(input);
  if (!operation.success) return 'invalid-request';
  return operation.data.scanId === context.scanId &&
    operation.data.action === context.actions[0] &&
    isDeepStrictEqual(operation.data.target, context.targets[0])
    ? 'matched'
    : 'scope-denied';
}

function deny(response: Response, status: number, code: string, message: string): void {
  response.set('Cache-Control', 'no-store');
  if (status === 401) response.set('WWW-Authenticate', 'Bearer');
  response.status(status).json({ error: { code, message } });
}

export function createWorkloadAuthentication(
  verify: ReturnType<typeof createOperationTokenVerifier>,
  onAuthenticationFailure?: (unavailable: boolean) => Promise<void>,
) {
  const contexts = new WeakMap<Request, AuthenticatedWorkload>();
  const authenticate: RequestHandler = async (request, response, next) => {
    const token = extractBearerToken(request.rawHeaders);
    const result = token ? await verify(token) : undefined;
    if (result?.outcome === 'authenticated') {
      contexts.set(request, result.context);
      next();
      return;
    }
    let unavailable = result?.outcome === 'unavailable';
    try {
      await onAuthenticationFailure?.(unavailable);
    } catch {
      unavailable = true;
    }
    if (unavailable) {
      deny(response, 503, 'AUTHENTICATION_UNAVAILABLE', 'Authentication unavailable');
    } else {
      deny(response, 401, 'AUTHENTICATION_REQUIRED', 'Valid workload credentials required');
    }
  };

  // Use after authenticate. A match still requires independent current-state and OPA authorization.
  const requireCredentialScope =
    (readOperation: (request: Request) => unknown): RequestHandler =>
    (request, response, next) => {
      const context = contexts.get(request);
      if (!context) {
        deny(response, 401, 'AUTHENTICATION_REQUIRED', 'Valid workload credentials required');
        return;
      }
      const scope = checkOperationScope(context, readOperation(request));
      if (scope === 'invalid-request') {
        deny(response, 400, 'VALIDATION_ERROR', 'Invalid operation request');
      } else if (scope === 'scope-denied') {
        deny(response, 403, 'CREDENTIAL_SCOPE_DENIED', 'Operation outside credential scope');
      } else {
        next();
      }
    };

  return {
    authenticate,
    requireCredentialScope,
    contextFor: (request: Request): AuthenticatedWorkload | undefined => contexts.get(request),
  };
}
