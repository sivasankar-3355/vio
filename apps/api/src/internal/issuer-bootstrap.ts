import { WORKER_EXECUTION_READER_AUDIENCE } from '@vio/shared-types';
import { readFile } from 'node:fs/promises';
import { request } from 'node:https';
import type { IncomingMessage } from 'node:http';
import { z } from 'zod';

export const gatewayBootstrapAudience = 'vio-api-gateway';
const token = z
  .string()
  .max(8192)
  .regex(/^[\w-]+\.[\w-]+\.[\w-]+$/)
  .refine((value) => !/\s/.test(value));
const verifiedReview = (
  account: string,
  namespace: string,
  audience: string = gatewayBootstrapAudience,
) =>
  z.object({
    apiVersion: z.literal('authentication.k8s.io/v1'),
    kind: z.literal('TokenReview'),
    status: z.object({
      authenticated: z.literal(true),
      audiences: z
        .array(z.string())
        .refine((audiences) => audiences.length === 1 && audiences[0] === audience),
      error: z.literal('').optional(),
      user: z.object({
        username: z.literal(`system:serviceaccount:${namespace}:${account}`),
        uid: z.uuid(),
        groups: z
          .array(z.string())
          .refine((groups) =>
            [
              'system:authenticated',
              'system:serviceaccounts',
              `system:serviceaccounts:${namespace}`,
            ].every((group) => groups.includes(group)),
          ),
        extra: z.object({ 'authentication.kubernetes.io/pod-uid': z.tuple([z.uuid()]) }),
      }),
    }),
  });

async function readReviewResponse(response: IncomingMessage): Promise<unknown> {
  try {
    if (response.statusCode !== 201) throw new Error('Review unavailable');
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of response) {
      if (!Buffer.isBuffer(chunk)) throw new Error('Invalid review response');
      size += chunk.length;
      if (size > 32768) throw new Error('Oversized review response');
      chunks.push(chunk);
    }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
  } catch {
    response.destroy();
    throw new Error('Review unavailable');
  }
}

async function review(
  callerToken: string,
  audience: string = gatewayBootstrapAudience,
): Promise<unknown> {
  const signal = AbortSignal.timeout(3000);
  const credentials = '/var/run/vio/kubernetes-api';
  const [tokenFile, ca] = await Promise.all([
    readFile(`${credentials}/token`, { encoding: 'utf8', signal }),
    readFile(`${credentials}/ca.crt`, { signal }),
  ]);
  const apiToken = token.parse(tokenFile.trim());
  const body = JSON.stringify({
    apiVersion: 'authentication.k8s.io/v1',
    kind: 'TokenReview',
    spec: { token: callerToken, audiences: [audience] },
  });
  return new Promise<unknown>((resolve, reject) => {
    const req = request(
      'https://kubernetes.default.svc/apis/authentication.k8s.io/v1/tokenreviews',
      {
        method: 'POST',
        signal,
        ca,
        rejectUnauthorized: true,
        headers: {
          authorization: `Bearer ${apiToken}`,
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
        },
      },
      (response) => {
        void readReviewResponse(response).then(resolve, reject);
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

function createVerifier(
  account: string,
  reviewToken: (token: string) => Promise<unknown>,
  namespace = 'vio-platform',
) {
  const response = verifiedReview(account, namespace);
  return async (authorization: readonly string[]) => {
    const match = authorization.length === 1 && /^Bearer ([^\s]+)$/i.exec(authorization[0]);
    const parsed = token.safeParse(match ? match[1] : undefined);
    if (!parsed.success) return 'rejected';
    try {
      return response.safeParse(await reviewToken(parsed.data)).success
        ? 'authenticated'
        : 'rejected';
    } catch {
      return 'unavailable';
    }
  };
}

export function createIssuerBootstrapVerifier(reviewToken = review) {
  return createVerifier('workload-identity-issuer', reviewToken);
}

export function createToolGatewayBootstrapVerifier(reviewToken = review) {
  return createVerifier('tool-gateway', reviewToken);
}

export function createDispatcherBootstrapVerifier(reviewToken = review) {
  return createVerifier('worker-dispatcher', reviewToken);
}

export function createOrchestratorBootstrapVerifier(reviewToken = review) {
  return createVerifier('orchestrator-agent', reviewToken, 'vio-app');
}

export async function reviewExecutionReader(input: unknown, reviewToken = review) {
  const supplied = token.safeParse(input);
  if (!supplied.success) return null;
  const review = await reviewToken(supplied.data, WORKER_EXECUTION_READER_AUDIENCE);
  for (const peer of ['workload-identity-issuer', 'finding-processing'] as const) {
    if (
      verifiedReview(peer, 'vio-platform', WORKER_EXECUTION_READER_AUDIENCE).safeParse(review)
        .success
    )
      return peer;
  }
  return null;
}
