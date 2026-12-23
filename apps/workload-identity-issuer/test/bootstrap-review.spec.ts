import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { Writable } from 'node:stream';
import { GATEWAY_BOOTSTRAP_REVIEW_ROUTE } from '@vio/shared-types';
import pino from 'pino';
import { expect, it, vi } from 'vitest';
import { createGatewayBootstrapReviewApp } from '../src/bootstrap/review-app';

const gatewayToken = 'synthetic.gateway.token';
const agentToken = 'synthetic.orchestrator.token';

function result(account: string, audience: string) {
  return {
    apiVersion: 'authentication.k8s.io/v1',
    kind: 'TokenReview',
    status: {
      authenticated: true,
      audiences: [audience],
      user: {
        username: `system:serviceaccount:vio-app:${account}`,
        uid: randomUUID(),
        groups: [
          'system:authenticated',
          'system:serviceaccounts',
          'system:serviceaccounts:vio-app',
        ],
        extra: { 'authentication.kubernetes.io/pod-uid': [randomUUID()] },
      },
    },
  };
}

it('checks both audiences and both callers and keeps review credentials out of logs', async () => {
  const log: string[] = [];
  const logger = pino(
    new Writable({
      write(chunk, _encoding, done) {
        log.push(String(chunk));
        done();
      },
    }),
  );
  const review = vi.fn(async (token: string, audience: string): Promise<unknown> => {
    if (token === agentToken) return result('orchestrator-agent', audience);
    return result('api-gateway', audience);
  });
  const app = createGatewayBootstrapReviewApp(logger, review);
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Expected port');
    const post = (path = GATEWAY_BOOTSTRAP_REVIEW_ROUTE, credential = agentToken) =>
      fetch(`http://127.0.0.1:${address.port}${path}`, {
        method: 'POST',
        headers: { authorization: `Bearer ${credential}`, 'content-type': 'application/json' },
        body: JSON.stringify({ gatewayToken }),
      });
    const accepted = await post();
    expect(accepted.status).toBe(204);
    expect(await accepted.text()).toBe('');
    expect(review.mock.calls).toEqual([
      [agentToken, 'vio-workload-identity-issuer'],
      [gatewayToken, 'vio-orchestrator'],
    ]);

    expect((await post('/internal/v1/tokens')).status).toBe(404);
    expect((await post(undefined, gatewayToken)).status).toBe(401);
    review.mockResolvedValueOnce(result('orchestrator-agent', 'vio-api-gateway'));
    expect((await post()).status).toBe(401);
    review
      .mockResolvedValueOnce(result('orchestrator-agent', 'vio-workload-identity-issuer'))
      .mockResolvedValueOnce(result('api-gateway', 'vio-api-gateway'));
    expect((await post()).status).toBe(403);
    review.mockRejectedValueOnce(new Error(gatewayToken));
    expect((await post()).status).toBe(503);
    expect(log.join('')).not.toMatch(/synthetic\.(gateway|orchestrator)\.token/);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
