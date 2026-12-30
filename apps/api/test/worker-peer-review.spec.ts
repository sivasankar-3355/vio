import { randomUUID } from 'node:crypto';
import { expect, it, vi } from 'vitest';
import { WORKER_EXECUTION_READER_AUDIENCE } from '@vio/shared-types';
import {
  createDispatcherBootstrapVerifier,
  reviewExecutionReader,
} from '../src/internal/issuer-bootstrap';
import { createWorkerPeerReviewApp } from '../src/internal/worker-peer-review-app';

function reviewResponse(account: string, audience: string) {
  return {
    apiVersion: 'authentication.k8s.io/v1',
    kind: 'TokenReview',
    status: {
      authenticated: true,
      audiences: [audience],
      user: {
        username: `system:serviceaccount:vio-platform:${account}`,
        uid: randomUUID(),
        groups: [
          'system:authenticated',
          'system:serviceaccounts',
          'system:serviceaccounts:vio-platform',
        ],
        extra: { 'authentication.kubernetes.io/pod-uid': [randomUUID()] },
      },
    },
  };
}

it('authenticates the Dispatcher callback and discloses only the independently reviewed reader identity', async () => {
  const reviewDispatcher = vi.fn(async () =>
    reviewResponse('worker-dispatcher', 'vio-api-gateway'),
  );
  const policy = vi
    .fn<NonNullable<Parameters<typeof createWorkerPeerReviewApp>[1]>>()
    .mockResolvedValue('allowed');
  const reviewed = vi.fn(async () =>
    reviewResponse('finding-processing', WORKER_EXECUTION_READER_AUDIENCE),
  );
  const listener = createWorkerPeerReviewApp(
    createDispatcherBootstrapVerifier(reviewDispatcher),
    policy,
    (value) => reviewExecutionReader(value, reviewed),
  ).listen(0, '127.0.0.1');
  try {
    await new Promise<void>((resolve) => listener.once('listening', resolve));
    const address = listener.address();
    if (typeof address !== 'object' || !address) throw new Error('Test listener unavailable');
    const invoke = (
      token = 'synthetic.dispatcher.token',
      body: unknown = { token: 'synthetic.finding.token' },
    ) =>
      fetch(`http://127.0.0.1:${address.port}/internal/v1/bootstrap/worker-peer/review`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
    expect((await invoke('invalid')).status).toBe(403);
    expect(policy).not.toHaveBeenCalled();
    reviewDispatcher.mockResolvedValueOnce(reviewResponse('tool-gateway', 'vio-api-gateway'));
    expect((await invoke()).status).toBe(403);
    policy.mockResolvedValueOnce('denied');
    expect((await invoke()).status).toBe(403);
    expect(reviewed).not.toHaveBeenCalled();
    expect(
      (await invoke(undefined, { token: 'synthetic.finding.token', caller: 'finding-processing' }))
        .status,
    ).toBe(400);
    reviewed.mockResolvedValueOnce(reviewResponse('finding-processing', 'vio-finding-processing'));
    expect((await invoke()).status).toBe(403);
    reviewed.mockResolvedValueOnce(
      reviewResponse('tool-gateway', WORKER_EXECUTION_READER_AUDIENCE),
    );
    expect((await invoke()).status).toBe(403);
    const allowed = await invoke();
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toEqual({ peer: 'finding-processing' });
    expect(reviewed).toHaveBeenLastCalledWith(
      'synthetic.finding.token',
      WORKER_EXECUTION_READER_AUDIENCE,
    );
  } finally {
    listener.closeAllConnections();
    await new Promise<void>((resolve) => listener.close(() => resolve()));
  }
});
