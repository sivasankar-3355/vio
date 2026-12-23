import { randomUUID } from 'node:crypto';
import { expect, it, vi } from 'vitest';
import { createWorkerBindingVerifier } from '../src/bootstrap/worker-binding';

it('accepts only exact pod-bound worker identity and rejects inactive or unavailable execution authority', async () => {
  const request = {
    executionId: randomUUID(),
    scanId: randomUUID(),
    jobUid: randomUUID(),
    attempt: 1,
  };
  const active = {
    ...request,
    podUid: randomUUID(),
    serviceAccount: 'sast-worker',
    action: 'sast',
    snapshot: { commitSha: 'a'.repeat(40), artifactId: randomUUID() },
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const identity = {
    username: 'system:serviceaccount:vio-workers:sast-worker',
    uid: randomUUID(),
    groups: [
      'system:authenticated',
      'system:serviceaccounts',
      'system:serviceaccounts:vio-workers',
    ],
    extra: { 'authentication.kubernetes.io/pod-uid': [active.podUid] },
  };
  const response = {
    apiVersion: 'authentication.k8s.io/v1',
    kind: 'TokenReview',
    status: { authenticated: true, audiences: ['vio-workload-identity-issuer'], user: identity },
  };
  const review = vi.fn(async (): Promise<unknown> => response);
  const read = vi.fn(async (): Promise<unknown> => active);
  const verify = createWorkerBindingVerifier(read, review);
  const token = 'synthetic.worker.credential';
  expect(await verify(token, request)).toEqual(active);
  expect(review).toHaveBeenCalledWith(token, 'vio-workload-identity-issuer');
  for (const input of [
    { ...request, scanId: randomUUID() },
    { ...request, jobUid: randomUUID() },
    { ...request, attempt: 2 },
    { ...request, executionId: randomUUID() },
    { ...request, assignmentCredential: token },
  ])
    expect(await verify(token, input)).toBeNull();
  for (const user of [
    { ...identity, username: 'system:serviceaccount:vio-workers:sca-worker' },
    { ...identity, extra: { 'authentication.kubernetes.io/pod-uid': [randomUUID()] } },
    { ...identity, extra: {} },
  ]) {
    review.mockResolvedValueOnce({ ...response, status: { ...response.status, user } });
    expect(await verify(token, request)).toBeNull();
  }
  review.mockResolvedValueOnce({
    ...response,
    status: { ...response.status, audiences: ['vio-api-gateway'] },
  });
  expect(await verify(token, request)).toBeNull();
  for (const state of [null, { ...active, expiresAt: new Date().toISOString() }]) {
    read.mockResolvedValueOnce(state);
    expect(await verify(token, request)).toBeNull();
  }
  review.mockRejectedValueOnce(new Error('unavailable'));
  expect(await verify(token, request)).toBeNull();
  read.mockRejectedValueOnce(new Error('unavailable'));
  expect(await verify(token, request)).toBeNull();
});
