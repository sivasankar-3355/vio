import { describe, expect, it, vi } from 'vitest';
import { createBootstrapAuthenticator } from '../src/internal/bootstrap/authenticate';

const credential = 'header.payload.signature';
const issuer = 'vio-workload-identity-issuer';
const gateway = 'vio-api-gateway';
const id = '51577aa2-bbe9-420e-a95c-7957ff9d44ef';

function successfulReview(namespace: string, account: string, audience: string) {
  return {
    kind: 'TokenReview',
    apiVersion: 'authentication.k8s.io/v1',
    status: {
      authenticated: true,
      audiences: [audience],
      user: {
        username: `system:serviceaccount:${namespace}:${account}`,
        uid: id,
        groups: [
          'system:authenticated',
          'system:serviceaccounts',
          `system:serviceaccounts:${namespace}`,
        ],
        extra: { 'authentication.kubernetes.io/pod-uid': [id] },
      },
    },
  };
}

describe('workload bootstrap authentication', () => {
  it('uses the configured audience and maps a verified ServiceAccount', async () => {
    const review = vi
      .fn()
      .mockResolvedValue(successfulReview('vio-app', 'orchestrator-agent', issuer));
    const authenticate = createBootstrapAuthenticator(issuer, review);

    await expect(authenticate(credential)).resolves.toEqual({
      outcome: 'authenticated',
      workloadId: 'orchestrator',
    });
    expect(review).toHaveBeenCalledExactlyOnceWith(credential, issuer);
  });

  it('maps the issuer to the Gateway bootstrap allowlist', async () => {
    const review = vi
      .fn()
      .mockResolvedValue(successfulReview('vio-platform', 'workload-identity-issuer', gateway));
    await expect(createBootstrapAuthenticator(gateway, review)(credential)).resolves.toEqual({
      outcome: 'authenticated',
      workloadId: 'workload-identity-issuer',
    });
  });

  it.each([null, '', {}, 'Bearer header.payload.signature', 'a.b.c\n', `${'a'.repeat(8192)}.b.c`])(
    'rejects an invalid token without an API call',
    async (token) => {
      const review = vi.fn();
      await expect(createBootstrapAuthenticator(issuer, review)(token)).resolves.toEqual({
        outcome: 'rejected',
      });
      expect(review).not.toHaveBeenCalled();
    },
  );

  it.each([
    ['vio-workers', 'sast-worker'],
    ['vio-app', 'default'],
    ['other', 'orchestrator-agent'],
    ['vio-platform', 'workload-identity-issuer'],
  ])('rejects an unlisted or unapproved identity (%s/%s)', async (namespace, account) => {
    const review = vi.fn().mockResolvedValue(successfulReview(namespace, account, issuer));
    await expect(createBootstrapAuthenticator(issuer, review)(credential)).resolves.toEqual({
      outcome: 'rejected',
    });
  });

  it.each([
    { authenticated: false },
    { audiences: [] },
    { audiences: [gateway] },
    { audiences: issuer },
    { error: 'synthetic review failure' },
    { user: { username: 'system:serviceaccount:vio-app:orchestrator-agent' } },
  ])('denies a review with missing or conflicting evidence', async (override) => {
    const response = successfulReview('vio-app', 'orchestrator-agent', issuer);
    const review = vi
      .fn()
      .mockResolvedValue({ ...response, status: { ...response.status, ...override } });
    await expect(createBootstrapAuthenticator(issuer, review)(credential)).resolves.toEqual({
      outcome: 'rejected',
    });
  });

  it('handles transport errors and invalid response kinds without returning diagnostic details', async () => {
    const review = vi
      .fn()
      .mockRejectedValueOnce(new Error(credential))
      .mockResolvedValueOnce({ kind: 'Status' });
    const authenticate = createBootstrapAuthenticator(issuer, review);
    await expect(authenticate(credential)).resolves.toEqual({ outcome: 'unavailable' });
    await expect(authenticate(credential)).resolves.toEqual({ outcome: 'unavailable' });
  });
});
