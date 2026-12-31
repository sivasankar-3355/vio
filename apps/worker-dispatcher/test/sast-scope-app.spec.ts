import { randomUUID } from 'node:crypto';
import { RESULT_RECONCILIATION_ROUTE, type SastWorkerAuthority } from '@vio/shared-types';
import { expect, it, vi } from 'vitest';
import { createSastScopeApp } from '../src/sast-scope-app';

it('requires the reviewed peer and exact execution policy before disclosing a current binding', async () => {
  const actual: SastWorkerAuthority = {
    scanId: randomUUID(),
    executionId: randomUUID(),
    assignmentId: randomUUID(),
    attempt: 1,
    serviceAccount: 'sast-worker',
    action: 'sast',
    podUid: randomUUID(),
    jobUid: randomUUID(),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    snapshot: { artifactId: randomUUID(), commitSha: 'a'.repeat(40) },
  };
  const lookup = vi.fn(async (id: string) => (id === actual.executionId ? actual : null));
  const review = vi
    .fn<NonNullable<Parameters<typeof createSastScopeApp>[1]>>()
    .mockResolvedValue('finding-processing');
  const authorize = vi
    .fn<NonNullable<Parameters<typeof createSastScopeApp>[2]>>()
    .mockResolvedValue(true);
  const reconcile = vi.fn(async () => ({ ...actual, status: 'COMPLETED' }));
  const app = createSastScopeApp(lookup, review, authorize, reconcile);
  const listener = app.listen(0, '127.0.0.1');
  try {
    await new Promise<void>((resolve) => listener.once('listening', resolve));
    const addr = listener.address();
    if (!addr || typeof addr !== 'object') throw new Error('Fixture listener unavailable');
    const post = (id = actual.executionId, token = 'synthetic.peer.token') =>
      fetch(`http://127.0.0.1:${addr.port}/internal/v1/executions/${id}/worker/scope`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}` },
      });
    expect((await post(actual.executionId, 'invalid')).status).toBe(403);
    expect(review).not.toHaveBeenCalled();
    review.mockResolvedValueOnce(null);
    expect((await post()).status).toBe(403);
    expect(authorize).not.toHaveBeenCalled();
    authorize.mockResolvedValueOnce(false);
    expect((await post()).status).toBe(403);
    expect(lookup).not.toHaveBeenCalled();
    expect((await post(randomUUID())).status).toBe(403);
    review.mockRejectedValueOnce(new Error('Fixture reviewer unavailable'));
    expect((await post()).status).toBe(503);
    const allowed = await post();
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toEqual(actual);
    expect(authorize).toHaveBeenLastCalledWith('finding-processing', actual.executionId);
    lookup.mockResolvedValueOnce({ ...actual, expiresAt: new Date().toISOString() });
    expect((await post()).status).toBe(403);
    const terminalRoute = () =>
      fetch(
        `http://127.0.0.1:${addr.port}` +
          RESULT_RECONCILIATION_ROUTE.replace(':executionId', actual.executionId),
        {
          method: 'POST',
          headers: { authorization: 'Bearer synthetic.peer.token' },
        },
      );
    review.mockResolvedValueOnce('workload-identity-issuer');
    expect((await terminalRoute()).status).toBe(403);
    authorize.mockResolvedValueOnce(false);
    expect((await terminalRoute()).status).toBe(403);
    expect(reconcile).not.toHaveBeenCalled();
    expect((await terminalRoute()).status).toBe(200);
    expect(authorize).toHaveBeenLastCalledWith(
      'finding-processing',
      actual.executionId,
      RESULT_RECONCILIATION_ROUTE,
    );
  } finally {
    listener.closeAllConnections();
    await new Promise<void>((resolve) => listener.close(() => resolve()));
  }
});
