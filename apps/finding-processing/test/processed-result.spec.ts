import { randomUUID } from 'node:crypto';
import { PROCESSED_RESULT_ROUTE, PROCESSED_RESULT_AUDIENCE } from '@vio/shared-types';
import { expect, it, vi } from 'vitest';
import { createProcessedResultApp } from '../src/processed-result-app';

it('discloses only bounded aligned coverage after peer, assignment and policy verification', async () => {
  const scanId = randomUUID();
  const executionId = randomUUID();
  const assignmentId = randomUUID();
  const snapshot = { artifactId: randomUUID(), commitSha: 'a'.repeat(40) };
  const expiresAt = new Date(Date.now() + 60_000);
  const peer = {
    scanId,
    assignmentId,
    audience: PROCESSED_RESULT_AUDIENCE,
    username: 'system:serviceaccount:vio-app:orchestrator-agent',
  };
  const readScope = vi.fn(async () => ({
    scanId,
    executionId,
    assignmentId,
    attempt: 1,
    status: 'RUNNING',
    snapshot,
    assignmentExpiresAt: expiresAt.toISOString(),
  }));
  const review = vi.fn(async () => peer);
  const authorize = vi.fn(async () => true);
  const summary = {
    outcome: 'partial',
    scannedFiles: 2,
    omittedFiles: 1,
    findingCount: 3,
  } as const;
  const findById = vi
    .fn<Parameters<typeof createProcessedResultApp>[3]['findById']>()
    .mockResolvedValue({
      scanId,
      executionId,
      artifactId: randomUUID(),
      status: 'DELETED',
      workerType: 'sast',
      type: 'scanner-report',
      createdAt: new Date(),
      updatedAt: new Date(),
      receipt: {
        assignmentId,
        attempt: 1,
        snapshot,
        jobUid: randomUUID(),
        podUid: randomUUID(),
        expiresAt: expiresAt.toISOString(),
        acceptedAt: new Date(),
      },
      summary,
    });
  const listener = createProcessedResultApp(review, authorize, readScope, { findById }).listen(
    0,
    '127.0.0.1',
  );
  try {
    await new Promise<void>((resolve) => listener.once('listening', resolve));
    const address = listener.address();
    if (!address || typeof address !== 'object') throw new Error('Missing listener');
    const url =
      `http://127.0.0.1:${address.port}` +
      PROCESSED_RESULT_ROUTE.replace(':scanId', scanId).replace(':executionId', executionId);
    const get = () => fetch(url, { headers: { authorization: 'Bearer fixture.bound.token' } });
    expect((await fetch(url)).status).toBe(403);
    review.mockResolvedValueOnce({ ...peer, audience: 'wrong' });
    expect((await get()).status).toBe(403);
    review.mockResolvedValueOnce({ ...peer, scanId: randomUUID() });
    expect((await get()).status).toBe(403);
    expect(authorize).not.toHaveBeenCalled();
    authorize.mockResolvedValueOnce(false);
    expect((await get()).status).toBe(403);
    expect(readScope).not.toHaveBeenCalled();
    const current = await readScope();
    readScope.mockResolvedValueOnce({ ...current, assignmentId: randomUUID() });
    expect((await get()).status).toBe(403);
    expect(findById).not.toHaveBeenCalled();
    readScope.mockRejectedValueOnce(new Error('private dependency error'));
    expect((await get()).status).toBe(503);
    findById.mockResolvedValueOnce(null);
    expect((await get()).status).toBe(404);
    const response = await get();
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ...snapshot, scanId, executionId, ...summary });
  } finally {
    listener.closeAllConnections();
    await new Promise<void>((resolve) => listener.close(() => resolve()));
  }
});
