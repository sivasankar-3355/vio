import { randomUUID } from 'node:crypto';
import { expect, it } from 'vitest';
import { matchesWorkerSnapshot } from '../src/worker-snapshot-access';

it('requires current execution binding and exact artifact ownership', () => {
  const claims = {
    executionId: randomUUID(),
    scanId: randomUUID(),
    attempt: 1,
    serviceAccount: 'sast-worker',
    jobUid: randomUUID(),
    podUid: randomUUID(),
  };
  const snapshot = { artifactId: randomUUID(), commitSha: 'a'.repeat(40) };
  const active = {
    ...claims,
    snapshot,
    action: 'sast',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  } as const;
  const artifact = {
    ...snapshot,
    scanId: claims.scanId,
    type: 'repository-snapshot',
    status: 'AVAILABLE',
  } as const;
  expect(matchesWorkerSnapshot(claims, active, artifact)).toBe(true);
  expect(matchesWorkerSnapshot(claims, null, artifact)).toBe(false);
  expect(
    matchesWorkerSnapshot(claims, { ...active, expiresAt: new Date().toISOString() }, artifact),
  ).toBe(false);
  expect(matchesWorkerSnapshot({ ...claims, podUid: randomUUID() }, active, artifact)).toBe(false);
  expect(matchesWorkerSnapshot(claims, active, { ...artifact, scanId: randomUUID() })).toBe(false);
  expect(matchesWorkerSnapshot(claims, active, { ...artifact, artifactId: randomUUID() })).toBe(
    false,
  );
});
