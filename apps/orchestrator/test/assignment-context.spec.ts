import { randomBytes, randomUUID } from 'node:crypto';
import { expect, it, vi } from 'vitest';
import { createAssignmentContext } from '../src/assignment-context';

it('builds requests from one trusted handoff and allows only an action proposal', () => {
  const scanId = randomUUID();
  const assignmentCredential = randomBytes(32).toString('base64url');
  const assignmentExpiresAt = new Date(Date.now() + 60_000);
  const handoff = {
    scanId,
    assignmentCredential,
    assignmentExpiresAt: assignmentExpiresAt.toISOString(),
  };
  const build = createAssignmentContext(handoff);
  handoff.scanId = randomUUID();
  expect(JSON.stringify(build)).toBeUndefined();
  expect(build({ action: 'sast' })).toEqual({
    scanId,
    assignmentCredential,
    audience: 'vio-tool-gateway',
    action: 'sast',
  });
  for (const injection of [
    { action: 'sast', scanId: randomUUID() },
    { action: 'sast', assignmentCredential: 'fake' },
    { action: 'sast', audience: 'different-service' },
    { action: '*' },
  ]) {
    expect(() => build(injection)).toThrow('Operation request unavailable');
  }

  const clock = vi.spyOn(Date, 'now').mockReturnValue(assignmentExpiresAt.getTime());
  try {
    expect(() => build({ action: 'sast' })).toThrow('Operation request unavailable');
    expect(() => createAssignmentContext(handoff)).toThrow('Scan assignment unavailable');
  } finally {
    clock.mockRestore();
  }
});
