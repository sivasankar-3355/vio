import { randomBytes, randomUUID } from 'node:crypto';
import { expect, it, vi } from 'vitest';
import { authorizeInitiation } from '../src/initiation-authorization';

it('requires authenticated sender, independent current scope and explicit API allow', async () => {
  const handoff = {
    scanId: randomUUID(),
    assignmentCredential: randomBytes(32).toString('base64url'),
    assignmentExpiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const current = {
    scanId: handoff.scanId,
    assignmentId: randomUUID(),
    workloadId: 'orchestrator',
    status: 'ACTIVE',
    scanStatus: 'INITIALIZING',
    expiresAt: handoff.assignmentExpiresAt,
  };
  const verify = vi
    .fn<NonNullable<Parameters<typeof authorizeInitiation>[0]['verify']>>()
    .mockResolvedValueOnce('denied')
    .mockResolvedValue('verified');
  const readCurrent = vi
    .fn<Parameters<typeof authorizeInitiation>[0]['readCurrent']>()
    .mockResolvedValueOnce({ ...current, scanId: randomUUID() })
    .mockResolvedValueOnce(undefined)
    .mockResolvedValue(current);
  const evaluate = vi
    .fn<NonNullable<Parameters<typeof authorizeInitiation>[0]['evaluate']>>()
    .mockResolvedValueOnce('unavailable')
    .mockResolvedValueOnce('denied')
    .mockResolvedValue('allowed');
  const recordEvent = vi
    .fn<Parameters<typeof authorizeInitiation>[0]['recordEvent']>()
    .mockResolvedValue(undefined);
  const check = () =>
    authorizeInitiation(
      { verify, readCurrent, evaluate, recordEvent },
      'fixture.gateway.token',
      handoff,
    );
  expect(await check()).toBe('denied');
  expect(readCurrent).not.toHaveBeenCalled();
  expect(await check()).toBe('denied');
  expect(await check()).toBe('unavailable');
  expect(evaluate).not.toHaveBeenCalled();
  expect(await check()).toBe('unavailable');
  expect(await check()).toBe('denied');
  expect(await check()).toBe('allowed');
  expect(evaluate).toHaveBeenLastCalledWith(current);
  expect(recordEvent).toHaveBeenLastCalledWith(
    expect.objectContaining({
      producer: { workloadId: 'orchestrator', component: 'orchestrator' },
      type: 'api.authorization',
      action: 'call-api',
      decision: 'ALLOW',
    }),
  );
  expect(JSON.stringify([...evaluate.mock.calls, ...recordEvent.mock.calls])).not.toContain(
    handoff.assignmentCredential,
  );
  recordEvent.mockRejectedValueOnce(new Error('Audit unavailable'));
  expect(await check()).toBe('unavailable');
});
