import { randomUUID } from 'node:crypto';
import { expect, it, vi } from 'vitest';
import { deliverSecurityEvent } from '../src/internal/delivery';

const credential = 'synthetic.audit.token';
const event = () => ({
  type: 'api.authorization',
  action: 'call-api',
  occurredAt: new Date(),
  correlation: { requestId: randomUUID(), eventId: randomUUID() },
  decision: 'ALLOW',
});

it('retries a lost acknowledgement with the same delivery ID, request ID and safe body', async () => {
  const message = {
    ...event(),
    assignmentCredential: 'synthetic-proof',
    authorization: credential,
    resource: { kind: 'scan' as const, scanId: randomUUID(), credentialHash: 'synthetic-hash' },
  };
  const transport = vi
    .fn<typeof fetch>()
    .mockRejectedValueOnce(new Error('lost response'))
    .mockResolvedValueOnce(new Response(null, { status: 204 }));
  await deliverSecurityEvent(message, transport, async () => credential);
  const bodies = transport.mock.calls.map(([, request]) => request?.body);
  expect(bodies).toHaveLength(2);
  expect(bodies[0]).toEqual(bodies[1]);
  expect(JSON.parse(String(bodies[0]))).toMatchObject({ correlation: message.correlation });
  expect(String(bodies[0])).not.toContain('synthetic-proof');
  expect(String(bodies[0])).not.toContain(credential);
  expect(String(bodies[0])).not.toContain('synthetic-hash');
});

it('fails closed on a denial without retrying', async () => {
  const transport = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 403 }));
  await expect(deliverSecurityEvent(event(), transport, async () => credential)).rejects.toThrow(
    /^Authenticated audit delivery unavailable$/,
  );
  expect(transport).toHaveBeenCalledTimes(1);
});
