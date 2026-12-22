import { randomBytes, randomUUID } from 'node:crypto';
import { OPERATION_TOKEN_AUDIENCE, SCAN_ACTION_IDS } from '@vio/shared-types';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { evaluateCredentialIssuance } from '../src/opa-decision';

const identity = { outcome: 'authenticated', workloadId: 'orchestrator' } as const;
const scanId = randomUUID();
const request = {
  scanId,
  assignmentCredential: randomBytes(32).toString('base64url'),
  audience: OPERATION_TOKEN_AUDIENCE,
  action: 'repository-checkout',
};
const assignment = {
  scanId,
  assignmentId: randomUUID(),
  status: 'INITIALIZING',
  workloadId: 'orchestrator',
  assignmentExpiresAt: new Date(Date.now() + 60_000).toISOString(),
  repository: {
    canonicalUrl: 'https://github.com/fixtures/demo',
    owner: 'fixtures',
    repository: 'demo',
  },
  allowedActions: SCAN_ACTION_IDS,
};

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('OPA issuance decision client', () => {
  it('posts only trusted context to the fixed path and binds the response to that context', async () => {
    const decision_id = randomUUID();
    const fetch = vi
      .fn<typeof globalThis.fetch>()
      .mockResolvedValue(
        Response.json({ result: { allow: true, reasonCode: 'ALLOWED' }, decision_id }),
      );
    vi.stubGlobal('fetch', fetch);
    expect(await evaluateCredentialIssuance(identity, request, assignment)).toMatchObject({
      allow: true,
      decisionId: decision_id,
      input: { scanId, assignment },
    });
    expect(fetch).toHaveBeenCalledOnce();
    const [url, options] = fetch.mock.calls[0];
    expect(url).toBe(
      'http://vio-opa.vio-platform.svc.cluster.local:8181/v1/data/vio/credential_issuance/decision',
    );
    expect(options).toMatchObject({ method: 'POST', redirect: 'error' });
    const body = String(options?.body);
    expect(body).not.toContain(request.assignmentCredential);
    expect(JSON.parse(body)).toEqual({
      input: {
        category: 'credential_issuance',
        context: {
          workloadId: 'orchestrator',
          assignmentStatus: 'ACTIVE',
          assignment,
          scanId,
          audience: OPERATION_TOKEN_AUDIENCE,
          action: 'repository-checkout',
        },
      },
    });
  });

  it('denies before connecting when authorization prerequisites are missing', async () => {
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    expect(
      await evaluateCredentialIssuance(identity, request, { ...assignment, scanId: randomUUID() }),
    ).toMatchObject({ allow: false, reasonCode: 'UNAVAILABLE' });
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each([
    ['explicit deny', () => Response.json({ result: { allow: false, reasonCode: 'DENIED' } })],
    ['missing result', () => Response.json({})],
    [
      'non-boolean allow',
      () => Response.json({ result: { allow: 'true', reasonCode: 'ALLOWED' } }),
    ],
    ['mismatched reason', () => Response.json({ result: { allow: true, reasonCode: 'DENIED' } })],
    [
      'unexpected output',
      () => Response.json({ result: { allow: true, reasonCode: 'ALLOWED', text: 'ignored' } }),
    ],
    [
      'malformed JSON',
      () => new Response('{', { headers: { 'content-type': 'application/json' } }),
    ],
    ['wrong content type', () => new Response('{"result":{"allow":true,"reasonCode":"ALLOWED"}}')],
    [
      'bad HTTP status',
      () => Response.json({ result: { allow: true, reasonCode: 'ALLOWED' } }, { status: 503 }),
    ],
    ['oversized response', () => Response.json({ ignored: 'x'.repeat(4096) })],
    [
      'connection failure',
      () => {
        throw new Error('synthetic transport failure');
      },
    ],
  ] as const)('denies %s', async (_reason, response) => {
    vi.stubGlobal('fetch', vi.fn().mockImplementation(response));
    expect(await evaluateCredentialIssuance(identity, request, assignment)).toMatchObject({
      allow: false,
    });
  });

  it('enforces the same deadline while reading a streaming response', async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      'fetch',
      vi.fn<typeof globalThis.fetch>().mockImplementation(
        async (_url, options) =>
          new Response(
            new ReadableStream({
              start(controller) {
                options?.signal?.addEventListener('abort', () =>
                  controller.error(new Error('deadline')),
                );
              },
            }),
            { headers: { 'content-type': 'application/json' } },
          ),
      ),
    );
    const result = evaluateCredentialIssuance(identity, request, assignment);
    await vi.advanceTimersByTimeAsync(3000);
    expect(await result).toMatchObject({ allow: false, reasonCode: 'UNAVAILABLE' });
  });
});
