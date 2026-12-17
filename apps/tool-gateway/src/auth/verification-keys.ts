import { createPublicKey } from 'node:crypto';
import { OPERATION_TOKEN_ALGORITHM, OPERATION_TOKEN_MIN_RSA_BITS } from '@vio/shared-types';
import {
  calculateJwkThumbprint,
  createLocalJWKSet,
  createRemoteJWKSet,
  customFetch,
  errors,
  type JWTVerifyGetKey,
} from 'jose';
import { z } from 'zod';

const maxJwksBytes = 16384;
export const keyId = z
  .string()
  .length(43)
  .regex(/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/);

function publicParameter(maxLength: number) {
  return z
    .string()
    .min(1)
    .max(maxLength)
    .refine((value) => {
      const bytes = Buffer.from(value, 'base64url');
      return bytes[0] > 0 && bytes.toString('base64url') === value;
    });
}

const jwks = z.strictObject({
  keys: z
    .array(
      z.strictObject({
        kty: z.literal('RSA'),
        alg: z.literal(OPERATION_TOKEN_ALGORITHM),
        use: z.literal('sig'),
        kid: keyId,
        n: publicParameter(1366),
        e: publicParameter(11),
      }),
    )
    .min(1)
    .max(5),
});

class VerificationUnavailable extends Error {
  constructor() {
    super('Verification keys unavailable');
  }
}

async function validateJwks(input: unknown) {
  try {
    const material = jwks.parse(input);
    const seen = new Set<string>();
    for (const key of material.keys) {
      const { kid, kty, n, e } = key;
      if (seen.has(kid) || kid !== (await calculateJwkThumbprint({ kty, n, e }, 'sha256'))) {
        throw new VerificationUnavailable();
      }
      const rsa = createPublicKey({ format: 'jwk', key: { kty, n, e } });
      if (
        rsa.asymmetricKeyType !== 'rsa' ||
        (rsa.asymmetricKeyDetails?.modulusLength ?? 0) < OPERATION_TOKEN_MIN_RSA_BITS
      ) {
        throw new VerificationUnavailable();
      }
      seen.add(kid);
    }
    return material;
  } catch {
    throw new VerificationUnavailable();
  }
}

export async function createLocalVerificationKeys(input: unknown): Promise<JWTVerifyGetKey> {
  return createLocalJWKSet(await validateJwks(input));
}

const cacheOptions = z
  .strictObject({
    timeoutDuration: z.int().min(100).max(5000).default(3000),
    cooldownDuration: z.int().min(1000).max(60000).default(30000),
    cacheMaxAge: z.int().min(1000).max(300000).default(60000),
  })
  .refine(({ cooldownDuration, cacheMaxAge }) => cooldownDuration <= cacheMaxAge);

async function readJwks(response: Response): Promise<unknown> {
  if (response.status !== 200 || !response.body) {
    await response.body?.cancel();
    throw new VerificationUnavailable();
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let size = 0;
  let text = '';
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > maxJwksBytes) throw new VerificationUnavailable();
      text += decoder.decode(chunk.value, { stream: true });
    }
    return JSON.parse(text + decoder.decode()) as unknown;
  } catch {
    await reader.cancel();
    throw new VerificationUnavailable();
  } finally {
    reader.releaseLock();
  }
}

/** Compose only with a deployment-owned issuer URL once application TLS is provisioned. */
export function createRemoteVerificationKeys(
  endpoint: string,
  options: unknown = {},
): JWTVerifyGetKey {
  // A canonical HTTPS DNS destination on the default port with the issuer's exact JWKS path.
  const url = endpoint.length <= 300 ? URL.parse(endpoint) : null;
  const dnsName = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const config = cacheOptions.safeParse(options);
  if (
    !url ||
    url.protocol !== 'https:' ||
    !dnsName.test(url.hostname) ||
    endpoint !== `https://${url.hostname}/.well-known/jwks.json` ||
    !config.success
  ) {
    throw new Error('Invalid issuer JWKS configuration');
  }

  let latestAttempt = -Infinity;
  const remote = createRemoteJWKSet(url, {
    ...config.data,
    [customFetch]: async (destination, init) => {
      const now = performance.now();
      if (now - latestAttempt < config.data.cooldownDuration) {
        throw new VerificationUnavailable();
      }
      latestAttempt = now;
      // jose coalesces concurrent fetches. The attempt cooldown also covers failed fetches.
      const response = await fetch(destination, { ...init, redirect: 'error' });
      const material = await validateJwks(await readJwks(response));
      return Response.json(material);
    },
  });
  return async (protectedHeader, token) => {
    try {
      return await remote(protectedHeader, token);
    } catch (error) {
      if (error instanceof errors.JWKSNoMatchingKey) throw error;
      throw new VerificationUnavailable();
    }
  };
}
