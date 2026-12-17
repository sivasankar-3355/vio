import { OPERATION_TOKEN_ALGORITHM, OPERATION_TOKEN_MIN_RSA_BITS } from '@vio/shared-types';
import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { open } from 'node:fs/promises';
import { calculateJwkThumbprint } from 'jose';
import type { IssuerConfig } from './config';

const algorithm = OPERATION_TOKEN_ALGORITHM;
const maxKeyBytes = 16384;

interface PublicJwk {
  readonly kty: 'RSA';
  readonly kid: string;
  readonly alg: typeof algorithm;
  readonly use: 'sig';
  readonly n: string;
  readonly e: string;
}

async function readPem(path: string, kind: 'PRIVATE KEY' | 'PUBLIC KEY'): Promise<string> {
  const file = await open(path, 'r');
  try {
    const stat = await file.stat();
    const { mode, size } = stat;
    if (!stat.isFile() || size > maxKeyBytes || (kind === 'PRIVATE KEY' && (mode & 0o137) !== 0)) {
      throw new Error('Invalid key file');
    }
    const input = Buffer.alloc(maxKeyBytes + 1);
    const { bytesRead } = await file.read(input);
    const pem = input.subarray(0, bytesRead).toString('utf8').trim();
    if (
      bytesRead > maxKeyBytes ||
      !new RegExp(
        `^-----BEGIN ${kind}-----\\r?\\n[A-Za-z0-9+/=\\r\\n]+\\r?\\n-----END ${kind}-----$`,
      ).test(pem)
    ) {
      throw new Error('Invalid key encoding');
    }
    return pem;
  } finally {
    await file.close();
  }
}

async function publicJwk(key: KeyObject): Promise<PublicJwk> {
  const length = key.asymmetricKeyDetails?.modulusLength ?? 0;
  if (
    key.type !== 'public' ||
    key.asymmetricKeyType !== 'rsa' ||
    length < OPERATION_TOKEN_MIN_RSA_BITS
  ) {
    throw new Error('Invalid RSA verification key');
  }

  const { kty, n, e } = key.export({ format: 'jwk' });
  if (kty !== 'RSA' || !n || !e) throw new Error('Invalid RSA key parameters');
  const kid = await calculateJwkThumbprint({ kty, n, e }, 'sha256');
  return Object.freeze({ kty, kid, alg: algorithm, use: 'sig', n, e });
}

export async function loadSigningKeys(
  config: Pick<
    IssuerConfig,
    'JWT_ALGORITHM' | 'JWT_SIGNING_KEY_FILE' | 'JWT_VERIFICATION_KEY_FILES'
  >,
) {
  try {
    if (config.JWT_ALGORITHM !== algorithm) throw new Error('Invalid algorithm');
    const activeKey = createPrivateKey(await readPem(config.JWT_SIGNING_KEY_FILE, 'PRIVATE KEY'));
    const active = await publicJwk(createPublicKey(activeKey));
    const keys = [active];
    for (const file of config.JWT_VERIFICATION_KEY_FILES) {
      const key = await publicJwk(createPublicKey(await readPem(file, 'PUBLIC KEY')));
      if (keys.some(({ kid }) => kid === key.kid)) throw new Error('Duplicate verification key');
      keys.push(key);
    }
    return { activeKey, active, jwks: Object.freeze({ keys: Object.freeze(keys) }) };
  } catch {
    throw new Error('Issuer signing keys unavailable');
  }
}
