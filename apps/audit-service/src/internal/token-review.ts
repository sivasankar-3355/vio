import { readFile } from 'node:fs/promises';
import { request } from 'node:https';
import { z } from 'zod';

export const token = z
  .string()
  .max(8192)
  .regex(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/)
  .refine((value) => !/\s/.test(value));

const credentials = '/var/run/vio/kubernetes-api';
const timeoutMs = 3000;
const maxResponseBytes = 32768;

/** Uses only the reviewing Pod's rotating API credential and the cluster's serving CA. */
export async function reviewServiceAccountToken(
  credential: string,
  audience: string,
): Promise<unknown> {
  if (!token.safeParse(credential).success) throw new Error('Invalid bootstrap credential');

  try {
    const signal = AbortSignal.timeout(timeoutMs);
    const [apiTokenFile, ca] = await Promise.all([
      readFile(`${credentials}/token`, { encoding: 'utf8', signal }),
      readFile(`${credentials}/ca.crt`, { signal }),
    ]);
    const apiToken = apiTokenFile.trim();
    if (!token.safeParse(apiToken).success) throw new Error('Invalid reviewer credential');

    const body = JSON.stringify({
      apiVersion: 'authentication.k8s.io/v1',
      kind: 'TokenReview',
      spec: { token: credential, audiences: [audience] },
    });
    return await new Promise<unknown>((resolve, reject) => {
      const req = request(
        'https://kubernetes.default.svc/apis/authentication.k8s.io/v1/tokenreviews',
        {
          method: 'POST',
          ca,
          rejectUnauthorized: true,
          signal,
          headers: {
            Authorization: `Bearer ${apiToken}`,
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(body),
          },
        },
        (response) => {
          if (response.statusCode !== 201) {
            response.destroy();
            reject(new Error('TokenReview request rejected'));
            return;
          }

          const chunks: Buffer[] = [];
          let bytes = 0;
          response.on('error', reject);
          response.on('data', (chunk: Buffer) => {
            bytes += chunk.length;
            if (bytes > maxResponseBytes) {
              response.destroy(new Error('TokenReview response too large'));
              return;
            }
            chunks.push(chunk);
          });
          response.on('end', () => {
            try {
              const payload: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
              resolve(payload);
            } catch {
              reject(new Error('Invalid TokenReview response'));
            }
          });
        },
      );
      req.on('error', reject);
      req.end(body);
    });
  } catch {
    throw new Error('Kubernetes TokenReview unavailable');
  }
}
