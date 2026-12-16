import { generateKeyPair } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { promisify } from 'node:util';

async function generate(directory) {
  await mkdir(directory, { mode: 0o700 });
  const { privateKey, publicKey } = await promisify(generateKeyPair)('rsa', {
    modulusLength: 3072,
    privateKeyEncoding: { format: 'pem', type: 'pkcs8' },
    publicKeyEncoding: { format: 'pem', type: 'spki' },
  });
  await writeFile(join(directory, 'signing.pem'), privateKey, { mode: 0o600, flag: 'wx' });
  await writeFile(join(directory, 'verification.pem'), publicKey, { mode: 0o644, flag: 'wx' });
}

const directory = process.argv[2];
if (process.argv.length !== 3 || !directory) {
  console.error('Supply one new, ignored directory for local issuer keys.');
  process.exitCode = 1;
} else {
  await generate(directory).catch(() => {
    console.error('Key generation failed. Use a new directory with a writable parent.');
    process.exitCode = 1;
  });
}
