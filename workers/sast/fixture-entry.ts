import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { scanSnapshot } from './scan';

const manifest = z.strictObject({
  digest: z
    .string()
    .length(64)
    .refine((value) => !/[^0-9a-f]/.test(value)),
  storedBytes: z
    .int()
    .positive()
    .max(16 * 1024 * 1024),
  execution: z.unknown(),
});

async function main() {
  const content: unknown = JSON.parse(await readFile('/fixture/manifest.json', 'utf8'));
  const { execution, ...integrity } = manifest.parse(content);
  const report = await scanSnapshot(
    createReadStream('/fixture/input.tar.gz'),
    integrity,
    execution,
    '/tmp',
  );
  process.stdout.write(JSON.stringify(report) + '\n');
}

void main().catch(() => {
  console.error('SAST fixture could not be verified');
  process.exitCode = 1;
});
