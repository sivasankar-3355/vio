import { randomUUID } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { writeSnapshotArchive } from '@vio/repository-utils';

async function main() {
  const directory = process.argv[2];
  async function* entries() {
    yield {
      path: 'sample.py',
      content: Buffer.from(
        'import subprocess\nsubprocess.run(list_of_arguments, shell=True)\nsubprocess.run(list_of_arguments, shell=False)\ncursor.execute(f"SELECT {column} FROM sample")\ncursor.execute("SELECT value FROM sample WHERE id = ?", (item_id,))\n',
      ),
    };
    yield {
      path: 'sample.ts',
      content: Buffer.from('element.innerHTML = message;\nelement.textContent = message;\n'),
    };
    yield { path: '.semgrepignore', content: Buffer.from('*\n') };
  }
  const { digest, storedBytes } = await writeSnapshotArchive(
    entries(),
    createWriteStream(join(directory, 'input.tar.gz')),
  );
  const execution = {
    scanId: randomUUID(),
    executionId: randomUUID(),
    attempt: 1,
    artifactId: randomUUID(),
    commitSha: 'a'.repeat(40),
  };
  await writeFile(
    join(directory, 'manifest.json'),
    JSON.stringify({ execution, digest, storedBytes }),
  );
}
void main().catch(() => {
  console.error('Failed to prepare isolated fixture');
  process.exitCode = 1;
});
