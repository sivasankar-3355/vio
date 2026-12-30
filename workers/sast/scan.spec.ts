import { randomUUID } from 'node:crypto';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable, Writable } from 'node:stream';
import { writeSnapshotArchive } from '@vio/repository-utils';
import { SAST_VERSION } from '@vio/scanner-sdk';
import { expect, it, vi } from 'vitest';
import { parseSemgrepOutput, scanSnapshot } from './scan';

async function fixture() {
  const chunks: Buffer[] = [];
  const sink = new Writable({
    write(chunk: Buffer, _encoding, done) {
      chunks.push(chunk);
      done();
    },
  });
  async function* files() {
    yield { path: 'sample.ts', content: Buffer.from('fixture') };
    yield { path: '.semgrepignore', content: Buffer.from('*') };
  }
  const integrity = await writeSnapshotArchive(files(), sink);
  return {
    integrity,
    source: Readable.from(chunks),
    execution: {
      scanId: randomUUID(),
      executionId: randomUUID(),
      artifactId: randomUUID(),
      attempt: 1,
      commitSha: 'b'.repeat(40),
    },
  };
}
const good = {
  version: SAST_VERSION,
  errors: [],
  paths: { scanned: ['sample.ts'] },
  results: [
    {
      check_id: 'vio-browser-inner-html',
      path: 'sample.ts',
      start: { line: 2 },
      end: { line: 2 },
      extra: { lines: 'synthetic source secret' },
    },
  ],
};
it('keeps only selected relative paths and safe finding fields', () => {
  const results = parseSemgrepOutput(JSON.stringify(good), new Set(['sample.ts']));
  expect(results).toMatchObject({
    scannedFiles: 1,
    findings: [{ ruleId: 'vio-browser-inner-html', path: 'sample.ts', startLine: 2, endLine: 2 }],
  });
  expect(JSON.stringify(results)).not.toContain('synthetic source secret');
  for (const path of ['../sample.ts', '/sample.ts', 'other.ts', 'sample.ts\n']) {
    expect(() =>
      parseSemgrepOutput(
        JSON.stringify({ ...good, paths: { scanned: [path] } }),
        new Set(['sample.ts']),
      ),
    ).toThrow();
  }
  expect(() => parseSemgrepOutput('{bad}', new Set())).toThrow();
  expect(() => parseSemgrepOutput('x'.repeat(1024 * 1024 + 1), new Set())).toThrow();
});

it('ignores repository scanner config, cleans staging, and distinguishes tool failure', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'vio-sast-test-'));
  try {
    const first = await fixture();
    const executor = vi.fn(async (path: string) => {
      expect(await readdir(path)).toEqual(['sample.ts']);
      return { status: 'ok', output: JSON.stringify(good) } as const;
    });
    expect(
      await scanSnapshot(first.source, first.integrity, first.execution, scratch, executor),
    ).toMatchObject({ outcome: 'partial', scannedFiles: 1, omittedFiles: 1 });
    const second = await fixture();
    expect(
      await scanSnapshot(second.source, second.integrity, second.execution, scratch, async () => ({
        status: 'deadline',
      })),
    ).toMatchObject({ outcome: 'deadline', findings: [] });
    const third = await fixture();
    await expect(
      scanSnapshot(
        third.source,
        { ...third.integrity, digest: 'c'.repeat(64) },
        third.execution,
        scratch,
        executor,
      ),
    ).rejects.toThrow();
    expect(executor).toHaveBeenCalledTimes(1);
    expect(await readdir(scratch)).toEqual([]);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});
