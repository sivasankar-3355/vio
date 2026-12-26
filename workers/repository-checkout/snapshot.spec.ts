import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable, Writable } from 'node:stream';
import { gzipSync, gunzipSync } from 'node:zlib';
import { afterEach, beforeEach, expect, it } from 'vitest';
import {
  extractSnapshotArchive,
  parseGitHubRepositoryUrl,
  snapshotLimits,
  writeSnapshotArchive,
} from '@vio/repository-utils';
import { checkoutFixture } from './fixture-checkout';

let directory: string;
beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'vio-checkout-test-'));
});
afterEach(async () => {
  await rm(directory, { force: true, recursive: true });
});

function collect() {
  const chunks: Buffer[] = [];
  const stream = new Writable({
    write(chunk: Buffer, _encoding, done) {
      chunks.push(chunk);
      done();
    },
  });
  return { stream, bytes: () => Buffer.concat(chunks) };
}

function expected(buffer: Buffer) {
  return { digest: createHash('sha256').update(buffer).digest('hex'), storedBytes: buffer.length };
}

async function archive(path: string, content = Buffer.from('fixture')) {
  const out = collect();
  async function* files() {
    yield { path, content };
  }
  await writeSnapshotArchive(files(), out.stream);
  return out.bytes();
}

it.each([
  'https://github.com.attacker.invalid/o/r',
  'https://127.0.0.1/o/r',
  'https://github.com/o/%2e%2e',
  'https://github.com/o/r?x=1',
  'https://github.com/o/r#x',
  'https://github.com:444/o/r',
  'https://name@github.com/o/r',
  'https://github.com/o/r\n',
  'https://github.com/o/r/../secret',
  'file:///tmp/local',
  'http://github.com/o/r',
  'https://github.com/o//r',
])('rejects a nonapproved Git URL %j', (url) => {
  expect(parseGitHubRepositoryUrl(url)).toBeNull();
});

it('pins the fixture origin default HEAD and archives tracked blobs without invoking checkout filters', async () => {
  const source = join(directory, 'source');
  const owner = join(directory, 'fixture-owner');
  const origin = join(owner, 'fixture.git');
  await mkdir(source);
  await mkdir(owner);
  const git = (...args: string[]) =>
    execFileSync('/usr/bin/git', args, {
      cwd: source,
      env: {
        PATH: '/usr/bin:/bin',
        HOME: directory,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: '/dev/null',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
      .toString()
      .trim();
  git('init', '--initial-branch=fixture-default');
  await writeFile(join(source, 'source.txt'), 'fixture source\n');
  await writeFile(join(source, '.gitattributes'), 'source.txt filter=unconfigured export-ignore\n');
  await writeFile(join(source, 'untracked.txt'), 'excluded');
  git('add', 'source.txt', '.gitattributes');
  git(
    '-c',
    'user.name=Fixture',
    '-c',
    'user.email=fixture@example.invalid',
    'commit',
    '-m',
    'fixture',
  );
  git('clone', '--bare', '--', source, origin);
  const first = collect();
  const second = collect();
  const url = 'https://github.com/fixture-owner/fixture';
  const metadata = await checkoutFixture(url, directory, first.stream);
  expect(parseGitHubRepositoryUrl(url + '.git/')?.canonicalUrl).toBe(url);
  expect(await checkoutFixture(url, directory, second.stream)).toEqual(metadata);
  expect(metadata.commitSha).toBe(git('rev-parse', 'HEAD'));
  expect(first.bytes()).toEqual(second.bytes());
  const extracted = await extractSnapshotArchive(Readable.from(first.bytes()), metadata, directory);
  expect(await readdir(extracted)).toEqual(['.gitattributes', 'source.txt']);
  expect(await readFile(join(extracted, 'source.txt'), 'utf8')).toBe('fixture source\n');

  await symlink('source.txt', join(source, 'unsafe'));
  git('add', 'unsafe');
  git(
    '-c',
    'user.name=Fixture',
    '-c',
    'user.email=fixture@example.invalid',
    'commit',
    '-m',
    'symlink',
  );
  git('push', origin, 'HEAD:fixture-default');
  await expect(checkoutFixture(url, directory, collect().stream)).rejects.toThrow(
    'Fixture checkout failed',
  );
  expect((await readdir(directory)).filter((name) => name.startsWith('checkout-'))).toEqual([]);
});

it.each([
  '../escape',
  '/absolute',
  'unsafe/../escaped',
  'folder\\file',
  '.GIT/config',
  'folder/CON',
  'word.',
])('rejects unsafe archive path %j', async (path) => {
  await expect(archive(path)).rejects.toThrow('INVALID_CONTENT');
});

it.each(['1', '2', '3', '5', '6', 'x'])(
  'rejects an incoming archive with unsafe header type %s',
  async (type) => {
    const bytes = gunzipSync(await archive('safe.txt'));
    bytes.write(type, 156);
    bytes.fill(32, 148, 156);
    const checksum = bytes.subarray(0, 512).reduce((sum, byte) => sum + byte, 0);
    bytes.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148);
    const forged = gzipSync(bytes);
    await expect(
      extractSnapshotArchive(Readable.from(forged), expected(forged), directory),
    ).rejects.toThrow('INVALID_CONTENT');
    expect(await readdir(directory)).toEqual([]);
  },
);

it('rejects traversal supplied in a compressed header and cleans partial extraction on a bad digest', async () => {
  const valid = await archive('nested/payload.txt');
  const forgedTar = gunzipSync(valid);
  forgedTar.write('../escaped.txt', 0);
  const forged = gzipSync(forgedTar);
  await expect(
    extractSnapshotArchive(Readable.from(forged), expected(forged), directory),
  ).rejects.toThrow('INVALID_CONTENT');
  await expect(
    extractSnapshotArchive(
      Readable.from(valid),
      {
        ...expected(valid),
        digest: '0'.repeat(64),
      },
      directory,
    ),
  ).rejects.toThrow('INTEGRITY_MISMATCH');
  expect(await readdir(directory)).toEqual([]);
});

it('bounds files, size and repeated decompressed blocks', async () => {
  await expect(archive('big.bin', Buffer.alloc(snapshotLimits.fileBytes + 1))).rejects.toThrow(
    'SIZE_LIMIT_EXCEEDED',
  );
  async function* repeated() {
    for (let i = 0; i <= snapshotLimits.fileCount; i++)
      yield { path: `file-${i}`, content: Buffer.alloc(0) };
  }
  await expect(writeSnapshotArchive(repeated(), collect().stream)).rejects.toThrow(
    'SIZE_LIMIT_EXCEEDED',
  );
  const bad = gzipSync(Buffer.alloc(snapshotLimits.expandedBytes + 512));
  await expect(
    extractSnapshotArchive(Readable.from(bad), expected(bad), directory),
  ).rejects.toThrow();
  expect(await readdir(directory)).toEqual([]);
});

it('rejects case aliases and file-directory collisions', async () => {
  for (const path of ['FOLDER/second', 'folder', 'folder/first/child']) {
    async function* files() {
      yield { path: 'folder/first', content: Buffer.alloc(0) };
      yield { path, content: Buffer.alloc(0) };
    }
    await expect(writeSnapshotArchive(files(), collect().stream)).rejects.toThrow(
      'INVALID_CONTENT',
    );
  }
});
