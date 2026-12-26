import { execFile } from 'node:child_process';
import { lstat, mkdir, mkdtemp, realpath, rm } from 'node:fs/promises';
import { join } from 'node:path';
import type { Writable } from 'node:stream';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';
import {
  parseGitHubRepositoryUrl,
  snapshotLimits,
  validateSnapshotPath,
  writeSnapshotArchive,
} from '@vio/repository-utils';

const execute = promisify(execFile);

/** Test harness only. Its origin and scratch are operator-created fixtures, never request fields. */
export async function checkoutFixture(
  canonicalUrl: string,
  trustedFixtureRoot: string,
  destination: Writable,
) {
  const repository = parseGitHubRepositoryUrl(canonicalUrl);
  if (repository?.canonicalUrl !== canonicalUrl) throw new Error('Invalid canonical repository');
  const fixtureRoot = await realpath(trustedFixtureRoot);
  const owner = join(fixtureRoot, repository.owner);
  const origin = join(owner, repository.repository + '.git');
  for (const path of [owner, origin]) {
    if (!(await lstat(path)).isDirectory() || (await realpath(path)) !== path) {
      throw new Error('Invalid fixture origin');
    }
  }

  const workspace = await mkdtemp(join(fixtureRoot, 'checkout-'));
  const database = join(workspace, 'repository.git');
  const signal = AbortSignal.timeout(snapshotLimits.timeoutMs);
  try {
    const template = join(workspace, 'template');
    await mkdir(template);
    async function git(args: string[], maxBuffer = 512 * 1024) {
      const result = await execute(
        '/usr/bin/git',
        [
          '-c',
          'protocol.allow=never',
          '-c',
          'protocol.file.allow=always',
          '-c',
          'http.followRedirects=false',
          '-c',
          'core.hooksPath=/dev/null',
          '-c',
          'credential.helper=',
          ...args,
        ],
        {
          cwd: workspace,
          encoding: 'buffer',
          env: {
            PATH: '/usr/bin:/bin',
            HOME: workspace,
            XDG_CONFIG_HOME: workspace,
            GIT_CONFIG_NOSYSTEM: '1',
            GIT_CONFIG_GLOBAL: '/dev/null',
            GIT_TERMINAL_PROMPT: '0',
            GIT_LFS_SKIP_SMUDGE: '1',
            LC_ALL: 'C',
          },
          maxBuffer,
          signal,
        },
      );
      return result.stdout;
    }
    await git([
      'clone',
      '--bare',
      '--no-local',
      '--no-hardlinks',
      '--depth=1',
      '--no-tags',
      '--single-branch',
      '--template=' + template,
      '--',
      pathToFileURL(origin).href,
      database,
    ]);
    const commitSha = (await git(['--git-dir', database, 'rev-parse', '--verify', 'HEAD^{commit}']))
      .toString()
      .trim();
    if (!/^[0-9a-f]{40}$/.test(commitSha)) throw new Error('Invalid fixture commit');
    const tree = await git(['--git-dir', database, 'ls-tree', '-r', '-l', '-z', commitSha]);
    const entries = tree.toString('latin1').split('\0');
    if (entries.pop() !== '' || entries.length > snapshotLimits.fileCount) {
      throw new Error('Fixture tree exceeds bounds');
    }
    let expanded = 0;
    const files = entries.flatMap((entry) => {
      if (/^160000 commit [0-9a-f]{40} +-[\t]/.test(entry)) return [];
      const match = /^100(?:644|755) blob ([0-9a-f]{40}) +([0-9]+)\t([^\r\n]+)$/.exec(entry);
      if (!match) throw new Error('Unsupported fixture tree entry');
      const [, oid, rawSize, path] = match;
      validateSnapshotPath(path);
      const size = Number(rawSize);
      expanded += size;
      if (size > snapshotLimits.fileBytes || expanded > snapshotLimits.expandedBytes) {
        throw new Error('Fixture tree exceeds bounds');
      }
      return [{ oid, path, size }];
    });
    async function* blobs() {
      for (const { oid, path, size } of files) {
        const content = await git(
          ['--git-dir', database, 'cat-file', 'blob', oid],
          Math.max(size + 1, 8192),
        );
        if (content.length !== size) throw new Error('Unexpected fixture blob size');
        yield { path, content };
      }
    }
    return { repository, commitSha, ...(await writeSnapshotArchive(blobs(), destination, signal)) };
  } catch {
    throw new Error('Fixture checkout failed');
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
}
