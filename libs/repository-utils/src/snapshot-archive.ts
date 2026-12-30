import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdir, mkdtemp, open, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { Readable, Transform, type Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip, createGzip } from 'node:zlib';

export const snapshotLimits = Object.freeze({
  storedBytes: 16 * 1024 * 1024,
  expandedBytes: 32 * 1024 * 1024,
  fileBytes: 2 * 1024 * 1024,
  fileCount: 2_000,
  timeoutMs: 30_000,
});

export class SnapshotArchiveError extends Error {
  constructor(readonly code: 'SIZE_LIMIT_EXCEEDED' | 'INVALID_CONTENT' | 'INTEGRITY_MISMATCH') {
    super(code);
  }
}

function invalid(): never {
  throw new SnapshotArchiveError('INVALID_CONTENT');
}

function bounded(count: number, limit: number): void {
  if (!Number.isSafeInteger(count) || count < 0 || count > limit) {
    throw new SnapshotArchiveError('SIZE_LIMIT_EXCEEDED');
  }
}

export function validateSnapshotPath(path: string): void {
  if (
    !path ||
    path.length > 100 ||
    path
      .split('/')
      .some(
        (segment) =>
          !/^[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]*[A-Za-z0-9_-])?$/.test(segment) ||
          /^\.+$|^\.git$|^git~\d|^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(segment),
      )
  )
    invalid();
}

const blockSize = 512;
const zero = Buffer.alloc(blockSize);
const padding = (size: number) => (blockSize - (size % blockSize)) % blockSize;

function header(path: string, size: number): Buffer {
  const bytes = Buffer.alloc(blockSize);
  bytes.write(path, 0, 100, 'ascii');
  bytes.write('0000644\0', 100);
  bytes.write('0000000\0', 108);
  bytes.write('0000000\0', 116);
  bytes.write(size.toString(8).padStart(11, '0') + '\0', 124);
  bytes.write('00000000000\0', 136);
  bytes.fill(32, 148, 156);
  bytes[156] = 48;
  bytes.write('ustar\0', 257);
  bytes.write('00', 263);
  const checksum = bytes.reduce((sum, byte) => sum + byte, 0);
  bytes.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148);
  return bytes;
}

function archiveAccounting() {
  const nodes = new Map<string, { path: string; file: boolean }>();
  let fileCount = 0;
  let expandedBytes = 0;
  return {
    add(path: string, size: number) {
      validateSnapshotPath(path);
      bounded(size, snapshotLimits.fileBytes);
      bounded(++fileCount, snapshotLimits.fileCount);
      expandedBytes += size;
      bounded(expandedBytes, snapshotLimits.expandedBytes);
      const parts = path.split('/');
      for (let index = 1; index <= parts.length; index++) {
        const name = parts.slice(0, index).join('/');
        const key = name.toLowerCase();
        const previous = nodes.get(key);
        const file = index === parts.length;
        if (previous && (previous.path !== name || previous.file || file)) invalid();
        nodes.set(key, { path: name, file });
      }
    },
    result: () => ({ fileCount, expandedBytes }),
  };
}

export function snapshotIntegrity(expectedDigest?: string, expectedBytes?: number) {
  const hash = createHash('sha256');
  let storedBytes = 0;
  let digest: string | undefined;
  const stream = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      try {
        storedBytes += chunk.length;
        bounded(storedBytes, snapshotLimits.storedBytes);
        if (expectedBytes !== undefined && storedBytes > expectedBytes) {
          throw new SnapshotArchiveError('INTEGRITY_MISMATCH');
        }
        hash.update(chunk);
        callback(null, chunk);
      } catch (error) {
        callback(error instanceof Error ? error : new Error('Snapshot stream failed'));
      }
    },
    flush(callback) {
      digest = hash.digest('hex');
      if (
        (expectedDigest !== undefined && digest !== expectedDigest) ||
        (expectedBytes !== undefined && storedBytes !== expectedBytes)
      ) {
        callback(new SnapshotArchiveError('INTEGRITY_MISMATCH'));
        return;
      }
      callback();
    },
  });
  return {
    stream,
    result() {
      if (digest === undefined) throw new Error('Snapshot integrity stream did not finish');
      return { digest, storedBytes };
    },
  };
}

export async function writeSnapshotArchive(
  files: AsyncIterable<{ path: string; content: Buffer }>,
  destination: Writable,
  signal = AbortSignal.timeout(snapshotLimits.timeoutMs),
) {
  const accounting = archiveAccounting();
  const integrity = snapshotIntegrity();
  async function* archive() {
    for await (const { path, content } of files) {
      signal.throwIfAborted();
      accounting.add(path, content.length);
      yield header(path, content.length);
      yield content;
      yield zero.subarray(0, padding(content.length));
    }
    yield zero;
    yield zero;
  }
  await pipeline(Readable.from(archive()), createGzip(), integrity.stream, destination, { signal });
  return { ...accounting.result(), ...integrity.result() };
}

async function readArchive(
  source: Readable,
  expected: { digest: string; storedBytes: number },
  onFile?: (path: string, bytes: Buffer) => void | Promise<void>,
) {
  if (!/^[0-9a-f]{64}$/.test(expected.digest)) invalid();
  bounded(expected.storedBytes, snapshotLimits.storedBytes);
  const integrity = snapshotIntegrity(expected.digest, expected.storedBytes);
  const accounting = archiveAccounting();
  await pipeline(
    source,
    integrity.stream,
    createGunzip(),
    async (chunks: AsyncIterable<Buffer>) => {
      let pending = Buffer.alloc(0);
      let entry: { path: string; size: number } | undefined;
      let endBlocks = 0;
      for await (const chunk of chunks) {
        pending = Buffer.concat([pending, chunk]);
        while (pending.length >= (entry ? entry.size + padding(entry.size) : blockSize)) {
          if (entry) {
            const { path, size } = entry;
            const end = size + padding(size);
            if (!pending.subarray(size, end).equals(zero.subarray(0, end - size))) invalid();
            await onFile?.(path, pending.subarray(0, size));
            pending = pending.subarray(end);
            entry = undefined;
            continue;
          }
          const raw = pending.subarray(0, blockSize);
          pending = pending.subarray(blockSize);
          if (raw.equals(zero)) {
            if (++endBlocks > 2) invalid();
            continue;
          }
          if (endBlocks) invalid();
          const path = raw.subarray(0, 100).toString('latin1').split('\0')[0];
          const octalSize = raw.subarray(124, 135).toString('latin1');
          if (raw[135] !== 0 || !/^[0-7]{11}$/.test(octalSize)) invalid();
          const size = Number.parseInt(octalSize, 8);
          accounting.add(path, size);
          // Accept only the regular-file USTAR subset we write. No links, devices,
          // GNU/PAX extensions, aliased paths, arbitrary metadata, or extra members.
          if (!raw.equals(header(path, size))) invalid();
          entry = { path, size };
        }
      }
      if (pending.length || entry || endBlocks !== 2) invalid();
    },
    { signal: AbortSignal.timeout(snapshotLimits.timeoutMs) },
  );
  return { ...integrity.result(), ...accounting.result() };
}

export function inspectSnapshotArchive(
  source: Readable,
  expected: { digest: string; storedBytes: number },
) {
  return readArchive(source, expected);
}

/** Visit bounded entries in private staging. Publish derived data only after integrity succeeds. */
export function visitSnapshotArchive(
  source: Readable,
  expected: { digest: string; storedBytes: number },
  visit: (path: string, bytes: Buffer) => void | Promise<void>,
) {
  return readArchive(source, expected, visit);
}

export async function extractSnapshotArchive(
  source: Readable,
  expected: { digest: string; storedBytes: number },
  trustedScratch: string,
) {
  const directory = await mkdtemp(join(trustedScratch, 'vio-snapshot-'));
  try {
    await readArchive(source, expected, async (path, bytes) => {
      const destination = join(directory, path);
      await mkdir(dirname(destination), { recursive: true, mode: 0o700 });
      const file = await open(
        destination,
        constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
        0o600,
      );
      try {
        await file.writeFile(bytes);
      } finally {
        await file.close();
      }
    });
    return directory;
  } catch (error) {
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}
