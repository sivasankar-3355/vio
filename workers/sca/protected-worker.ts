import { readFile } from 'node:fs/promises';
import { runAuthorizedScanner } from '../protected-snapshot';
import { scanDependencies } from './scan';

/** Explicit composition only. Start after mesh, audit and worker-release gates pass. */
export function runAuthorizedSca(execution: unknown, approvedDatabase: unknown, scratch: string) {
  return runAuthorizedScanner(
    execution,
    () =>
      readFile('/var/run/vio/bootstrap/worker/token', {
        encoding: 'utf8',
        signal: AbortSignal.timeout(1000),
      }),
    scratch,
    (source, integrity, scope, directory) =>
      scanDependencies(source, integrity, scope, directory, approvedDatabase),
  );
}
