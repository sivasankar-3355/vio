import express from 'express';
import {
  WORKER_RESULT_ROUTE,
  WORKER_SNAPSHOT_ROUTE,
  type ScannerWorkerAuthority,
  type WorkerTokenAction,
} from '@vio/shared-types';
import { SAST_MAX_REPORT_BYTES } from '@vio/scanner-sdk';
import type { createSnapshotStreams } from './persistence/snapshot-streams';
import { ScannerIntakeError } from './persistence/scanner-intake';
import type { createScannerWorkerAuthorizer } from './scanner-worker-auth';

type Audit = (action: WorkerTokenAction, worker: ScannerWorkerAuthority) => Promise<void>;

export function createScannerWorkerApp(
  verify: ReturnType<typeof createScannerWorkerAuthorizer>,
  audit: Audit,
  snapshots: Pick<ReturnType<typeof createSnapshotStreams>, 'describeForWorker' | 'download'>,
  intake: (worker: ScannerWorkerAuthority, input: unknown) => Promise<string>,
) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('trust proxy');
  app.enable('strict routing');
  app.enable('case sensitive routing');

  const authenticated = new WeakMap<express.Request, ScannerWorkerAuthority>();

  function authorized(action: WorkerTokenAction): express.RequestHandler {
    return async (request, response, next) => {
      response.set('Cache-Control', 'no-store');
      const values = request.headersDistinct.authorization ?? [];
      const token = values.length === 1 ? /^Bearer ([^\s]+)$/.exec(values[0])?.[1] : undefined;
      const worker = await verify(token, action);
      if (!worker) return void response.sendStatus(403);
      authenticated.set(request, worker);
      next();
    };
  }

  app.get(WORKER_SNAPSHOT_ROUTE, authorized('snapshot:read'), async (request, response) => {
    const worker = authenticated.get(request);
    if (!worker) return void response.sendStatus(403);
    const path = WORKER_SNAPSHOT_ROUTE.replace(':artifactId', worker.snapshot.artifactId);
    if (request.method !== 'GET' || request.originalUrl !== path)
      return void response.sendStatus(403);
    const metadata = await snapshots.describeForWorker(worker, worker.snapshot.artifactId);
    await audit('snapshot:read', worker);
    response.set({
      'Content-Type': 'application/gzip',
      'Content-Length': String(metadata.storedBytes),
      'X-Vio-SHA256': metadata.digest,
      'X-Vio-Commit': metadata.commitSha,
    });
    await snapshots.download(worker, worker.snapshot.artifactId, response);
  });

  app.post(
    WORKER_RESULT_ROUTE,
    authorized('result:submit'),
    express.json({ limit: SAST_MAX_REPORT_BYTES, inflate: false }),
    async (request, response) => {
      if (request.originalUrl !== WORKER_RESULT_ROUTE) return void response.sendStatus(404);
      if (!request.is('application/json')) return void response.sendStatus(415);
      const worker = authenticated.get(request);
      if (!worker) return void response.sendStatus(403);
      await audit('result:submit', worker);
      const artifactId = await intake(worker, request.body);
      response.status(202).json({ artifactId });
    },
  );

  const errors: express.ErrorRequestHandler = (error: unknown, _request, response, _next) => {
    if (response.headersSent) return void response.destroy();
    if (error instanceof ScannerIntakeError) {
      response.sendStatus(
        { invalid: 400, denied: 403, conflict: 409, unavailable: 503 }[error.code],
      );
      return;
    }
    if (
      error &&
      typeof error === 'object' &&
      'status' in error &&
      (error.status === 400 || error.status === 413 || error.status === 415)
    ) {
      response.sendStatus(error.status);
      return;
    }
    response.sendStatus(503);
  };
  app.use(errors);
  app.use((_request, response) => response.sendStatus(404));
  return app;
}
