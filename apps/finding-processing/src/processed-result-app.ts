import {
  PROCESSED_RESULT_AUDIENCE,
  PROCESSED_RESULT_ROUTE,
  PROTECTED_SCANNERS,
} from '@vio/shared-types';
import express from 'express';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import type { createArtifactRepository } from './persistence/artifact-repository';
import { scannerReportId } from './persistence/scanner-intake';
import { uuid } from './persistence/schemas';

const caller = z.strictObject({
  username: z.literal('system:serviceaccount:vio-app:orchestrator-agent'),
  audience: z.literal(PROCESSED_RESULT_AUDIENCE),
  scanId: uuid,
  assignmentId: uuid,
});
const context = z.strictObject({
  scanId: uuid,
  executionId: uuid,
  assignmentId: uuid,
  action: z.enum(PROTECTED_SCANNERS).default('sast'),
  attempt: z.int().min(1).max(9),
  status: z.literal('RUNNING'),
  assignmentExpiresAt: z.iso.datetime({ precision: 3 }),
  snapshot: z.strictObject({ artifactId: uuid, commitSha: z.string().regex(/^[a-f0-9]{40}$/) }),
});

/** Unmounted fixture app. Review must independently authenticate peer identity and
 * bind the caller to a trusted scan handoff. A TokenReview identity alone is insufficient. */
export function createProcessedResultApp(
  review: (token: string, audience: typeof PROCESSED_RESULT_AUDIENCE) => Promise<unknown>,
  authorize: (request: { scanId: string; executionId: string }) => Promise<boolean>,
  readScope: (scanId: string, executionId: string) => Promise<unknown>,
  artifacts: Pick<ReturnType<typeof createArtifactRepository>, 'findById'>,
) {
  const app = express();
  app.disable('x-powered-by');
  app.disable('trust proxy');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.get(PROCESSED_RESULT_ROUTE, async (request, response) => {
    response.set('Cache-Control', 'no-store');
    const scan = uuid.safeParse(request.params.scanId);
    const execution = uuid.safeParse(request.params.executionId);
    const auth = request.headersDistinct.authorization ?? [];
    const token =
      auth.length === 1 && auth[0].length <= 8200
        ? /^Bearer ([\w-]+\.[\w-]+\.[\w-]+)$/.exec(auth[0])?.[1]
        : undefined;
    if (
      !scan.success ||
      !execution.success ||
      !token ||
      request.method !== 'GET' ||
      request.originalUrl !==
        PROCESSED_RESULT_ROUTE.replace(':scanId', scan.data).replace(':executionId', execution.data)
    )
      return void response.sendStatus(403);
    try {
      const peer = caller.safeParse(await review(token, PROCESSED_RESULT_AUDIENCE));
      if (
        !peer.success ||
        peer.data.scanId !== scan.data ||
        (await authorize({ scanId: scan.data, executionId: execution.data })) !== true
      )
        return void response.sendStatus(403);
      const scope = context.safeParse(await readScope(scan.data, execution.data));
      if (
        !scope.success ||
        scope.data.scanId !== scan.data ||
        scope.data.executionId !== execution.data ||
        scope.data.assignmentId !== peer.data.assignmentId ||
        Date.parse(scope.data.assignmentExpiresAt) <= Date.now()
      )
        return void response.sendStatus(403);
      const { assignmentId, attempt, snapshot, action } = scope.data;
      const artifact = await artifacts.findById(
        scan.data,
        scannerReportId(execution.data, attempt, action),
      );
      if (
        !artifact ||
        artifact.type !== 'scanner-report' ||
        artifact.workerType !== action ||
        artifact.executionId !== execution.data ||
        artifact.receipt?.assignmentId !== assignmentId ||
        artifact.receipt.attempt !== attempt ||
        !isDeepStrictEqual(artifact.receipt.snapshot, snapshot) ||
        Date.parse(scope.data.assignmentExpiresAt) <= Date.now()
      )
        return void response.sendStatus(404);
      if (!artifact.summary) return void response.sendStatus(404);
      const { outcome, scannedFiles, omittedFiles, findingCount, scannerOutcome } =
        artifact.summary;
      response.json({
        scanId: scan.data,
        executionId: execution.data,
        artifactId: snapshot.artifactId,
        commitSha: snapshot.commitSha,
        outcome,
        scannedFiles,
        omittedFiles,
        findingCount,
        ...(scannerOutcome && { scannerOutcome }),
      });
    } catch {
      response.sendStatus(503);
    }
  });
  app.use((_request, response) => response.sendStatus(404));
  return app;
}
