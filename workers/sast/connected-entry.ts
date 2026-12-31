import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { setTimeout } from 'node:timers/promises';
import {
  WORKER_ISSUANCE_ROUTE,
  WORKER_RESULT_ROUTE,
  WORKER_SNAPSHOT_ROUTE,
} from '@vio/shared-types';
import { sastExecution } from '@vio/scanner-sdk';
import { z } from 'zod';
import { runAuthorizedSast } from './protected-worker';

const issuer = 'http://vio-sast-issuer.vio-platform.svc.cluster.local:3012';
const receiver = 'http://vio-sast-results.vio-platform.svc.cluster.local:3013';
const readToken = () => readFile('/identity/token', 'utf8');
const claim = sastExecution.extend({ jobUid: z.uuid() });
const issued = z.strictObject({ credential: z.string().max(8192) });

let stage = 'authority handoff';

async function main() {
  const ready = Date.now() + 25000;
  while (
    !(await readFile('/tmp/authorized', 'utf8').then(
      () => true,
      () => false,
    ))
  ) {
    if (Date.now() >= ready) throw new Error('Fixture authority unavailable');
    await setTimeout(250);
  }
  const input = claim.parse(JSON.parse(await readFile('/fixture/execution.json', 'utf8')));
  // No credential is written to a file or emitted to the console.
  let firstIssuedAt = 0;
  let snapshotCredential: string | undefined;
  let resultCredential: string | undefined;
  let report: string | undefined;
  const capture: typeof fetch = async (destination, options) => {
    const url = String(destination);
    if (url === issuer + WORKER_ISSUANCE_ROUTE)
      stage = snapshotCredential ? 'result credential issuance' : 'snapshot credential issuance';
    else if (url === receiver + WORKER_RESULT_ROUTE) stage = 'report submission';
    else stage = 'snapshot read or bounded scan';
    const response = await fetch(destination, options);
    if (!response.ok) console.error(`Fixture received HTTP ${response.status} during ${stage}`);
    if (url === issuer + WORKER_ISSUANCE_ROUTE && response.status === 200) {
      const { credential } = issued.parse(await response.clone().json());
      if (snapshotCredential) resultCredential = credential;
      else {
        snapshotCredential = credential;
        firstIssuedAt = Date.now();
      }
    }
    if (url === receiver + WORKER_RESULT_ROUTE && typeof options?.body === 'string')
      report = options.body;
    return response;
  };
  const receive = async (method: string, path: string, token: string, data?: string) => {
    const response = await fetch(receiver + path, {
      method,
      redirect: 'error',
      signal: AbortSignal.timeout(12000),
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: data,
    });
    const status = response.status;
    await response.body?.cancel();
    return status;
  };
  const path = WORKER_SNAPSHOT_ROUTE.replace(':artifactId', input.artifactId);
  stage = 'missing bootstrap credential';
  const protectedIssue = await fetch(issuer + WORKER_ISSUANCE_ROUTE, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
    headers: { 'content-type': 'application/json' },
    body: '{}',
  });
  assert.equal(protectedIssue.status, 403);
  stage = 'authorized scan and result intake';
  const receipt = await runAuthorizedSast(input, readToken, '/tmp', capture);
  stage = 'artifact and action restrictions';
  assert(snapshotCredential && resultCredential && report);
  assert.equal(
    await receive(
      'GET',
      WORKER_SNAPSHOT_ROUTE.replace(':artifactId', randomUUID()),
      snapshotCredential,
    ),
    403,
  );
  assert.equal(await receive('GET', path, resultCredential), 403);
  assert.equal(await receive('POST', WORKER_RESULT_ROUTE, snapshotCredential, report), 403);
  stage = 'idempotent report retry';
  assert.equal(await receive('POST', WORKER_RESULT_ROUTE, resultCredential, report), 202);
  stage = 'conflicting report';
  const conflict = z.object({ omittedFiles: z.number() }).passthrough().parse(JSON.parse(report));
  assert.equal(
    await receive(
      'POST',
      WORKER_RESULT_ROUTE,
      resultCredential,
      JSON.stringify({
        ...conflict,
        omittedFiles: conflict.omittedFiles + 1,
      }),
    ),
    409,
  );

  stage = 'network isolation';
  for (const url of [
    'http://vio-opa.vio-platform.svc.cluster.local:8181/health/live',
    'http://kubernetes.default.svc.cluster.local:443/',
    'http://vio-sast-dispatcher.vio-platform.svc.cluster.local:3011/',
  ]) {
    await assert.rejects(fetch(url, { redirect: 'error', signal: AbortSignal.timeout(1600) }));
  }

  stage = 'revocation';
  await writeFile('/tmp/receipt.json', JSON.stringify(receipt));
  const deadline = Date.now() + 35000;
  while (Date.now() < deadline) {
    if (
      await readFile('/tmp/complete-fixture', 'utf8').then(
        () => true,
        () => false,
      )
    ) {
      console.log('Connected SAST path passed snapshot, report and network isolation checks.');
      return;
    }
    const requested = await readFile('/tmp/recheck', 'utf8').then(
      () => true,
      () => false,
    );
    if (requested) {
      assert(Date.now() - firstIssuedAt < 55000);
      assert.equal(await receive('GET', path, snapshotCredential), 403);
      assert.equal(await receive('POST', WORKER_RESULT_ROUTE, resultCredential, report), 403);
      console.log(
        'Connected SAST path passed exact snapshot, queue receipt, forbidden routes and revoked-assignment replay checks.',
      );
      return;
    }
    await setTimeout(250);
  }
  throw new Error('Revocation test was not signaled');
}
void main().catch(() => {
  console.error(`Connected worker failed during ${stage}`);
  process.exitCode = 1;
});
