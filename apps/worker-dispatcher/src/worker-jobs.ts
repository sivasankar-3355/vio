import { isDeepStrictEqual } from 'node:util';
import { WORKER_SERVICE_ACCOUNTS, type WorkerJobReference } from '@vio/shared-types';
import { z } from 'zod';
import { dispatchGrant, executionId, type DispatchGrant } from './dispatch-contracts';

export const workerNamespace = 'vio-workers';
export const fixtureDeadlineSeconds = 60;
export const attemptNumber = z.number().int().min(1).max(9);
const fixtureImage =
  'docker.io/library/busybox:1.37.0@sha256:049bef498eca568213ceea298e0548f7c0fdf95aa5fd4e5e69688b8fc4b723a4';

export function workerJobName(id: string, attempt: number) {
  return `vio-${executionId.parse(id)}-a${attemptNumber.parse(attempt)}`;
}

export function buildFixtureJob(input: DispatchGrant, attempt: number) {
  const grant = dispatchGrant.parse(input);
  const name = workerJobName(grant.executionId, attempt);
  const labels = {
    'vio.dev/execution': grant.executionId,
    'vio.dev/attempt': String(attempt),
    'vio.dev/worker': grant.workerType,
  };
  return {
    apiVersion: 'batch/v1',
    kind: 'Job',
    metadata: { namespace: workerNamespace, name, labels },
    spec: {
      activeDeadlineSeconds: fixtureDeadlineSeconds,
      backoffLimit: 0,
      parallelism: 1,
      completions: 1,
      template: {
        metadata: { labels, annotations: { 'sidecar.istio.io/inject': 'false' } },
        spec: {
          serviceAccountName: WORKER_SERVICE_ACCOUNTS[grant.workerType],
          automountServiceAccountToken: false,
          enableServiceLinks: false,
          restartPolicy: 'Never',
          securityContext: {
            runAsNonRoot: true,
            runAsUser: 10001,
            runAsGroup: 10001,
            fsGroup: 10001,
            seccompProfile: { type: 'RuntimeDefault' },
          },
          volumes: [
            { name: 'scratch', emptyDir: { sizeLimit: '8Mi' } },
            {
              name: 'identity',
              projected: {
                sources: [
                  {
                    serviceAccountToken: {
                      audience: 'vio-workload-identity-issuer',
                      expirationSeconds: 600,
                      path: 'token',
                    },
                  },
                ],
              },
            },
          ],
          containers: [
            {
              name: 'worker',
              image: fixtureImage,
              command: ['/bin/true'],
              args: [grant.executionId, grant.scanId, String(attempt)],
              securityContext: {
                privileged: false,
                allowPrivilegeEscalation: false,
                readOnlyRootFilesystem: true,
                capabilities: { drop: ['ALL'] },
              },
              volumeMounts: [
                { name: 'scratch', mountPath: '/tmp' },
                { name: 'identity', mountPath: '/var/run/vio/bootstrap/worker', readOnly: true },
              ],
              resources: {
                requests: { cpu: '10m', memory: '8Mi', 'ephemeral-storage': '8Mi' },
                limits: { cpu: '100m', memory: '32Mi', 'ephemeral-storage': '16Mi' },
              },
            },
          ],
        },
      },
    },
  };
}

export type FixtureJob = ReturnType<typeof buildFixtureJob>;

const labels = z.record(z.string(), z.string());
const jobMetadata = z.object({
  namespace: z.literal(workerNamespace),
  name: z.string(),
  uid: z.uuid(),
  labels,
  deletionTimestamp: z.never().optional(),
});
const podObservation = z.object({
  apiVersion: z.literal('v1'),
  kind: z.literal('Pod'),
  metadata: z.object({
    namespace: z.literal(workerNamespace),
    name: z.string().min(1),
    uid: z.uuidv4(),
    labels,
    deletionTimestamp: z.never().optional(),
    ownerReferences: z.tuple([
      z.object({
        apiVersion: z.literal('batch/v1'),
        kind: z.literal('Job'),
        name: z.string(),
        uid: z.uuid(),
        controller: z.literal(true),
      }),
    ]),
  }),
  spec: z.object({ serviceAccountName: z.string() }),
  status: z.object({ phase: z.literal('Running') }),
});

function matchesLabels(actual: Record<string, string>, desired: Record<string, string>) {
  return Object.entries(desired).every(([name, value]) => actual[name] === value);
}

/** Fixture observations must come from trusted API reads, never from queue data or a Pod request. */
const jobObservation = z.object({
  apiVersion: z.literal('batch/v1'),
  kind: z.literal('Job'),
  metadata: jobMetadata,
  spec: z.unknown(),
});

export function observeCreatedJob(expected: FixtureJob, response: unknown) {
  const job = jobObservation.safeParse(response);
  if (
    !job.success ||
    job.data.metadata.name !== expected.metadata.name ||
    !matchesLabels(job.data.metadata.labels, expected.metadata.labels) ||
    !isDeepStrictEqual(job.data.spec, expected.spec)
  )
    return null;
  return { namespace: workerNamespace, name: job.data.metadata.name, uid: job.data.metadata.uid };
}

export function observeWorker(
  expected: FixtureJob,
  jobUid: string,
  observedJob: unknown,
  observedPod: unknown,
): WorkerJobReference | null {
  const job = observeCreatedJob(expected, observedJob);
  const pod = podObservation.safeParse(observedPod);
  if (!job || job.uid !== jobUid || !pod.success) return null;
  const owner = pod.data.metadata.ownerReferences[0];
  if (
    owner.name !== job.name ||
    owner.uid !== job.uid ||
    !matchesLabels(pod.data.metadata.labels, expected.metadata.labels) ||
    pod.data.spec.serviceAccountName !== expected.spec.template.spec.serviceAccountName
  )
    return null;
  return { ...job, podUid: pod.data.metadata.uid };
}
