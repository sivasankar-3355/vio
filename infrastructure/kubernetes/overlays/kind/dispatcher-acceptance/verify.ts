import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { setTimeout } from 'node:timers/promises';
import { z } from 'zod';
import { buildFixtureJob } from '../../../../../apps/worker-dispatcher/src/worker-jobs';

const context = 'kind-security-lab';
const namespace = 'vio-workers';
const principal = 'system:serviceaccount:vio-platform:worker-dispatcher';
const identities = [
  `--as=${principal}`,
  '--as-group=system:authenticated',
  '--as-group=system:serviceaccounts',
  '--as-group=system:serviceaccounts:vio-platform',
];
const executionId = randomUUID();
const scanId = randomUUID();
const fixtureName = `vio-dispatcher-accept-${executionId.slice(0, 8)}`;
const fixture = buildFixtureJob(
  {
    scanId,
    executionId,
    action: 'repository-checkout',
    workerType: 'repository-checkout',
    repository: {
      canonicalUrl: 'https://github.com/vio-fixture/noop',
      owner: 'vio-fixture',
      repository: 'noop',
    },
    authorizedAt: new Date(),
    expiresAt: new Date(Date.now() + 60000),
    requestingWorkload: 'orchestrator',
    approval: { assignmentId: randomUUID() },
  },
  1,
);
const jobName = fixture.metadata.name;
const pod = fixture.spec.template.spec;
const container = pod.containers[0];
const marker = { 'vio.dev/execution': executionId };
const job = {
  ...fixture,
  spec: {
    ...fixture.spec,
    template: {
      ...fixture.spec.template,
      spec: {
        ...pod,
        volumes: pod.volumes.filter(({ name }) => name === 'scratch'),
        containers: [
          {
            ...container,
            volumeMounts: container.volumeMounts.filter(({ name }) => name === 'scratch'),
          },
        ],
      },
    },
  },
};

const labels = z.record(z.string(), z.string());
const resource = z.object({
  metadata: z.object({ name: z.string(), namespace: z.literal(namespace), uid: z.uuid(), labels }),
  spec: z.record(z.string(), z.unknown()),
});
const ownedPods = z.object({
  items: z.array(
    z.object({
      metadata: resource.shape.metadata.extend({
        ownerReferences: z.array(
          z.object({
            apiVersion: z.literal('batch/v1'),
            kind: z.literal('Job'),
            name: z.string(),
            uid: z.uuid(),
            controller: z.literal(true),
          }),
        ),
      }),
      spec: z.object({
        automountServiceAccountToken: z.literal(false),
        serviceAccountName: z.literal(pod.serviceAccountName),
        volumes: z
          .array(
            z.object({
              name: z.literal('scratch'),
              emptyDir: z.object({ sizeLimit: z.literal('8Mi') }),
            }),
          )
          .length(1),
        containers: z
          .array(
            z.object({
              name: z.literal('worker'),
              image: z.literal(container.image),
              command: z.tuple([z.literal('/bin/true')]),
            }),
          )
          .length(1),
      }),
      status: z.object({ phase: z.enum(['Pending', 'Running', 'Succeeded', 'Failed', 'Unknown']) }),
    }),
  ),
});

function kube(args: string[], input?: unknown, impersonate = false) {
  const result = spawnSync(
    'kubectl',
    ['--context', context, '--request-timeout=9s', ...(impersonate ? identities : []), ...args],
    {
      encoding: 'utf8',
      timeout: 12000,
      ...(input !== undefined && { input: JSON.stringify(input) }),
    },
  );
  return { success: result.status === 0, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

function checked(args: string[], input?: unknown, impersonate = false) {
  const result = kube(args, input, impersonate);
  if (!result.success) throw new Error(result.stderr || 'Kubernetes command failed');
  return result.stdout.trim();
}

function yamlObject(apiVersion: string, kind: string, name: string, ns?: string) {
  return { apiVersion, kind, metadata: { name, ...(ns && { namespace: ns }) } };
}

function same(value: string, expected: unknown) {
  return `${value} == ${JSON.stringify(expected)}`;
}

const constraints = [
  same('object.metadata.name', jobName),
  `object.metadata.labels.all(k, k in ['vio.dev/execution','vio.dev/attempt','vio.dev/worker']) &&
    ${same("object.metadata.labels['vio.dev/execution']", executionId)} &&
    ${same("object.metadata.labels['vio.dev/attempt']", '1')} &&
    ${same("object.metadata.labels['vio.dev/worker']", 'repository-checkout')}`,
  '!has(object.metadata.ownerReferences) && !has(object.metadata.finalizers) && !has(object.metadata.annotations)',
  'object.spec.activeDeadlineSeconds == 60 && object.spec.backoffLimit == 0 && object.spec.parallelism == 1 && object.spec.completions == 1 && !object.spec.suspend && !object.spec.manualSelector',
  '!has(object.spec.managedBy) && !has(object.spec.podFailurePolicy) && !has(object.spec.successPolicy) && !has(object.spec.backoffLimitPerIndex)',
  `object.spec.template.metadata.labels.all(k, k in ['vio.dev/execution','vio.dev/attempt','vio.dev/worker','batch.kubernetes.io/controller-uid','batch.kubernetes.io/job-name','controller-uid','job-name']) &&
    ${same("object.spec.template.metadata.labels['vio.dev/execution']", executionId)} &&
    ${same("object.spec.template.metadata.labels['vio.dev/attempt']", '1')} &&
    ${same("object.spec.template.metadata.labels['vio.dev/worker']", 'repository-checkout')}`,
  "size(object.spec.template.metadata.annotations) == 1 && object.spec.template.metadata.annotations['sidecar.istio.io/inject'] == 'false'",
  `${same('variables.pod.serviceAccountName', pod.serviceAccountName)} && !variables.pod.automountServiceAccountToken && !variables.pod.enableServiceLinks && variables.pod.restartPolicy == 'Never'`,
  '(!has(variables.pod.hostNetwork) || !variables.pod.hostNetwork) && (!has(variables.pod.hostPID) || !variables.pod.hostPID) && (!has(variables.pod.hostIPC) || !variables.pod.hostIPC) && !has(variables.pod.shareProcessNamespace)',
  '!has(variables.pod.imagePullSecrets) && !has(variables.pod.initContainers) && !has(variables.pod.ephemeralContainers) && !has(variables.pod.nodeName) && !has(variables.pod.nodeSelector) && !has(variables.pod.affinity) && !has(variables.pod.tolerations) && !has(variables.pod.runtimeClassName) && !has(variables.pod.priorityClassName)',
  "variables.pod.securityContext.runAsNonRoot && variables.pod.securityContext.runAsUser == 10001 && variables.pod.securityContext.runAsGroup == 10001 && variables.pod.securityContext.fsGroup == 10001 && variables.pod.securityContext.seccompProfile.type == 'RuntimeDefault' && !has(variables.pod.securityContext.sysctls) && !has(variables.pod.securityContext.seLinuxOptions) && !has(variables.pod.securityContext.windowsOptions) && !has(variables.pod.securityContext.supplementalGroups)",
  "size(variables.pod.volumes) == 1 && variables.pod.volumes[0].name == 'scratch' && has(variables.pod.volumes[0].emptyDir) && string(variables.pod.volumes[0].emptyDir.sizeLimit) == '8Mi' && (!has(variables.pod.volumes[0].emptyDir.medium) || variables.pod.volumes[0].emptyDir.medium == '')",
  `size(variables.pod.containers) == 1 && variables.worker.name == 'worker' && ${same('variables.worker.image', container.image)} && ${same('variables.worker.command', container.command)} && ${same('variables.worker.args', container.args)}`,
  '!has(variables.worker.env) && !has(variables.worker.envFrom) && !has(variables.worker.lifecycle) && !has(variables.worker.livenessProbe) && !has(variables.worker.readinessProbe) && !has(variables.worker.startupProbe) && !has(variables.worker.ports) && !has(variables.worker.volumeDevices) && !has(variables.worker.workingDir)',
  "!variables.worker.securityContext.privileged && !variables.worker.securityContext.allowPrivilegeEscalation && variables.worker.securityContext.readOnlyRootFilesystem && variables.worker.securityContext.capabilities.drop == ['ALL'] && !has(variables.worker.securityContext.capabilities.add) && !has(variables.worker.securityContext.runAsUser) && !has(variables.worker.securityContext.runAsGroup) && !has(variables.worker.securityContext.procMount) && !has(variables.worker.securityContext.seLinuxOptions) && !has(variables.worker.securityContext.windowsOptions)",
  "size(variables.worker.volumeMounts) == 1 && variables.worker.volumeMounts[0].name == 'scratch' && variables.worker.volumeMounts[0].mountPath == '/tmp' && !has(variables.worker.volumeMounts[0].subPath) && !has(variables.worker.volumeMounts[0].subPathExpr) && !has(variables.worker.volumeMounts[0].mountPropagation)",
  ...(['requests', 'limits'] as const).map(
    (kind) =>
      `size(variables.worker.resources.${kind}) == 3 && ` +
      Object.entries(container.resources[kind])
        .map(
          ([key, value]) =>
            `string(variables.worker.resources.${kind}[${JSON.stringify(key)}]) == ${JSON.stringify(value)}`,
        )
        .join(' && '),
  ),
];
const admission = [
  {
    ...yamlObject('admissionregistration.k8s.io/v1', 'ValidatingAdmissionPolicy', fixtureName),
    spec: {
      failurePolicy: 'Fail',
      matchConstraints: {
        resourceRules: [
          {
            apiGroups: ['batch'],
            apiVersions: ['v1'],
            operations: ['CREATE'],
            resources: ['jobs'],
            scope: 'Namespaced',
          },
        ],
      },
      matchConditions: [
        {
          name: 'exact-dispatcher',
          expression: `request.namespace == '${namespace}' && request.userInfo.username == '${principal}'`,
        },
      ],
      variables: [
        { name: 'pod', expression: 'object.spec.template.spec' },
        { name: 'worker', expression: 'variables.pod.containers[0]' },
      ],
      validations: constraints.map((expression, index) => ({
        expression,
        message: `No-op fixture constraint ${index + 1} failed`,
      })),
    },
  },
  {
    ...yamlObject(
      'admissionregistration.k8s.io/v1',
      'ValidatingAdmissionPolicyBinding',
      fixtureName,
    ),
    spec: { policyName: fixtureName, validationActions: ['Deny'] },
  },
  {
    ...yamlObject('networking.k8s.io/v1', 'NetworkPolicy', fixtureName, namespace),
    spec: {
      podSelector: { matchLabels: marker },
      policyTypes: ['Ingress', 'Egress'],
      ingress: [],
      egress: [],
    },
  },
];

const permissions = [
  {
    ...yamlObject('rbac.authorization.k8s.io/v1', 'Role', fixtureName, namespace),
    rules: [
      { apiGroups: ['batch'], resources: ['jobs'], verbs: ['create'] },
      {
        apiGroups: ['batch'],
        resources: ['jobs'],
        resourceNames: [jobName],
        verbs: ['get', 'delete'],
      },
      { apiGroups: [''], resources: ['pods'], verbs: ['get', 'list'] },
    ],
  },
  {
    ...yamlObject('rbac.authorization.k8s.io/v1', 'RoleBinding', fixtureName, namespace),
    roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: 'Role', name: fixtureName },
    subjects: [{ kind: 'ServiceAccount', name: 'worker-dispatcher', namespace: 'vio-platform' }],
  },
];

function cloneJob() {
  return structuredClone(job);
}

function expectAdmissionRejection(input: unknown) {
  const result = kube(['create', '--dry-run=server', '-f', '-'], input, true);
  assert(
    !result.success && result.stderr.includes(fixtureName),
    'Off-template Job was not denied by the fixture policy',
  );
}

function parse<T>(shape: z.ZodType<T>, text: string) {
  const input: unknown = JSON.parse(text);
  return shape.parse(input);
}

function checkJobIdentity(record: z.infer<typeof resource>, knownUid?: string) {
  assert.equal(record.metadata.name, jobName);
  assert.equal(record.metadata.labels['vio.dev/execution'], executionId);
  assert.equal(record.metadata.labels['vio.dev/attempt'], '1');
  if (knownUid) assert.equal(record.metadata.uid, knownUid);
}

const list = (items: readonly unknown[]) => ({ apiVersion: 'v1', kind: 'List', items });
const jobStatus = resource.extend({
  status: z.object({
    conditions: z.array(z.object({ type: z.string(), status: z.string() })).optional(),
  }),
});
async function until(check: () => boolean, failure: string) {
  const end = Date.now() + 15000;
  while (!check()) {
    if (Date.now() >= end) throw new Error(failure);
    await setTimeout(500);
  }
}

async function main() {
  assert.equal(
    execFileSync('kubectl', ['config', 'current-context'], {
      encoding: 'utf8',
      timeout: 5000,
    }).trim(),
    context,
  );
  assert(
    execFileSync('kind', ['get', 'clusters'], { encoding: 'utf8', timeout: 5000 })
      .split(/\s+/)
      .includes('security-lab'),
  );
  assert.equal(
    execFileSync('kind', ['get', 'nodes', '--name', 'security-lab'], {
      encoding: 'utf8',
      timeout: 5000,
    }).trim(),
    'security-lab-control-plane',
  );
  assert.equal(checked(['get', 'nodes', '-o', 'name']), 'node/security-lab-control-plane');
  assert.equal(
    checked([
      'get',
      'namespace',
      namespace,
      '-o',
      'jsonpath={.metadata.labels.pod-security\\.kubernetes\\.io/enforce}',
    ]),
    'restricted',
  );
  assert.equal(
    checked([
      'get',
      'namespace',
      namespace,
      '-o',
      'jsonpath={.metadata.labels.istio\\.io/dataplane-mode}',
    ]),
    '',
  );
  const canCreate = () =>
    kube(['auth', 'can-i', 'create', 'jobs.batch', '-n', namespace], undefined, true);
  assert(!canCreate().success, 'Dispatcher already has Job create privileges');
  assert.equal(
    checked([
      'get',
      'jobs,pods',
      '-n',
      namespace,
      '-l',
      `vio.dev/execution=${executionId}`,
      '-o',
      'name',
    ]),
    '',
  );
  assert.equal(
    checked(
      ['get', '-f', '-', '--ignore-not-found', '-o', 'name'],
      list([...admission, ...permissions]),
    ),
    '',
  );
  assert.equal(
    checked(['get', 'networkpolicies', '-n', namespace, '-o', 'name']),
    '',
    'Review existing additive network allowances before the test',
  );
  checked(['create', '--dry-run=server', '-f', '-'], list([...admission, ...permissions]));
  let created = false;
  try {
    checked(['create', '-f', '-'], list(admission));
    checked(['create', '-f', '-'], list(permissions));

    // Wait for both RBAC and admission to become effective before any persisted create.
    const wrong = cloneJob();
    wrong.spec.template.spec.containers[0].command = ['/bin/false'];
    const ready = Date.now() + 15000;
    while (true) {
      const result = kube(['create', '--dry-run=server', '-f', '-'], wrong, true);
      if (!result.success && result.stderr.includes(fixtureName)) break;
      if (Date.now() > ready)
        throw new Error('Fixture admission did not enforce the command allowlist');
      await setTimeout(500);
    }

    for (const [verb, target, ns] of [
      ['list', 'jobs.batch', namespace],
      ['patch', 'jobs.batch', namespace],
      ['create', 'pods', namespace],
      ['get', 'secrets', namespace],
      ['create', 'pods/exec', namespace],
      ['create', 'serviceaccounts/token', namespace],
      ['create', 'rolebindings.rbac.authorization.k8s.io', namespace],
      ['create', 'jobs.batch', 'vio-app'],
      ['delete', 'jobs.batch/foreign-job', namespace],
    ]) {
      assert(
        !kube(['auth', 'can-i', verb, target, '-n', ns], undefined, true).success,
        `Unexpected ${verb} permission on ${target}`,
      );
    }

    const wrongImage = cloneJob();
    wrongImage.spec.template.spec.containers[0].image = 'docker.io/library/busybox:1.37.0';
    const wrongAccount = cloneJob();
    wrongAccount.spec.template.spec.serviceAccountName = 'sast-worker';
    const identityVolume = structuredClone(fixture);
    const wrongName = cloneJob();
    wrongName.metadata.name = `${jobName}-other`;
    const wrongLimit = cloneJob();
    wrongLimit.spec.template.spec.containers[0].resources.limits.memory = '1Gi';
    const wrongEnvironment = cloneJob();
    const withEnvironment = {
      ...wrongEnvironment,
      spec: {
        ...wrongEnvironment.spec,
        template: {
          ...wrongEnvironment.spec.template,
          spec: {
            ...wrongEnvironment.spec.template.spec,
            containers: [
              {
                ...wrongEnvironment.spec.template.spec.containers[0],
                env: [{ name: 'UNAPPROVED', value: 'synthetic' }],
              },
            ],
          },
        },
      },
    };
    for (const input of [
      wrong,
      wrongImage,
      wrongAccount,
      identityVolume,
      wrongName,
      wrongLimit,
      withEnvironment,
    ]) {
      expectAdmissionRejection(input);
    }
    console.log('Denied seven off-template Jobs and all nine out-of-scope RBAC probes.');

    const dryRun = parse(
      resource,
      checked(['create', '--dry-run=server', '-f', '-', '-o', 'json'], job, true),
    );
    created = true;
    const original = parse(resource, checked(['create', '-f', '-', '-o', 'json'], job, true));
    checkJobIdentity(original);
    const duplicate = kube(['create', '-f', '-', '-o', 'json'], job, true);
    assert(
      !duplicate.success && duplicate.stderr.includes('AlreadyExists'),
      'Duplicate create did not return a conflict',
    );
    const lookedUp = parse(
      resource,
      checked(['get', 'job', jobName, '-n', namespace, '-o', 'json'], undefined, true),
    );
    checkJobIdentity(lookedUp, original.metadata.uid);
    assert.deepEqual(lookedUp.spec, original.spec);
    // Kubernetes adds the Job UID to selectors and labels. Nothing else should differ.
    const defaulted = (record: z.infer<typeof resource>) =>
      JSON.stringify(record.spec).replaceAll(record.metadata.uid, '<job-uid>');
    assert.equal(defaulted(original), defaulted(dryRun));
    const checkedNames = checked([
      'get',
      'jobs',
      '-n',
      namespace,
      '-l',
      `vio.dev/execution=${executionId}`,
      '-o',
      'name',
    ]);
    assert.equal(checkedNames, `job.batch/${jobName}`);
    console.log(
      'The duplicate create conflicted; the trusted read retained exactly one Job and the original UID.',
    );

    const end = Date.now() + 65000;
    let succeeded = false;
    while (Date.now() < end) {
      const observed = parse(
        ownedPods,
        checked(
          ['get', 'pods', '-n', namespace, '-l', `vio.dev/execution=${executionId}`, '-o', 'json'],
          undefined,
          true,
        ),
      );
      assert(observed.items.length <= 1, 'Unexpected duplicate Pod');
      if (observed.items.length === 1) {
        const [worker] = observed.items;
        assert.equal(worker.metadata.labels['vio.dev/execution'], executionId);
        assert.equal(worker.metadata.labels['vio.dev/attempt'], '1');
        assert.equal(worker.metadata.ownerReferences.length, 1);
        assert.equal(worker.metadata.ownerReferences[0].name, jobName);
        assert.equal(worker.metadata.ownerReferences[0].uid, original.metadata.uid);
        assert.notEqual(worker.metadata.uid, original.metadata.uid);
        assert.notEqual(worker.status.phase, 'Failed', 'No-op Pod failed');
        if (worker.status.phase === 'Succeeded') {
          succeeded = true;
          break;
        }
      }
      await setTimeout(1000);
    }
    assert(succeeded, 'No-op Pod did not complete inside its deadline');
    await until(() => {
      const current = parse(
        jobStatus,
        checked(['get', 'job', jobName, '-n', namespace, '-o', 'json'], undefined, true),
      );
      checkJobIdentity(current, original.metadata.uid);
      return (
        current.status.conditions?.some(
          ({ type, status }) => type === 'Complete' && status === 'True',
        ) === true
      );
    }, 'No-op Job completion was not recorded');
    console.log(
      'A single token-free, pinned no-op Pod succeeded under the exact Job owner and independent Pod UID.',
    );
    checked(
      ['delete', 'job', jobName, '-n', namespace, '--cascade=foreground', '--wait=false'],
      undefined,
      true,
    );
    await until(
      () =>
        checked([
          'get',
          'jobs,pods',
          '-n',
          namespace,
          '-l',
          `vio.dev/execution=${executionId}`,
          '-o',
          'name',
        ]) === '',
      'Foreground deletion did not clean up the disposable Job and Pod',
    );
    created = false;
  } finally {
    // Revoke RBAC before removing admission, even when workload deletion fails.
    const revoke = kube(
      ['delete', '-f', '-', '--ignore-not-found'],
      list([...permissions].reverse()),
    );
    const removeJob =
      !created ||
      kube([
        'delete',
        'job',
        jobName,
        '-n',
        namespace,
        '--cascade=foreground',
        '--ignore-not-found',
        '--timeout=9s',
      ]).success;
    assert(revoke.success, 'Temporary RBAC cleanup failed; the admission guard remains in place');
    assert(removeJob, 'No-op Job cleanup failed; retaining the admission and isolation guard');
    checked(['delete', '-f', '-', '--ignore-not-found'], list([...admission].reverse()));
    assert(!canCreate().success, 'Dispatcher permission still present after cleanup');
    assert.equal(
      checked([
        'get',
        'jobs,pods',
        '-n',
        namespace,
        '-l',
        `vio.dev/execution=${executionId}`,
        '-o',
        'name',
      ]),
      '',
    );
    assert.equal(
      checked(
        ['get', '-f', '-', '--ignore-not-found', '-o', 'name'],
        list([...admission, ...permissions]),
      ),
      '',
    );
    console.log('Temporary policy, grant and workloads removed.');
  }
}
void main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'Dispatcher acceptance failed');
  process.exitCode = 1;
});
