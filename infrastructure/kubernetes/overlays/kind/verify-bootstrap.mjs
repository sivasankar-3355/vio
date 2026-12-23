import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { setTimeout } from 'node:timers/promises';

const context = 'kind-security-lab';
const image =
  'docker.io/library/node:22.20.0-alpine3.21@sha256:f40aebdd0c1959821ab6d72daecafb2cd1d4c9a958e9952c1d71b84d4458f875';
const issuer = 'vio-workload-identity-issuer';
const gateway = 'vio-api-gateway';
const orchestrator = 'vio-orchestrator';
const suffix = randomUUID().slice(0, 8);
const apiDir = '/var/run/vio/kubernetes-api';
const bootstrapDir = '/var/run/vio/bootstrap';
const workDir = '/verify';

function run(args, input) {
  const result = spawnSync('kubectl', ['--context', context, ...args], {
    input,
    encoding: 'utf8',
    timeout: 90_000,
  });
  if (result.status !== 0) {
    // Exec can carry credentials through stdin or stdout. Never print its captured output.
    const detail = args.includes('exec') ? '' : result.stderr.trim();
    throw new Error(`kubectl ${args[0]} failed${detail ? `: ${detail}` : ''}`);
  }
  return result.stdout;
}

assert.equal(run(['config', 'current-context']).trim(), context);
const apiServer = JSON.parse(
  run(['-n', 'kube-system', 'get', 'pods', '-l', 'component=kube-apiserver', '-o', 'json']),
);
const flags = apiServer.items[0].spec.containers[0].command;
const apiAudience =
  flags
    .find((flag) => flag.startsWith('--api-audiences='))
    ?.split('=')[1]
    .split(',')[0] ??
  flags.find((flag) => flag.startsWith('--service-account-issuer='))?.split('=')[1];
assert.ok(apiAudience);
assert.ok(![issuer, gateway, orchestrator].includes(apiAudience));

const namespaces = ['vio-app', 'vio-platform', 'vio-workers'];
const accounts = [];
for (const namespace of namespaces) {
  const { items } = JSON.parse(run(['-n', namespace, 'get', 'sa', '-o', 'json']));
  for (const account of items.filter(({ metadata }) => metadata.name !== 'default')) {
    assert.equal(account.automountServiceAccountToken, false);
    accounts.push([namespace, account.metadata.name]);
  }
}
// The Gateway controller adds the approved waypoint account after bootstrap.
assert.equal(
  accounts.filter(([ns, sa]) => ns !== 'vio-platform' || sa !== 'opa-waypoint').length,
  20,
);

const reviewerAccounts = ['vio-app/api-gateway', 'vio-platform/workload-identity-issuer'];
const namespacedChecks = [
  ['get', 'secrets'],
  ['list', 'secrets'],
  ['watch', 'secrets'],
  ['get', 'pods'],
  ['create', 'pods'],
  ['create', 'pods', '--subresource=exec'],
  ['create', 'jobs.batch'],
  ['delete', 'jobs.batch'],
  ['create', 'serviceaccounts', '--subresource=token'],
  ['create', 'rolebindings.rbac.authorization.k8s.io'],
  ['patch', 'roles.rbac.authorization.k8s.io'],
];
const clusterChecks = [
  ['create', 'tokenreviews.authentication.k8s.io'],
  ['create', 'clusterrolebindings.rbac.authorization.k8s.io'],
  ['patch', 'clusterroles.rbac.authorization.k8s.io'],
  ['*', '*'],
];
let decisions = 0;
for (const [namespace, name] of accounts) {
  const identity = [
    `--as=system:serviceaccount:${namespace}:${name}`,
    '--as-group=system:authenticated',
    '--as-group=system:serviceaccounts',
    `--as-group=system:serviceaccounts:${namespace}`,
  ];
  const checks = [
    ...clusterChecks.map((check) => [namespace, ...check]),
    ...namespaces.flatMap((target) => namespacedChecks.map((check) => [target, ...check])),
  ];
  for (const [target, verb, resource, ...options] of checks) {
    const args = ['-n', target, ...identity, 'auth', 'can-i', verb, resource, ...options];
    const result = spawnSync('kubectl', ['--context', context, ...args], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    const allowed =
      resource.startsWith('tokenreviews') && reviewerAccounts.includes(`${namespace}/${name}`);
    assert.equal(
      result.stdout?.trim(),
      allowed ? 'yes' : 'no',
      `${namespace}/${name} in ${target}: ${verb} ${resource} ${options.join(' ')}`,
    );
    assert.equal(result.status, allowed ? 0 : 1);
    decisions++;
  }
}
console.log(
  `RBAC: ${decisions} effective decisions passed for ${accounts.length} workloads across ${namespaces.length} Vio namespaces.`,
);

const podFor = (namespace, account, audiences, apiCredential) => {
  const token = (audience, path) => ({
    serviceAccountToken: { audience, path, expirationSeconds: 600 },
  });
  const volumes = [{ name: 'verify', emptyDir: { medium: 'Memory', sizeLimit: '1Mi' } }];
  const mounts = [{ name: 'verify', mountPath: workDir }];
  if (apiCredential) {
    volumes.push({
      name: 'kubernetes-api',
      projected: {
        sources: [
          token(apiAudience, 'token'),
          { configMap: { name: 'kube-root-ca.crt', items: [{ key: 'ca.crt', path: 'ca.crt' }] } },
        ],
      },
    });
    mounts.push({ name: 'kubernetes-api', mountPath: apiDir, readOnly: true });
  }
  if (audiences.length) {
    volumes.push({
      name: 'bootstrap',
      projected: { sources: audiences.map((audience) => token(audience, `${audience}.token`)) },
    });
    mounts.push({ name: 'bootstrap', mountPath: bootstrapDir, readOnly: true });
  }
  return {
    apiVersion: 'v1',
    kind: 'Pod',
    metadata: { name: `verify-bootstrap-${account}-${suffix}`, namespace },
    spec: {
      serviceAccountName: account,
      automountServiceAccountToken: false,
      restartPolicy: 'Never',
      activeDeadlineSeconds: 300,
      terminationGracePeriodSeconds: 1,
      securityContext: {
        runAsNonRoot: true,
        runAsUser: 1000,
        seccompProfile: { type: 'RuntimeDefault' },
      },
      containers: [
        {
          name: 'probe',
          image,
          imagePullPolicy: 'Never',
          command: ['node', '-e', 'setTimeout(() => {}, 300000)'],
          securityContext: {
            readOnlyRootFilesystem: true,
            allowPrivilegeEscalation: false,
            capabilities: { drop: ['ALL'] },
          },
          resources: {
            requests: { cpu: '15m', memory: '24Mi' },
            limits: { cpu: '250m', memory: '96Mi' },
          },
          volumeMounts: mounts,
        },
      ],
      volumes,
    },
  };
};

const api = podFor('vio-app', 'api-gateway', [orchestrator], true);
const identityIssuer = podFor('vio-platform', 'workload-identity-issuer', [gateway], true);
const agent = podFor('vio-app', 'orchestrator-agent', [issuer], false);
// An API credential on this disposable Pod verifies denial with a real non-reviewer identity.
const worker = podFor('vio-workers', 'sast-worker', [issuer], true);
const created = [];
const target = (pod) => ['-n', pod.metadata.namespace];
const exec = (pod, args, input) =>
  run([...target(pod), 'exec', '-i', pod.metadata.name, '--', ...args], input);
const tokenAt = (pod, path) => exec(pod, ['cat', path]).trim();
const loadReviewer = (pod) => {
  for (const file of ['authenticate.js', 'token-review.js']) {
    const source = readFileSync(
      new URL(`../../../../dist/apps/workload-identity-issuer/bootstrap/${file}`, import.meta.url),
    );
    exec(
      pod,
      [
        'node',
        '-e',
        'process.stdin.pipe(require("node:fs").createWriteStream(process.argv[1]))',
        `${workDir}/${file}`,
      ],
      source,
    );
  }
};
const reviewInPod = `
const {readFileSync} = require('node:fs');
const {createBootstrapAuthenticator} = require('/verify/authenticate.js');
const {reviewServiceAccountToken} = require('/verify/token-review.js');
const {audience, token} = JSON.parse(readFileSync(0, 'utf8'));
createBootstrapAuthenticator(audience, reviewServiceAccountToken)(token)
  .then(result => process.stdout.write(JSON.stringify(result)));
`;
const review = (pod, audience, token) =>
  JSON.parse(exec(pod, ['node', '-e', reviewInPod], JSON.stringify({ audience, token })));

const directReview = `
const fs = require('node:fs');
const https = require('node:https');
const input = JSON.parse(fs.readFileSync(0,'utf8'));
const token = input.asCaller ? input.token : fs.readFileSync('/var/run/vio/kubernetes-api/token','utf8').trim();
const req = https.request('https://kubernetes.default.svc/apis/authentication.k8s.io/v1/tokenreviews', {
  method:'POST', ca:fs.readFileSync('/var/run/vio/kubernetes-api/ca.crt'),
  headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
  signal:AbortSignal.timeout(5000),
}, res => { res.resume(); process.stdout.write(String(res.statusCode)); });
req.on('error', () => { process.exitCode = 1; });
req.end(JSON.stringify({apiVersion:'authentication.k8s.io/v1',kind:'TokenReview',
  spec:{audiences:[input.audience],token:input.token}}));
`;

try {
  for (const pod of [api, identityIssuer, agent, worker]) {
    run(['create', '-f', '-'], JSON.stringify(pod));
    created.push(pod);
  }
  for (const pod of created) {
    run([
      ...target(pod),
      'wait',
      '--for=condition=Ready',
      `pod/${pod.metadata.name}`,
      '--timeout=75s',
    ]);
    exec(pod, ['test', '!', '-e', '/var/run/secrets/kubernetes.io/serviceaccount/token']);
  }
  loadReviewer(api);
  loadReviewer(identityIssuer);
  const issuerToken = tokenAt(identityIssuer, `${bootstrapDir}/${gateway}.token`);
  const agentToken = tokenAt(agent, `${bootstrapDir}/${issuer}.token`);
  const workerToken = tokenAt(worker, `${bootstrapDir}/${issuer}.token`);
  const outgoingToken = tokenAt(api, `${bootstrapDir}/${orchestrator}.token`);
  const apiToken = tokenAt(api, `${apiDir}/token`);
  for (const [token, audience] of [
    [issuerToken, gateway],
    [agentToken, issuer],
    [outgoingToken, orchestrator],
    [apiToken, apiAudience],
  ]) {
    // Decode only for testing projection metadata. Production identity comes from TokenReview.
    const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    assert.deepEqual(claims.aud, [audience]);
    assert.ok(
      Number.isInteger(claims.exp) && Number.isInteger(claims.iat) && claims.exp > claims.iat,
    );
    console.log(
      `Projection audience ${audience}, issued lifetime ${claims.exp - claims.iat}s (requested 600s).`,
    );
  }
  assert.deepEqual(review(api, gateway, issuerToken), {
    outcome: 'authenticated',
    workloadId: 'workload-identity-issuer',
  });
  assert.deepEqual(review(identityIssuer, issuer, agentToken), {
    outcome: 'authenticated',
    workloadId: 'orchestrator',
  });
  for (const token of [issuerToken, workerToken, apiToken, outgoingToken, 'e30.e30.c2ln']) {
    assert.deepEqual(review(identityIssuer, issuer, token), { outcome: 'rejected' });
  }
  assert.equal(
    exec(
      worker,
      ['node', '-e', directReview],
      JSON.stringify({ audience: issuer, token: agentToken }),
    ),
    '403',
  );
  assert.equal(
    exec(
      api,
      ['node', '-e', directReview],
      JSON.stringify({ audience: issuer, token: issuerToken, asCaller: true }),
    ),
    '401',
  );
  console.log(
    'Both reviewers authenticated allowed projected identities. Wrong audience, unapproved worker, invalid signature, and API credential mix-up were denied.',
  );
  run([...target(agent), 'delete', 'pod', agent.metadata.name, '--timeout=30s']);
  const deadline = Date.now() + 65_000;
  while (review(identityIssuer, issuer, agentToken).outcome !== 'rejected') {
    if (Date.now() >= deadline)
      throw new Error('Pod-bound token was not rejected after Pod deletion');
    await setTimeout(2000);
  }
  console.log('The deleted Pod’s still-unexpired token was rejected.');
} finally {
  for (const pod of created) {
    try {
      run([
        ...target(pod),
        'delete',
        'pod',
        pod.metadata.name,
        '--ignore-not-found',
        '--timeout=30s',
      ]);
    } catch {
      console.error(`Check cleanup for ${pod.metadata.namespace}/${pod.metadata.name}`);
      process.exitCode = 1;
    }
  }
}
