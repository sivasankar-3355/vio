# Disposable Dispatcher no-op acceptance

This test uses the existing `kind-security-lab` cluster and its restricted `vio-workers` namespace. It verifies the Kubernetes Job boundary with a digest-pinned BusyBox Pod running only `/bin/true`. The fixture carries synthetic UUIDs and mounts only bounded scratch. Both automatically mounted tokens and worker token projections are absent. There is no scan, queue consumer, worker credential, artifact access, or result upload.

From the repository root with workspace dependencies installed and `kind-security-lab` selected:

```sh
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
./node_modules/.bin/esbuild infrastructure/kubernetes/overlays/kind/dispatcher-acceptance/verify.ts \
  --tsconfig=tsconfig.base.json --bundle --platform=node --format=cjs \
  --outfile="$scratch/verify.cjs"
node "$scratch/verify.cjs"
```

The operator uses Kubernetes impersonation to exercise the real Dispatcher ServiceAccount's RBAC. The temporary grant permits Job creation in `vio-workers`, Job get and delete for the one reserved name, and Pod get/list in `vio-workers`. The API applies an enforcing CEL policy to Dispatcher creates in that namespace. Even within its namespace permission, the Dispatcher can create only the chosen single-attempt no-op configuration. The runner verifies the policy rejects a changed name, command, image, account, token projection, memory limit and environment before making a real create. The fixture Pod also selects an ingress and egress deny policy.

The second create must return `AlreadyExists`. The trusted read must show the first create response's UID and normalized spec. The runner confirms one Pod, its exact Job owner reference and independent Pod UID, successful Job completion, and foreground deletion. After revoking the grant it removes the admission and network policies and checks that the Dispatcher can no longer create Jobs. The observed rejection of Job list/watch is why the runner polls exact Job names instead of using kubectl's client-side wait under that identity.

This test verifies duplicate create and reconciliation with the original UID available. Durable ownership recovery after losing the original create acknowledgement, real queue dispatch and worker credentials remain separate. The no-op process makes no network request, so this run confirms attachment of the deny policy rather than measuring egress from this Pod. [Validating admission policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) · [Kubernetes Jobs and controller labels](https://kubernetes.io/docs/concepts/workloads/controllers/job/)
