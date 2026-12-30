# Workload security verification on Kind

Module 4.7 checks the existing Module 4 boundaries with synthetic data. The tested application baseline is `c59e487` with the Module 4.7 fixture and runner changes. The 23 December 2026 lab used `kind-security-lab`, a single ARM64 control-plane node, Kubernetes 1.37.0, kubectl 1.37.1, Calico 3.33.1, Istio Ambient 1.32.2, Gateway API 1.6.1, OPA 1.23.3 and permission revision `vio-4.6.6`. Local MongoDB integration used MongoDB 8.0.32 in its existing Docker container.

## Reproduce the checks

From the repository root, with dependencies installed and the approved overlays already deployed, select the existing local Kind context. Build the issuer for the bootstrap fixture. Run the Kind tests serially so their resource names and cleanup selectors stay isolated. The runner requires `kubectl`, `kind`, `jq`, Docker and Node.js.

```bash
NX_DAEMON=false NX_ISOLATE_PLUGINS=false npm run verify
bash infrastructure/istio/tests/verify-workload-security.sh
npm run audit
npm audit --omit=dev --audit-level=high
```

The runner checks mesh health, namespace settings, the approved TokenReview grant, and deployed OPA and waypoint mounts. The server dry-runs validate the overlays. The probes then exercise the policies already active in the cluster. The three private listeners must have no ready endpoints before fixtures start. The probes stream bound credentials between disposable processes and clean up their Pods, alternate Services and fixture-only policies. Keep shell tracing off. Run the [issuer Secret mount check](../apps/workload-identity-issuer/README.md) separately with a generated test key.

Run native policy tests with the same pinned runtime deployed in Kind.

```bash
image=$(kubectl --context kind-security-lab -n vio-platform get deploy vio-opa \
  -o jsonpath='{.spec.template.spec.containers[0].image}')
docker run --rm --network=none -v "$PWD/infrastructure/opa:/policy:ro" "$image" \
  check --strict /policy/policies /policy/tests
docker run --rm --network=none -v "$PWD/infrastructure/opa:/policy:ro" "$image" \
  test /policy/policies /policy/tests --coverage
```

With the existing local authenticated MongoDB running, these opt-in suites use isolated databases or test records. Their setup and cleanup use separate administration credentials. The authorization assertions use restricted identities. See the [database setup and role matrix](database-security.md).

```bash
npm run test:database:integration
npm run test:executions:integration
npm run test:metadata:integration
```

## Verification results

| Boundary | Status | Evidence and scope |
| --- | --- | --- |
| Kubernetes identity and effective RBAC | Pass on Kind | 777 effective checks for 21 named accounts across the three Vio namespaces. Only the issuer and API Gateway could create TokenReviews. Tested Jobs, Pods, exec, Secret access, ServiceAccount token creation, RBAC modification and wildcard checks were denied. Dispatcher Job permissions remain outside this module. |
| Bootstrap token binding | Pass on Kind | Both reviewers validated their permitted identities with distinct projected credentials. The three application audiences and the lab Kubernetes API audience were each issued for 600 seconds. Wrong audience, unapproved worker, malformed credential and caller token used as an API credential were denied. Kubernetes rejected a still-unexpired token after its bound Pod was deleted. Exact namespace rejection is also covered by issuer unit tests. |
| Deployed Pod mounts and issuer key | Pass on Kind | OPA uses `vio-platform/opa` with no token or Secret volume. Its managed waypoint uses `vio-platform/opa-waypoint` with only the explicit `istio-ca` projection. Both disable automatic mounting. The bootstrap fixtures verified that application test Pods lacked the default token mount. A separate non-root issuer fixture read an ephemeral signing key at mode `0440`. Its Pod and Secret were removed. |
| OPA policies | Pass | Strict policy validation and 126 native tests passed, with 100% reported line coverage. |
| Network isolation and waypoint | Pass on Kind | Permitted callers reached their decision routes through the Service waypoint. Calico isolation, plaintext, other callers, management paths, wrong HTTP methods, direct Pod IP, alternate and headless Service addresses were denied. A separate fixture-only HBONE allowance confirmed the OPA backend ztunnel denial. The private assignment port kept rejecting unauthorized callers even under an overlapping fixture ALLOW. |
| Scoped issuance | Pass on Kind fixtures | The issuer requested current proof and scan scope from the private Gateway, obtained an independent OPA decision and signed with an ephemeral key. The checks denied wrong audiences, scan, proof, expired or revoked assignment, invalid action and target override. |
| Receiver enforcement | Pass on Kind fixtures | Live sender review and a separate OPA initiation decision accepted the correct Gateway audience. The two receiver listeners rejected unauthorized callers over Service DNS and direct Pod IP. The Tool Gateway fixture rechecked authorization on a retry, denied cross-scan and cross-target requests, and denied the same JWT after assignment revocation. The audit fixture confirmed expected decisions, verified actor and producer, matching scan ID and unique request IDs without the JWT or proof. |
| Workspace | Pass | Formatting, lint, types and builds passed. Seven Nx test tasks and 238 standalone tests passed. Offline dependency-failure tests covered missing current scope, unavailable OPA and missing audit acknowledgement. |
| MongoDB isolation and replay | Pass locally | 28 consolidated database, 4 execution and 6 metadata tests passed. Tests cover six restricted roles, scan-scoped records, assignment lifecycle and revocation, denial of unauthenticated writes, and rejection of a changed execution request using the same scan and idempotency key. The receiver check on Kind uses fixture authority. MongoDB roles enforce collection permissions, while repositories enforce scan scope. |
| Registry dependency audit | Fail | The full audit reports 15 development entries, including four high package-level entries. The production-only audit reports zero. The [existing dependency review](api-security-testing.md#development-dependency-review-23-december-2026) identifies the Angular build chain and advisory IDs. |
| Live protected operations | Blocked | The issuer and Tool Gateway are exercised with in-process handlers and synthetic keys. The current private listeners are fixture-only. There is no deployed issuer minting route, Orchestrator-to-Tool Gateway operation endpoint, trusted JWKS distribution or live initiation resolver. |
| Authenticated audit delivery | Blocked | The lab uses an in-process acknowledgement. An isolated MongoDB test exercises append-only persistence separately. Live credential issuance requires verified authenticated delivery, including acknowledgement and failure behavior. |
| Redis isolation from agents and workers | Not run | The Vio Kind deployment has no Redis listener or queue path and no agent or worker runtime. This inventory provides no evidence of network isolation from a deployed Redis target. |
| Fixture cleanup | Pass | Final inventory found no regression Pods, test Services, fixture policies or signing Secret. The three private Services had no ready endpoints. OPA, its waypoint and Calico were healthy. MongoDB returned to its previous stopped state. |

Calico filters network reachability and the mesh checks workload identities. The application then validates the audience and current assignment independently. Kubernetes projected audiences and bound-token revocation are described in the [ServiceAccount projection documentation](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/). The cluster outcomes here come from the local tests.

Module 4.7 does not activate live issuance, worker dispatch, Redis or A2A. Leave those gates in place while the unresolved runtime checks and dependency review remain open.

## 29 December 2026 recheck

The approved Kind regression runner passed again on `kind-security-lab` at code baseline `32cefe6`. The Kubernetes 1.37.0 node was Ready, Calico was available and not degraded, and Istiod, Istio CNI, ztunnel, OPA and the OPA waypoint were healthy. The 777 effective RBAC checks, projected token audience and deleted-Pod checks, OPA isolation probes, and receiver fixture with assignment revocation passed. The runner removed its disposable resources. All three private bootstrap Services had no ready endpoints outside the probes.

The pinned OPA 1.23.3 image passed strict validation and 131 native tests with 100% line coverage. Separately, disposable MongoDB and loopback Redis passed 31 integration tests, and MongoDB audit and memory persistence passed six. MongoDB was returned to its prior stopped state. The offline suites passed 102 execution and 49 metadata tests after the audit event compatibility and insert acknowledgement fixes. The execution suite skipped the separate opt-in Dispatcher Kind dry run.

This recheck used an in-process acknowledgement and preceded the live acceptance below. The operator subsequently approved the [Module 4.7 contracts](runtime-security-release-plan.md#approved-module-47-acceptance-design). Module 9 remains on hold.


## Module 4.7 runtime acceptance on Kind

The two [acceptance runners](../infrastructure/istio/workload-acceptance/README.md) passed on `kind-security-lab` using synthetic assignment state and ephemeral credentials. Real in-cluster HTTP receivers, TokenReview, OPA, journaled MongoDB and TLS Redis enforced their respective boundaries.

| Boundary | Observed result |
| --- | --- |
| Audit delivery | Passed. Inspection found 15 acknowledged rows. A lost acknowledgement generated two rows with matching producer event and request IDs. Wrong audience, an unapproved event type, unexpected credential fields, and unauthorized Service and Pod access were denied. The runtime identity could not read, update or delete audit records. |
| Failure handling | Passed. Removing the disposable database writer role made the actual Audit endpoint unable to acknowledge. Initiation and operation receivers refused protected success. The Issuer withheld its synthetic token. The write privilege was restored only in the disposable database. |
| Receiver authorization | Passed. The Gateway reached the Orchestrator and the Orchestrator reached the private Tool Gateway authorization stub. Wrong audience, proof, scan, target, expiry and revocation cases were rejected. The same JWT was rejected after revocation. No workflow or queue publication was attached. |
| Redis isolation | Passed. Certificate validation, TLS-only TCP, paired ACL passwords and command/key restrictions were exercised. A disposable BullMQ publish, claim and completion succeeded. Agents, a worker and an unrelated platform account could not complete TLS through the Service or Pod IP. |
| Cleanup | Passed. The previous OPA policy mount was restored. The acceptance resources and temporary Redis namespace were removed. Local MongoDB returned to its stopped state. |

Native OPA 1.23.3 passed 143 tests with 100% line coverage. The guarded MongoDB audit schema upgrade passed with existing records and insert-only permissions. Live scan initiation, credential issuance, queue consumption and worker dispatch remain disabled. Modules 5–8 retain their separate runtime gates.
