# Module 4.7 acceptance on Kind

Use the existing `kind-security-lab` context with Ambient STRICT, Calico and the OPA waypoint ready. Run the two suites serially on a quiet lab.

```sh
bash infrastructure/istio/workload-acceptance/verify-receivers.sh
bash infrastructure/istio/workload-acceptance/verify-redis.sh
```

## Audit and receivers

| Listener | Exact caller | Request and decision |
| --- | --- | --- |
| Audit TCP 3006 | Issuer and Tool Gateway in `vio-platform`, Orchestrator in `vio-app` | `POST /internal/v1/audit/events`, bounded JSON and projected `vio-audit-service` bearer. Audit uses its separate projected Kubernetes API credential for TokenReview. It verifies the exact ServiceAccount and Pod binding, then checks the OPA API producer and event-type grant. |
| API Gateway TCP 3007 | `vio-app/orchestrator-agent` | `POST /internal/v1/scans/:scanId/assignment/handoff/verify`, JSON with `assignmentCredential` only and projected `vio-api-gateway` bearer. The Gateway uses its existing TokenReview grant, obtains a separate OPA allow and checks the proof and current `INITIALIZING` assignment. It returns only scan, assignment and workload IDs, state and expiry. |
| Orchestrator TCP 3008 | `vio-app/api-gateway` | `POST /internal/v1/scans/initiate` on the disposable authorization listener. The receiver verifies sender via the existing Issuer review path, resolves the handoff and obtains a separate OPA decision and Audit acknowledgement. A 204 ends the fixture before workflow start. |
| Tool Gateway TCP 3009 | `vio-app/orchestrator-agent` | A disposable private operation listener consumes an ephemeral RS256 credential. It checks the signed claim against the current assignment, requests its independent OPA decision and requires Audit acknowledgement. A 501 indicates the authorization boundary reached the disabled submission stub. |

Ambient secures these private HTTP legs between workloads. Calico matches allowed namespace and ServiceAccount pairs for HBONE and the destination enforces the port in Istio. The audit caller requests only the API decision path at the existing OPA waypoint. The only new Kubernetes API permission is the Audit Service's dedicated create-only TokenReview grant, applied for the acceptance run. Authentication and OPA calls made to ingest an event stay outside the audit delivery loop. Ingestion reports generic failure and does not submit another audit event when its own dependencies fail.

The wire JSON contains a fixed event type, action, occurrence time, decision and bounded optional associations and reason. It carries a stable `correlation.eventId` generated for the delivery and a request ID. The server derives the producer from TokenReview, assigns a separate storage row ID and accepts no actor identity assertion on the wire. A 204 requires a MongoDB insert acknowledgement with `w: 1` and `journal: true` in the isolated database. The test writer has collection insert permission only. A lost response can create two rows that share the same producer event and request IDs. Audit delivery does not provide exactly-once semantics or multi-node durability. The additive audit validator permits the correlation field on new and existing records and uses the existing guarded validator upgrade.

The runner places MongoDB on Pod loopback without a Service. A separate one-shot administrative process initializes and inspects the disposable database. It temporarily revokes the writer's database role to test loss of the required acknowledgement. No production credential, assignment record, JWT signing key, workflow or queue submission is used. Cleanup restores the previous OPA ConfigMap mount and removes the disposable Pods, Services, policies, RBAC, credentials and database.

## Redis

The fixture uses the existing pinned Redis 8.2 Alpine image with a TLS-only ClusterIP on TCP 6379 in `vio-data`. The test CA and server certificate are short-lived and disposable. Clients verify the CA and DNS name. Separate publishers and consumers receive only their own password. Neither client gets administration commands or access outside `vio:execution:*`. Calico allows the exact Tool Gateway and Dispatcher ServiceAccounts at the Redis Pod and denies other ingress. The isolated consumer exercises BullMQ's nonblocking claim and completion against one synthetic message. It does not run a real Dispatcher instance or create a Job. Redis ACLs restrict command and key access, and both identities need some overlapping commands for BullMQ internals. This is evidence for the tested command paths. Production worker retry, stalled-job handling, blocking consumption policy and Redis deployment remain separate work.

The runner creates `vio-data` only if it was absent. It removes the namespace only when the runner created it. If interrupted, inspect the matching fixture resources and the prior OPA ConfigMap name before running cleanup. Never remove an existing namespace or reuse fixture credentials.

## Connected Module 10 fixture

Run the connected SAST fixture separately on an idle single-node `kind-security-lab`. It uses the cached pinned MongoDB image from the Audit fixture and the existing Ambient STRICT, Calico and OPA waypoint setup.

```sh
bash infrastructure/istio/workload-acceptance/verify-receivers.sh sast
```

The runner temporarily loads the repository OPA policy files and restores the Deployment's original policy ConfigMap and startup arguments on exit. It starts disposable private listeners with the existing ServiceAccounts. The Job starts suspended so the operator can record the Kubernetes Job UID and then verify the running Pod's controller owner reference before releasing the fixture binding. Istiod discovers namespaces through the Ambient label. The runner checks that the worker namespace has no other workloads before labeling it, and removes the label after deleting the Job. This uses a synthetic authority adapter. The worker's projected token is reviewed against that binding through the actual Kubernetes API.

The worker network permits CoreDNS and HBONE to the two private listeners. The Issuer and Finding Processing enforce their respective application ports and the exact SAST identity. The Redis producer and MongoDB storage in the result Pod listen on loopback. The fixture never enables a results consumer or deploys a runtime scanner controller. Automatic cleanup removes its disposable Jobs, Pods, listeners, policies, credentials and storage. Review the isolated run and cleanup output before drawing an acceptance conclusion.
