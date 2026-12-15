# Local MongoDB

Vio uses the official `mongo:8.0.32` Docker image, verified as native `linux/arm64` on Docker Desktop for Apple Silicon. Compose publishes it on `127.0.0.1:27017` with authentication and an isolated project network. The named volume `vio-mongodb_mongo-data` stores `/data/db`. The authenticated health check tests the final server using the API identity. The service has no automatic restart policy.

The local limits are 1 GiB memory, one CPU, and a 0.25 GiB WiredTiger cache. Logs rotate at 5 MB with two files. The official entrypoint starts with the permissions needed to prepare the volume and drops to the image's MongoDB account. The container uses Docker's default isolation plus `no-new-privileges`, a read-only init script, and a writable data volume. A fixed non-root entrypoint, an entirely read-only root filesystem, and further capability restrictions require separate compatibility testing. Docker administrators can inspect container environment variables and access the volume. TLS, backups, high availability, production secret delivery and deployment network controls are deferred.

## First initialization

Run from the repository root with Docker Desktop running. Check for an existing service on port 27017 before startup. Keep existing local credentials and volumes. If neither environment file exists and the volume is new, generate independent passwords using this subshell. The files are created with owner-only access and are ignored by Git.

```sh
(
  set -euC
  test ! -e infrastructure/docker/mongodb/.env
  test ! -e apps/api/.env
  umask 077
  mongo_admin_password=$(openssl rand -hex 32)
  mongo_api_password=$(openssl rand -hex 32)
  printf 'MONGO_INITDB_ROOT_USERNAME=vio_local_admin\nMONGO_INITDB_ROOT_PASSWORD=%s\nVIO_MONGO_API_USERNAME=vio_api\nVIO_MONGO_API_PASSWORD=%s\n' \
    "$mongo_admin_password" "$mongo_api_password" > infrastructure/docker/mongodb/.env
  printf 'MONGODB_URI=mongodb://vio_api:%s@127.0.0.1:27017/vio?authSource=vio\n' \
    "$mongo_api_password" > apps/api/.env
)
```

The Compose example is a reference for variable names. Replace its placeholders before use. If either file already exists, retain it and configure missing settings with matching credentials. Use percent-encoded URI credentials if manually supplying reserved characters.

The official image creates the administrator in `admin` with the `root` role. The init script creates the API user in `vio` without roles. Run the scan provisioning command below after first startup to grant collection access. The health check only requires authentication and a ping. Supply only the API URI to the API process. The administrator is for initialization and local database administration.

Init scripts run only during first initialization of an empty data directory. Editing the environment files does not rotate credentials on an initialized volume. Change the relevant user through authenticated database administration and update the corresponding ignored files.

## Scan collection provisioning

Run from the repository root after the local MongoDB container is healthy. This procedure works on both new and existing volumes.

```sh
node infrastructure/docker/mongodb/provision-scans.mjs
```

The script authenticates the local administrator against loopback, explicitly creates `vio.scans` if absent, verifies the unique MongoDB primary index `_id_`, and reconciles the dedicated local API user's roles to `vio_api_scans` in `vio`. The role grants exactly `find`, `insert`, and `update` on `vio.scans` and inherits no other roles. The application does not run schema provisioning, and automatic Mongoose collection and index creation are disabled. No timestamp or secondary index is needed for the current ID-based access pattern. The procedure preserves existing documents and does not print credentials.

The role grants no delete, drop, index-management, user-management, or unrelated collection rights. MongoDB allows `insert` on a collection to create that same non-capped collection if absent. Run provisioning before serving scan traffic, and keep administrative changes in the separate procedure. See [MongoDB collection creation privileges](https://www.mongodb.com/docs/v8.0/reference/method/db.createcollection/#access-control).

Run the opt-in scan integration tests after provisioning:

```sh
npx vitest run --config apps/api/vitest.integration.config.mts
```

The suite uses the real restricted local API account for operations and the local administrator for index and role inspection and cleanup of its own UUID fixtures. It verifies persistence from a second connection, duplicate ID rejection, lifecycle retries, concurrent conflicts, and denied operations. It does not restart MongoDB. The ordinary Nx test suite remains offline with respect to MongoDB.

## Commands

Run Compose commands from this directory.

```sh
docker compose config --quiet
docker compose up -d --wait
docker compose ps
docker compose logs --tail=50 mongodb
docker stats --no-stream "$(docker compose ps -q mongodb)"
docker compose stop
```

`stop` preserves both the container and volume. Plain `docker compose down` removes the container and project network and retains the named volume. Commands using `down --volumes` or `docker volume rm` are destructive. Use `config --quiet` to validate without printing interpolated credentials.

From the repository root, run `node infrastructure/docker/mongodb/verify-local.mjs` for a live check. It connects to the loopback deployment, tests authentication and authorization, writes and reads a temporary record under a uniquely named database, restarts and recreates only the Compose MongoDB container, then verifies the same named volume and removes its temporary collection and user. Run it when a brief interruption to the Vio database is acceptable. The temporary identity has `readWrite` only in its disposable database. Regular workspace tests mock MongoDB.

Start the API from the root with `npx nx serve api`, then check `curl -i http://127.0.0.1:3000/health/live` and `curl -i http://127.0.0.1:3000/health/ready`.

## Module 2.3 execution collections

With local MongoDB running, run this repeatable administrator command from the repository root.

```sh
node infrastructure/docker/mongodb/provision-executions.mjs
```

It creates or verifies `vio.execution_authorizations` and `vio.execution_states` and their built-in unique `_id_` indexes. The `_id` is the execution UUID in both collections. The authorization collection also has a unique `scan_idempotency_unique` index on `(scanId, idempotencyKey)`. Its leading field supports scan lookups. The procedure does not use TTL indexes or delete existing data.

| Role in `vio` | `execution_authorizations` | `execution_states` |
| --- | --- | --- |
| `vio_tool_gateway_execution` | `find`, `insert` | None |
| `vio_worker_dispatcher_execution` | `find` | `find`, `insert`, `update` |

Roles have no inherited grants. The script does not provision permanent service users or change other roles. No agents, workers or other services receive grants here. MongoDB administrators remain privileged. The roles govern collection-level actions; they cannot enforce field-level rules within the mutable state collection. Even a credential restricted to inserting approvals is sensitive because it can create records outside the application's normal approval flow. The Dispatcher must independently validate authorizations before using them.

```sh
npm run test:executions
npm run test:executions:integration
```

The unit tests work offline. The separately invoked integration suite requires local MongoDB, provisioning, and the ignored administrator environment file. It creates unique temporary users and test fixtures, exercises the real roles and cleans up only its own users and scan-associated fixtures.

## Finding and remediation provisioning

With the local container running, use the MongoDB administrative credentials in the existing ignored local `.env`:

```bash
node infrastructure/docker/mongodb/provision-findings.mjs
npm run test:findings:integration
```

The repeatable administrative script creates or verifies `vio.findings` and `vio.remediation_recommendations` and their built-in unique `_id_` indexes. It creates `scan_fingerprint_unique` on `(scanId, fingerprint)` for scoped deduplication and finding lists, `finding_execution` on `executionId` for scanner provenance lookups, and `recommendation_finding_scan` on `(findingId, scanId, _id)` for scoped recommendation lists. It creates no TTL indexes and does not reset existing data or volumes.

The script provisions `vio_finding_processing` with `find`, `insert` and `update` on those two collections and the artifact metadata collection described below. The role has no inherited grants. Finding and remediation repository calls expose insertion and reads. The role gives no deletion, index or user administration, scan scope access, or execution authorization access. Collection-level MongoDB grants do not enforce field-level integrity against a compromised credential. The running API, agents and workers receive no new grants. The script creates no permanent service users.

The integration suite uses a random temporary user with this role, isolated scan IDs, and exact fixture cleanup. It verifies persistence and uniqueness, scan association, exact indexes, and authorized and denied operations. Keep the ordinary workspace verification on the offline suites.

## Artifact metadata provisioning

The same `provision-findings.mjs` procedure creates `vio.artifacts` and extends `vio_finding_processing` with `find`, `insert`, and `update` on that collection. Run it again on existing local databases before using the artifact integration tests. Administrative provisioning owns index creation. The UUID is the built-in unique `_id`; `artifact_scan` indexes `(scanId, _id)` and `artifact_scan_execution` indexes `(scanId, executionId, _id)` for scoped pagination. The partial unique `artifact_gridfs_file_unique` index prevents two validated records from referencing the same GridFS file. Incomplete metadata is outside this index. Lifecycle indexes can wait until cleanup queries exist. No TTL index or permanent credentials are provisioned.

The future GridFS bucket name is service-controlled as `artifacts`. Its binary collections are `artifacts.files` and `artifacts.chunks`. The metadata role currently has zero access to either collection. Grant the service identity only collection-specific `find` and `insert` for retrieval and upload, and `remove` once controlled binary cleanup is implemented. Prepare GridFS collections and required indexes separately with administrator credentials. Neither workers nor agents receive database credentials. The API receives no new grants.

`npm run test:findings` includes offline artifact schema and lifecycle tests. `npm run test:findings:integration` exercises real MongoDB metadata reads and writes, concurrent state transitions, storage-reference uniqueness, and denied collection and administrative operations. It uses temporary identities and isolated fixtures. All GridFS identifiers in the tests are synthetic. The suite performs zero GridFS operations.

### Audit and memory metadata provisioning

With the existing local MongoDB running, execute:

```sh
node infrastructure/docker/mongodb/provision-metadata.mjs
npm run test:metadata
npm run test:metadata:integration
```

The repeatable provisioning script uses the existing ignored local administrative configuration to create collections, indexes and collection-specific roles. It creates no permanent users and grants no new access to the API Gateway, agents or scanner workers.

| Role | Collection | Runtime actions |
| --- | --- | --- |
| `vio_audit_writer` | `vio.audit_events` | `insert` |
| `vio_memory_metadata` | `vio.memory_metadata` | `find`, `insert`, `update` |

Each collection uses its built-in unique `_id` index for the application UUID. Audit adds partial scan and execution chronology indexes on `(scanId, recordedAt)` and `(executionId, recordedAt)` and partial trace and request correlation indexes. Memory adds `(scanId, status, _id)` for scan-scoped eligible listing and a partial unique index for associated semantic point IDs. Event-type, provenance and expiration indexes can be revisited when their query patterns are implemented. No automatic TTL deletion is configured. Privileged inspection and retention require separate access. MongoDB collection permissions enforce audit writer append-only access. Memory's field-level rules depend on the repository's explicit operations and can be bypassed by a compromised identity with direct collection update privileges.

Ordinary tests run offline. The opt-in MongoDB tests create temporary accounts with the provisioned roles, verify permission denials and metadata behavior, and remove only their own records and accounts. The tests exercise metadata references without connecting to Qdrant or implementing actual semantic retrieval, workload authentication or prompt injection defenses.
