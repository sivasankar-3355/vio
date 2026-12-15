# Database

`@vio/database` supplies validated MongoDB configuration and an explicit Mongoose connection lifecycle. Importing it opens no connection. Each authorized service supplies its own credentials, endpoint and connection pool settings.

| Variable | Default | Validation |
| --- | --- | --- |
| `MONGODB_URI` | Required | MongoDB or MongoDB SRV URI with a username and password |
| `MONGODB_MAX_POOL_SIZE` | 5 | Integer from 1 to 50 |
| `MONGODB_MIN_POOL_SIZE` | 0 | Integer from 0 to the configured maximum |
| `MONGODB_SERVER_SELECTION_TIMEOUT_MS` | 5000 | Integer from 100 to 30000. Also bounds the connection pool checkout wait. |
| `MONGODB_CONNECT_TIMEOUT_MS` | 5000 | Integer from 100 to 30000 |
| `MONGODB_SOCKET_TIMEOUT_MS` | 10000 | Integer from 100 to 60000 |

Parse configuration with `parseDatabaseConfig`, then await `connectDatabase(config, logger)`. The factory opens an independent connection and pings before returning. It cleans up on startup failure. `isReady()` checks the connection state and shares a ping with a one-second deadline across concurrent callers. `close()` is idempotent. Driver exceptions are replaced with safe messages and stable lifecycle codes. Configuration errors identify variable names only.

Command buffering, automatic collection creation and automatic indexing are disabled by default. The library currently includes no schemas or repository operations. A successful ping confirms connectivity only.

The intended consumers are API Gateway, Tool Gateway, Worker Dispatcher, Finding Processing, Memory Service and Audit Service. Respect each service's data ownership and grant only the required collection permissions. Browser code, agents and workers cannot use this library. Nx import constraints are development controls. Runtime access depends on authenticated service credentials, MongoDB roles and deployment network restrictions.

Run `npx nx test database` for offline tests. See the [local MongoDB guide](../../infrastructure/docker/mongodb/README.md) for the opt-in live verification.
