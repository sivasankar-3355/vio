# Repository Utilities

Provides reusable helpers for interpreting repository paths, metadata, and snapshots. Repository checkout handles acquisition.

## Consumers and boundaries

Use `@vio/repository-utils` in the API Gateway, Tool Gateway, Repository Intelligence, and the checkout and scanner workers. The library may import Shared Types and Observability. Keep filesystem access scoped to authorized snapshots and reject unsafe paths when these utilities are implemented.

## Implementation status

The public entry point exports the existing pure GitHub URL parser shared by the API Gateway and Tool Gateway. Repository inventory, file classification, snapshot metadata, safe path handling, and analysis utilities are deferred. There is no cloning, archive extraction, filesystem scanning, or network access.
