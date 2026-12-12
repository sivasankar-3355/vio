# Database

Provides shared persistence interfaces and adapter code for services that own stored data. Each service uses credentials restricted to its own authorized collection operations. Finding Processing uses the existing MongoDB deployment for temporary GridFS artifacts.

## Consumers and boundaries

Use `@vio/database` only in the API Gateway, Tool Gateway, Worker Dispatcher, Finding Processing, Memory Service, and Audit Service. The library may import Shared Types and Observability. Each service must use restricted credentials for its own collection operations.

## Implementation status

Module 1.6 registers an empty public entry point. Module 2 will introduce MongoDB connection configuration, lifecycle, service-specific data access, and safe shutdown. There are no drivers, connections, schemas, or repositories.
