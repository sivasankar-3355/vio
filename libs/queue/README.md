# Queue

Provides queue transport interfaces and adapter code for the execution and results queues. Messages carry approved execution record references or validated result references. Consumers independently verify trusted records before processing.

## Consumers and boundaries

Use `@vio/queue` only in the Tool Gateway, Worker Dispatcher, and Finding Processing. The library may import Shared Types and Observability. Keep queue publishing credentials and direct queue access out of scanner workers and agents.

## Implementation status

Module 1.6 registers an empty public entry point. Module 5 will introduce Redis connection utilities, BullMQ configuration, execution and results contracts, bounded retries, and idempotency conventions. There are no Redis or BullMQ clients, producers, or consumers.
