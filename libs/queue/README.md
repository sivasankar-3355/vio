# Queue

Provides queue transport interfaces and adapter code for the execution and results queues. Messages carry approved execution record references or validated result references. Consumers independently verify trusted records before processing.

## Consumers and boundaries

Use `@vio/queue` only in the Tool Gateway, Worker Dispatcher, and Finding Processing. The library may import Shared Types and Observability. Keep queue publishing credentials and direct queue access out of scanner workers and agents.

## Execution producer

The Module 5 adapter uses BullMQ 6.9.1, ioredis 5.11.1 and the fixed `vio:execution` queue. It validates lowercase UUID v4 execution IDs. The payload contains only `executionId`, which is also the deterministic job ID. The adapter exposes publish and close methods. It uses a two-second connection and command timeout, disables offline buffering and bounds reconnection attempts. Recreate the producer after it exhausts its connection retry budget. The planned consumer has three attempts with exponential backoff starting at one second. Finalized jobs are eligible for lazy retention cleanup after ten minutes or once the corresponding finished set exceeds 1,000 entries. Dispatch must independently validate the immutable approval and claim execution state. [BullMQ job ID and retention behavior](https://docs.bullmq.io/guide/jobs/job-ids)

The test ACL permits commands used for enqueue on the execution queue key prefix. It denies administrative commands, deletion and writes to the results queue. The test uses real Redis with a temporary restricted producer. It verifies failure before enqueue and acknowledgement loss after enqueue without adding a second logical execution. This is a fixture ACL. Deployed transport and agent or worker network isolation remain unverified. No results producer or queue consumer is composed.
