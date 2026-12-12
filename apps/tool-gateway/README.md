# Tool Gateway

Authenticates workloads and validates agent-initiated A2A and operation requests. It enforces OPA decisions, forwards authorized A2A requests, persists approved execution records and is the sole producer of their references on the BullMQ execution queue, and audits decisions and execution events. It fails closed when authorization cannot be established.
