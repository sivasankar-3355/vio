# API Gateway

The Express API Gateway validates public GitHub repository URLs, establishes authoritative scan scope, and creates MongoDB scan records. It owns validated scan state transitions, including snapshot binding and completion. It initiates the Orchestrator through an authenticated internal API request that the receiver authorizes with OPA. It serves scan history, progress, findings, coverage, and recommendations to the dashboard.
