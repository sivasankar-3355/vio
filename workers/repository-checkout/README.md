# Repository Checkout Worker

Clones the authorized public GitHub repository, pins the commit SHA, and produces a bounded snapshot. The worker uploads it through the authorized Finding Processing API for size, metadata, integrity and job association validation. The validated snapshot is immutable and shared through the restricted artifact interface. It requires restricted GitHub egress, protections against SSRF and unsafe redirects, and repository size, time, and resource limits. Repository scripts, hooks, and application code are prohibited from execution.
