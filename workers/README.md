# Workers

Repository checkout and security scans run as deterministic, isolated Kubernetes Jobs launched by the Worker Dispatcher from registered templates. The eight worker types receive typed inputs and use scan- and job-scoped credentials to transfer snapshots and structured results through the Finding Processing API. Workers have no direct MongoDB or queue publishing credentials. Scanner workers have no Kubernetes API credentials. Record the scanned commit, scanner and applicable ruleset or vulnerability database versions, and coverage limitations.
