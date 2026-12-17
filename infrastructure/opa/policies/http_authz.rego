package system.authz

import rego.v1

default allow := false

# Kubelet health probes are the only HTTP callers admitted in Kind.
allow if {
	input.method == "GET"
	input.path in {["health", "live"], ["health", "ready"]}
	input.params == {}
}
