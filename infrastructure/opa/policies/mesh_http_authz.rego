package system.authz

import rego.v1

# Loaded only behind the mesh waypoint. The waypoint authenticates and
# authorizes the original caller. OPA independently restricts its HTTP API.
allow if {
	input.method == "POST"
	input.params == {}
	some kind in {"credential_issuance", "operation", "api", "a2a"}
	input.path == ["v1", "data", "vio", kind, "decision"]
}
