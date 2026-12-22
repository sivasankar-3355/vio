package system.authz_test

import data.system.authz
import rego.v1

decision_request := {"method": "POST", "path": ["v1", "data", "vio", "credential_issuance", "decision"], "params": {}}

test_exact_mesh_decision_paths if {
	every kind in {"credential_issuance", "operation", "api", "a2a"} {
		authz.allow with input as object.union(decision_request, {"path": ["v1", "data", "vio", kind, "decision"]})
	}
}

test_mesh_decision_rejects_debug_params if {
	not authz.allow with input as object.union(decision_request, {"params": {"explain": ["full"]}})
	not authz.allow with input as object.union(decision_request, {"params": {"metrics": ["true"]}})
}

test_mesh_decision_rejects_other_methods if {
	every method in {"GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
		not authz.allow with input as object.union(decision_request, {"method": method})
	}
}

test_mesh_decision_rejects_unrestricted_paths if {
	every path in {["v1", "query"], ["v1", "data"], ["v1", "compile"], ["v1", "policies"], ["metrics"], ["v1", "data", "vio", "operation"], ["v1", "data", "vio", "operation", "decision", "extra"]} {
		not authz.allow with input as object.union(decision_request, {"path": path})
	}
}

test_mesh_health_only_query_free_get if {
	authz.allow with input as {"method": "GET", "path": ["health", "ready"], "params": {}}
	not authz.allow with input as {"method": "GET", "path": ["health", "ready"], "params": {"plugins": ["true"]}}
}
