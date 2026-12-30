package vio.tests

import data.vio.common
import rego.v1

test_closed_entrypoints[category] if {
	some category in {"api", "operation", "credential_issuance", "a2a"}
	data.vio[category].decision == common.denied with input as null
	data.vio[category].decision == common.denied with input as {"category": "unknown", "context": api}
}

test_missing_permission_data_denies if {
	decide("api", api) == common.denied with data.vio_permissions as {}
	decide("operation", operation) == common.denied with data.vio_permissions as {}
	decide("credential_issuance", issuance) == common.denied with data.vio_permissions as {}
	not data.system.health.ready with data.vio_permissions as {}
}

test_scope_registry_matches_current_workers if {
	count({grant | some grant in data.vio_permissions.grants; grant.category in {"operation", "credential_issuance"}}) == 2 * count(actions) + 2
	count({grant | some grant in data.vio_permissions.grants; grant.category == "api"}) == 14
	count({grant | some grant in data.vio_permissions.grants; grant.category == "a2a"}) == 0
	every action in actions {
		common.permitted("operation", "orchestrator", action, "tool-gateway", "vio-tool-gateway")
		common.permitted("credential_issuance", "orchestrator", action, "tool-gateway", "vio-tool-gateway")
	}
}

test_runtime_management_denied[name] if {
	some name, request in {
		"policy_replace": {"method": "PUT", "path": ["v1", "policies", "evil"], "params": {}},
		"data_patch": {"method": "PATCH", "path": ["v1", "data"], "params": {}},
		"arbitrary_query": {"method": "POST", "path": ["v1", "query"], "params": {}},
		"enumerate": {"method": "GET", "path": ["v1", "data"], "params": {}},
		"decision_diagnostics": {"method": "POST", "path": ["v1", "data", "vio", "api", "decision"], "params": {"explain": ["full"]}},
		"diagnostics": {"method": "GET", "path": ["health", "ready"], "params": {"explain": ["full"]}},
		"unknown": {},
	}
	not data.system.authz.allow with input as request
}

test_runtime_exact_probes_allowed if {
	every path in {["health", "live"], ["health", "ready"]} {
		data.system.authz.allow with input as {"method": "GET", "path": path, "params": {}}
	}
}

test_loaded_policies_report_ready if {
	data.system.health.live
	data.system.health.ready with input as null
}
