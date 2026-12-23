package vio.tests

import data.vio.common
import rego.v1

test_bootstrap_assignment_verification_without_vio_jwt if {
	decide("api", api) == common.allowed
}

test_invalid_api[name] if {
	some name, invalid in {
		"unapproved_destination": change(api, "/request/destination", "memory-service"),
		"pretended_header_authentication": change(api, "/identity/kind", "identity-header"),
		"unresolved_vio_jwt_contract": change(api, "/identity/kind", "vio-jwt"),
		"missing_workload": remove(api, "/identity/workloadId"),
		"worker_access": change(api, "/identity/workloadId", "sast-worker"),
		"incorrect_audience": change(api, "/identity/audience", "vio-workload-identity-issuer"),
		"attempted_transition": change(api, "/request/path", sprintf("/internal/v1/scans/%s/transitions", [scan_id])),
		"attempted_scope_read": change(api, "/request/path", sprintf("/internal/v1/scans/%s/scope", [scan_id])),
		"path_query": change(api, "/request/path", concat("", [api.request.path, "?x=1"])),
		"wrong_method": change(api, "/request/method", "GET"),
		"mismatched_path_id": change(api, "/request/scanId", other_id),
		"malformed_id": change(api, "/request/scanId", {}),
		"secret_in_policy_input": add(api, "/assignmentCredential", "synthetic"),
	}
	decide("api", invalid) == common.denied
}

operation_scope := {
	"identity": {"kind": "kubernetes-tokenreview", "workloadId": "tool-gateway", "audience": "vio-api-gateway"},
	"request": {
		"destination": "api",
		"method": "POST",
		"path": sprintf("/internal/v1/scans/%s/assignment/scope", [scan_id]),
		"scanId": scan_id,
	},
}

test_tool_gateway_scope if {
	decide("api", operation_scope) == common.allowed
}

test_tool_gateway_scope_isolation[name] if {
	some name, invalid in {
		"issuer_cannot_read_tool_scope": change(operation_scope, "/identity/workloadId", "workload-identity-issuer"),
		"tool_cannot_verify_proof": change(operation_scope, "/request/path", api.request.path),
		"wrong_audience": change(operation_scope, "/identity/audience", "vio-orchestrator"),
	}
	decide("api", invalid) == common.denied
}

initiation := {
	"identity": {"kind": "kubernetes-tokenreview", "workloadId": "api", "audience": "vio-orchestrator"},
	"request": {"destination": "orchestrator", "method": "POST", "path": "/internal/v1/scans/initiate", "scanId": scan_id},
	"scan": {"scanId": scan_id, "status": "INITIALIZING"},
	"assignment": {
		"scanId": scan_id,
		"assignmentId": other_id,
		"workloadId": "orchestrator",
		"status": "ACTIVE",
		"expiresAt": "2090-01-01T00:00:00.000Z",
	},
}

test_initiation if {
	decide("api", initiation) == common.allowed
}

test_initiation_denials[name] if {
	some name, invalid in {
		"wrong_sender": change(initiation, "/identity/workloadId", "tool-gateway"),
		"wrong_audience": change(initiation, "/identity/audience", "vio-api-gateway"),
		"missing_scope": remove(initiation, "/assignment"),
		"wrong_scan": change(initiation, "/assignment/scanId", other_id),
		"wrong_assignee": change(initiation, "/assignment/workloadId", "api"),
		"running": change(initiation, "/scan/status", "RUNNING"),
		"expired": change(initiation, "/assignment/expiresAt", "2000-01-01T00:00:00.000Z"),
		"revoked": change(initiation, "/assignment/status", "REVOKED"),
	}
	decide("api", invalid) == common.denied
}

dispatcher_scope := change(change(operation_scope, "/identity/workloadId", "worker-dispatcher"), "/request/path", sprintf("/internal/v1/scans/%s/execution/scope", [scan_id]))

test_dispatcher_scope if {
	decide("api", dispatcher_scope) == common.allowed
}

test_dispatcher_scope_isolation[name] if {
	some name, invalid in {
		"dispatcher_cannot_read_tool_scope": change(dispatcher_scope, "/request/path", operation_scope.request.path),
		"dispatcher_cannot_verify_proof": change(dispatcher_scope, "/request/path", api.request.path),
		"tool_cannot_read_dispatcher_scope": change(dispatcher_scope, "/identity/workloadId", "tool-gateway"),
		"wrong_audience": change(dispatcher_scope, "/identity/audience", "vio-workload-identity-issuer"),
	}
	decide("api", invalid) == common.denied
}
