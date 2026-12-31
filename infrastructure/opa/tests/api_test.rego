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

audit_ingestion := {
	"identity": {"kind": "kubernetes-tokenreview", "workloadId": "workload-identity-issuer", "audience": "vio-audit-service"},
	"request": {"destination": "audit-service", "method": "POST", "path": "/internal/v1/audit/events", "eventType": "token.issuance"},
}

test_audit_exact_producer_tuples[producer] if {
	some producer, event_type in {"workload-identity-issuer": "token.issuance", "orchestrator": "api.authorization", "tool-gateway": "operation.authorization"}
	decide("api", change(change(audit_ingestion, "/identity/workloadId", producer), "/request/eventType", event_type)) == common.allowed
}

finding_audit := change(audit_ingestion, "/identity/workloadId", "finding-processing")

test_finding_processing_audit[event_type] if {
	some event_type in {"artifact.access", "scanner.result-validation"}
	decide("api", change(finding_audit, "/request/eventType", event_type)) == common.allowed
}

test_finding_processing_cannot_report_token_issuance if {
	decide("api", finding_audit) == common.denied
}

test_audit_rejects_unverified_fields[name] if {
	some name, invalid in {
		"wrong_producer": change(audit_ingestion, "/identity/workloadId", "tool-gateway"),
		"wrong_audience": change(audit_ingestion, "/identity/audience", "vio-api-gateway"),
		"wrong_path": change(audit_ingestion, "/request/path", "/internal/v1/audit/events?x=1"),
		"wildcard_event": change(audit_ingestion, "/request/eventType", "*"),
		"secret": add(audit_ingestion, "/request/assignmentCredential", "synthetic"),
	}
	decide("api", invalid) == common.denied
}

handoff_verifier := change(change(api, "/identity/workloadId", "orchestrator"), "/request/path", sprintf("/internal/v1/scans/%s/assignment/handoff/verify", [scan_id]))

test_exact_orchestrator_handoff_verifier if {
	decide("api", handoff_verifier) == common.allowed
}

test_handoff_denies_other_caller_and_paths[name] if {
	some name, invalid in {
		"issuer": change(handoff_verifier, "/identity/workloadId", "workload-identity-issuer"),
		"wrong_scan": change(handoff_verifier, "/request/scanId", other_id),
		"other_method": change(handoff_verifier, "/request/method", "GET"),
	}
	decide("api", invalid) == common.denied
}

worker_context := {
	"execution": {
		"scanId": scan_id, "executionId": other_id, "attempt": 1, "assignmentId": other_id,
		"serviceAccount": "sast-worker", "jobUid": other_id, "podUid": other_id,
		"action": "sast", "expiresAt": "2090-01-01T00:00:00.000Z",
		"snapshot": {"commitSha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "artifactId": other_id},
	},
	"action": "snapshot:read", "audience": "vio-finding-processing",
}

test_worker_credential_and_receiver_both_check_exact_context[category] if {
	some category in {"api", "credential_issuance"}
	decide(category, worker_context) == common.allowed
	decide(category, change(worker_context, "/action", "result:submit")) == common.allowed
	decide(category, change(worker_context, "/action", "snapshot:write")) == common.denied
	decide(category, change(worker_context, "/execution/serviceAccount", "sca-worker")) == common.denied
	decide(category, change(worker_context, "/execution/expiresAt", "2000-01-01T00:00:00.000Z")) == common.denied
	decide(category, remove(worker_context, "/execution/podUid")) == common.denied
	decide(category, change(worker_context, "/audience", "vio-tool-gateway")) == common.denied
}

test_sast_peer_review_is_dispatcher_only if {
	ctx := {
		"identity": {"kind": "kubernetes-tokenreview", "workloadId": "worker-dispatcher", "audience": "vio-api-gateway"},
		"request": {"path": "/internal/v1/bootstrap/worker-peer/review", "method": "POST", "destination": "api"},
	}
	decide("api", ctx) == common.allowed
	decide("api", change(ctx, "/identity/workloadId", "tool-gateway")) == common.denied
	decide("api", change(ctx, "/request/method", "GET")) == common.denied
	decide("api", change(ctx, "/identity/audience", "vio-worker-execution-reader")) == common.denied
}

test_sast_scope_is_issuer_and_finding_processing_only if {
	ctx := {
		"identity": {"kind": "kubernetes-tokenreview", "workloadId": "workload-identity-issuer", "audience": "vio-worker-execution-reader"},
		"request": {"path": sprintf("/internal/v1/executions/%s/worker/scope", [other_id]), "method": "POST", "destination": "worker-dispatcher", "executionId": other_id},
	}
	decide("api", ctx) == common.allowed
	decide("api", change(ctx, "/identity/workloadId", "finding-processing")) == common.allowed
	decide("api", change(ctx, "/identity/workloadId", "sast-worker")) == common.denied
	decide("api", change(ctx, "/request/executionId", scan_id)) == common.denied
}

test_result_reconciliation_identity if {
	ctx := {
		"identity": {"kind": "kubernetes-tokenreview", "workloadId": "finding-processing", "audience": "vio-worker-execution-reader"},
		"request": {"method": "POST", "path": sprintf("/internal/v1/executions/%s/result/scope", [scan_id]), "destination": "worker-dispatcher", "executionId": scan_id},
	}
	decide("api", ctx) == common.allowed
	decide("api", change(ctx, "/identity/workloadId", "workload-identity-issuer")) == common.denied
	decide("api", change(ctx, "/identity/audience", "vio-api-gateway")) == common.denied
	decide("api", change(ctx, "/request/executionId", other_id)) == common.denied
}

test_processed_result_identity if {
	ctx := {
		"identity": {"kind": "kubernetes-tokenreview", "workloadId": "orchestrator", "audience": "vio-finding-processing"},
		"request": {"method": "GET", "path": sprintf("/internal/v1/scans/%s/executions/%s/result", [scan_id, other_id]), "destination": "finding-processing", "scanId": scan_id, "executionId": other_id},
	}
	decide("api", ctx) == common.allowed
	decide("api", change(ctx, "/identity/workloadId", "sast-worker")) == common.denied
	decide("api", change(ctx, "/identity/audience", "vio-api-gateway")) == common.denied
	decide("api", change(ctx, "/request/method", "POST")) == common.denied
	decide("api", change(ctx, "/request/scanId", other_id)) == common.denied
}
