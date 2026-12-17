package vio.tests

import data.vio.common
import rego.v1

test_scanner_issuance if {
	decide("credential_issuance", issuance) == common.allowed
}

test_checkout_issuance if {
	checkout := change(issuance, "/action", "repository-checkout")
	initializing := change(checkout, "/assignment/status", "INITIALIZING")
	decide("credential_issuance", remove(initializing, "/assignment/snapshot")) == common.allowed
}

test_invalid_issuance[name] if {
	some name, invalid in {
		"unknown_workload": change(issuance, "/workloadId", "unknown"),
		"wrong_assigned_workload": change(issuance, "/assignment/workloadId", "remediation"),
		"wrong_audience": change(issuance, "/audience", "vio-api-gateway"),
		"wildcard_audience": change(issuance, "/audience", "*"),
		"unknown_action": change(issuance, "/action", "unregistered"),
		"wildcard_action": change(issuance, "/action", "*"),
		"outside_scope": change(issuance, "/assignment/allowedActions", ["sca"]),
		"unknown_scope_action": change(issuance, "/assignment/allowedActions", ["sast", "*"]),
		"duplicate_scope_action": change(issuance, "/assignment/allowedActions", ["sast", "sast"]),
		"malformed_scope": change(issuance, "/assignment/allowedActions", {"sast": true}),
		"cross_scan": change(issuance, "/scanId", other_id),
		"malformed_scan": change(issuance, "/assignment/scanId", ["bad"]),
		"malformed_assignment": change(issuance, "/assignment/assignmentId", "not-a-uuid"),
		"revoked": change(issuance, "/assignmentStatus", "REVOKED"),
		"expired_status": change(issuance, "/assignmentStatus", "EXPIRED"),
		"expired": change(issuance, "/assignment/assignmentExpiresAt", "2025-01-01T00:00:00.000Z"),
		"exact_expiry": change(issuance, "/assignment/assignmentExpiresAt", "2026-12-17T12:00:00.000Z"),
		"malformed_expiration": change(issuance, "/assignment/assignmentExpiresAt", "2030-02-31T00:00:00.000Z"),
		"cancelled_scan": change(issuance, "/assignment/status", "CANCELLED"),
		"completed_scan": change(issuance, "/assignment/status", "COMPLETED"),
		"missing_snapshot": remove(issuance, "/assignment/snapshot"),
		"malformed_snapshot": change(issuance, "/assignment/snapshot/commitSha", "0123456"),
		"missing_identity": remove(issuance, "/workloadId"),
		"missing_context": remove(issuance, "/assignment"),
		"null_context": null,
		"ambiguous_repository": change(issuance, "/assignment/repository/repository", ".."),
		"inconsistent_repository": change(issuance, "/assignment/repository/canonicalUrl", "https://github.com/vio-fixtures/other"),
		"caller_time": add(issuance, "/now", 0),
		"raw_credential_field": add(issuance, "/assignmentCredential", "synthetic"),
		"caller_allow_flag": add(issuance, "/assignmentVerified", true),
	}
	decide("credential_issuance", invalid) == common.denied
}
