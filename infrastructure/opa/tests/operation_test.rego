package vio.tests

import data.vio.common
import rego.v1

test_sast_operation if {
	decide("operation", operation) == common.allowed
}

checkout_operation := object.union(object.remove(operation, {"request", "scan"}), {
	"credential": object.union(operation.credential, {"targets": [checkout_target], "actions": ["repository-checkout"]}),
	"request": object.union(object.remove(operation.request, {"target"}), {"action": "repository-checkout", "target": checkout_target}),
	"scan": object.union(object.remove(scan, {"snapshot"}), {"status": "INITIALIZING"}),
}) if {
	checkout_target := {"repositoryUrl": repo.canonicalUrl}
}

test_checkout_without_snapshot if {
	decide("operation", checkout_operation) == common.allowed
}

test_checkout_with_existing_snapshot if {
	decide("operation", add(checkout_operation, "/scan/snapshot", snapshot)) == common.denied
}

terraform := change(change(operation, "/request/action", "iac"), "/credential/actions/0", "iac")
inventory := {"scanId": scan_id, "snapshot": snapshot, "terraformPresent": true}
terraform_with_inventory := add(terraform, "/terraformInventory", inventory)

test_terraform_operation if {
	decide("operation", terraform_with_inventory) == common.allowed
}

test_invalid_operation[name] if {
	some name, invalid in {
		"missing_terraform_inventory": terraform,
		"no_terraform": change(terraform_with_inventory, "/terraformInventory/terraformPresent", false),
		"wrong_inventory_scan": change(terraform_with_inventory, "/terraformInventory/scanId", other_id),
		"wrong_inventory_snapshot": change(terraform_with_inventory, "/terraformInventory/snapshot/artifactId", "other"),
		"unexpected_terraform_inventory": add(operation, "/terraformInventory", inventory),
		"wrong_audience": change(operation, "/credential/audience", "vio-api-gateway"),
		"unknown_workload": change(operation, "/credential/workloadId", "unknown"),
		"invalid_actor": change(operation, "/credential/actor", "remediation"),
		"unregistered_action": change(operation, "/request/action", "unregistered"),
		"empty_actions": change(operation, "/credential/actions", []),
		"multiple_actions": change(operation, "/credential/actions", ["sast", "sca"]),
		"wildcard": change(operation, "/credential/actions", ["*"]),
		"cross_action": change(operation, "/request/action", "sca"),
		"cross_request_scan": change(operation, "/request/scanId", other_id),
		"cross_scope_scan": change(operation, "/scan/scanId", other_id),
		"cross_assignment_scan": change(operation, "/assignment/scanId", other_id),
		"cross_target": change(operation, "/request/target/repositoryUrl", "https://github.com/vio-fixtures/other"),
		"stale_repository": change(operation, "/scan/repository", {"owner": "vio-fixtures", "repository": "other", "canonicalUrl": "https://github.com/vio-fixtures/other"}),
		"replaced_assignment": change(operation, "/assignment/assignmentId", other_id),
		"wrong_assigned_workload": change(operation, "/assignment/workloadId", "remediation"),
		"expired_assignment": change(operation, "/assignment/expiresAt", "2025-01-01T00:00:00.000Z"),
		"revoked_assignment": change(operation, "/assignment/status", "REVOKED"),
		"missing_assignment": remove(operation, "/assignment"),
		"missing_credential": remove(operation, "/credential"),
		"outside_scope": change(operation, "/scan/allowedActions", ["sca"]),
		"failed_scan": change(operation, "/scan/status", "FAILED"),
		"cancelling_scan": change(operation, "/scan/status", "CANCELLING"),
		"cancelled_scan": change(operation, "/scan/status", "CANCELLED"),
		"initializing_scanner": change(operation, "/scan/status", "INITIALIZING"),
		"missing_scanner_snapshot": remove(operation, "/scan/snapshot"),
		"wrong_snapshot": change(operation, "/scan/snapshot/artifactId", "another-artifact"),
		"arbitrary_job_input": add(operation, "/request/command", []),
		"expired_jwt": operation_at(clock - 60000000000),
		"invalid_lifetime_order": change(operation, "/credential/expiresAt", operation.credential.issuedAt),
		"jwt_outlives_assignment": change(operation, "/assignment/expiresAt", "2026-12-17T12:00:30.000Z"),
		"future_iat": change(operation, "/credential/issuedAt", operation.credential.issuedAt + 6),
		"excessive_jwt_lifetime": change(operation, "/credential/expiresAt", operation.credential.issuedAt + 301),
		"fractional_numericdate": change(operation, "/credential/expiresAt", operation.credential.expiresAt + 0.5),
		"invalid_token_id": change(operation, "/credential/tokenId", "not-uuid"),
	}
	decide("operation", invalid) == common.denied
}
