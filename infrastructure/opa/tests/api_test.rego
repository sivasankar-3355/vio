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
