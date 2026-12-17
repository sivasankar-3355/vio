package vio.tests

import data.vio.common
import rego.v1

test_unresolved_a2a_contracts[name] if {
	some name, request in {
		"repository_intelligence": a2a,
		"remediation": change(a2a, "/request/destination", "remediation"),
		"unknown_destination": change(a2a, "/request/destination", "audit-service"),
		"reverse_invocation": change(change(a2a, "/request/destination", "orchestrator"), "/credential/workloadId", "remediation"),
	}
	decide("a2a", request) == common.denied
}
