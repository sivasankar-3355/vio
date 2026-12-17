package vio.tests

import rego.v1

clock := time.parse_rfc3339_ns("2026-12-17T12:00:00.000Z")
scan_id := "ababbaba-0000-4000-8000-111111111111"
other_id := "ababbaba-0000-4000-8000-222222222222"
assignment_id := "ababbaba-0000-4000-8000-333333333333"
token_id := "ababbaba-0000-4000-8000-444444444444"
expiry := "2030-01-01T00:00:00.000Z"
repo := {"owner": "vio-fixtures", "repository": "demo", "canonicalUrl": "https://github.com/vio-fixtures/demo"}
snapshot := {"commitSha": "0123456789012345678901234567890123456789", "artifactId": "fixture-artifact"}
target := {"repositoryUrl": repo.canonicalUrl, "snapshot": snapshot}
actions := ["repository-checkout", "sast", "sca", "secrets", "api-security", "container", "iac", "ai-security"]
scan := {"scanId": scan_id, "repository": repo, "allowedActions": actions, "status": "RUNNING", "snapshot": snapshot}
assignment := {"scanId": scan_id, "assignmentId": assignment_id, "workloadId": "orchestrator", "status": "ACTIVE", "expiresAt": expiry}

issuance := {
	"workloadId": "orchestrator",
	"assignmentStatus": "ACTIVE",
	"assignment": object.union(scan, {"assignmentId": assignment_id, "workloadId": "orchestrator", "assignmentExpiresAt": expiry}),
	"audience": "vio-tool-gateway",
	"action": "sast",
	"scanId": scan_id,
}

operation_at(at) := {
	"credential": {
		"workloadId": "orchestrator",
		"actor": "orchestrator",
		"audience": "vio-tool-gateway",
		"tokenId": token_id,
		"issuedAt": seconds,
		"expiresAt": seconds + 60,
		"scanId": scan_id,
		"assignmentId": assignment_id,
		"targets": [target],
		"actions": ["sast"],
	},
	"request": {"scanId": scan_id, "action": "sast", "target": target},
	"scan": scan,
	"assignment": assignment,
} if {
	seconds := floor(at / 1000000000)
}

operation := operation_at(clock)

api := {
	"identity": {"kind": "kubernetes-tokenreview", "workloadId": "workload-identity-issuer", "audience": "vio-api-gateway"},
	"request": {
		"destination": "api",
		"method": "POST",
		"scanId": scan_id,
		"path": sprintf("/internal/v1/scans/%s/assignment/verify", [scan_id]),
	},
}

a2a := {
	"credential": operation.credential,
	"scan": scan,
	"assignment": assignment,
	"request": {"scanId": scan_id, "destination": "repository-intelligence"},
}

# Mutations use JSON Pointer against a complete fixture so omissions and
# invalid values exercise the public decision entrypoints.
change(value, path, replacement) := json.patch(value, [{"op": "replace", "path": path, "value": replacement}])
remove(value, path) := json.patch(value, [{"op": "remove", "path": path}])
add(value, path, entry) := json.patch(value, [{"op": "add", "path": path, "value": entry}])

decide(category, ctx) := result if {
	result := data.vio[category].decision with input as {"category": category, "context": ctx} with time.now_ns as clock
}
