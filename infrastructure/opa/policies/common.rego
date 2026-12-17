package vio.common

import rego.v1

denied := {"allow": false, "reasonCode": "DENIED"}
allowed := {"allow": true, "reasonCode": "ALLOWED"}

context(category) := input.context if {
	shape(input, {"category", "context"}, set())
	input.category == category
	is_object(input.context)
}

shape(value, required, optional) if {
	is_object(value)
	keys := object.keys(value)
	required - keys == set()
	keys - (required | optional) == set()
}

permitted(category, workload, action, destination, audience) if {
	some permission in data.vio_permissions.grants
	permission == {
		"category": category,
		"workload": workload,
		"action": action,
		"destination": destination,
		"audience": audience,
	}
}

uuid(value) if {
	is_string(value)
	regex.match(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z`, value)
}

integer(value) if {
	is_number(value)
	value >= 0
	value <= 9007199254740991
	value == floor(value)
}

repository(value) if {
	shape(value, {"canonicalUrl", "owner", "repository"}, set())
	is_string(value.owner)
	count(value.owner) <= 39
	regex.match(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)*\z`, value.owner)
	is_string(value.repository)
	regex.match(`^[A-Za-z0-9_.-]{1,100}\z`, value.repository)
	not value.repository in {".", ".."}
	not endswith(lower(value.repository), ".git")
	value.canonicalUrl == sprintf("https://github.com/%s/%s", [value.owner, value.repository])
}

snapshot(value) if {
	shape(value, {"commitSha", "artifactId"}, set())
	is_string(value.commitSha)
	regex.match(`^[0-9a-f]{40}\z`, value.commitSha)
	is_string(value.artifactId)
	regex.match(`^[!-~]{1,256}\z`, value.artifactId)
}

eligible_assignment(status, expiry) if {
	status == "ACTIVE"
	is_string(expiry)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\z`, expiry)
	time.parse_rfc3339_ns(expiry) > time.now_ns()
}

registered_action(action) if {
	permitted("operation", "orchestrator", action, "tool-gateway", "vio-tool-gateway")
}

in_scope(actions, action) if {
	is_array(actions)
	count(actions) > 0
	count(actions) <= 8
	count(actions) == count({entry | some entry in actions})
	every entry in actions {
		registered_action(entry)
	}
	action in actions
}

eligible_target(scan, action, target) if {
	action == "repository-checkout"
	scan.status == "INITIALIZING"
	not "snapshot" in object.keys(scan)
	target == {"repositoryUrl": scan.repository.canonicalUrl}
}

eligible_target(scan, action, target) if {
	action != "repository-checkout"
	scan.status == "RUNNING"
	snapshot(scan.snapshot)
	target == {"repositoryUrl": scan.repository.canonicalUrl, "snapshot": scan.snapshot}
}
