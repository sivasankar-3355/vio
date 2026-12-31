package vio.credential_issuance

import data.vio.common
import rego.v1

default decision := {"allow": false, "reasonCode": "DENIED"}

decision := common.allowed if {
	ctx := common.context("credential_issuance")
	common.shape(ctx, {"workloadId", "assignmentStatus", "assignment", "audience", "action", "scanId"}, set())
	common.permitted("credential_issuance", ctx.workloadId, ctx.action, "tool-gateway", ctx.audience)

	assignment := ctx.assignment
	common.shape(assignment, {"scanId", "assignmentId", "workloadId", "status", "assignmentExpiresAt", "repository", "allowedActions"}, {"snapshot"})
	common.uuid(assignment.scanId)
	assignment.scanId == ctx.scanId
	common.uuid(assignment.assignmentId)
	assignment.workloadId == ctx.workloadId
	common.eligible_assignment(ctx.assignmentStatus, assignment.assignmentExpiresAt)
	common.repository(assignment.repository)
	common.in_scope(assignment.allowedActions, ctx.action)
	common.eligible_target(assignment, ctx.action, target(assignment))
}

target(assignment) := {"repositoryUrl": assignment.repository.canonicalUrl} if {
	not "snapshot" in object.keys(assignment)
}

target(assignment) := {"repositoryUrl": assignment.repository.canonicalUrl, "snapshot": assignment.snapshot} if {
	"snapshot" in object.keys(assignment)
}

decision := common.allowed if {
	ctx := common.context("credential_issuance")
	data.vio.scanner_worker.request_allowed(ctx, "credential_issuance")
}
