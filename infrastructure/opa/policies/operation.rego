package vio.operation

import data.vio.common
import rego.v1

default decision := {"allow": false, "reasonCode": "DENIED"}

decision := common.allowed if {
	ctx := common.context("operation")
	common.shape(ctx, {"credential", "request", "scan", "assignment"}, {"terraformInventory"})

	credential := ctx.credential
	request := ctx.request
	scan := ctx.scan
	assignment := ctx.assignment
	valid_credential(credential)
	common.shape(request, {"scanId", "action", "target"}, set())
	common.shape(scan, {"scanId", "repository", "status", "allowedActions"}, {"snapshot"})
	common.shape(assignment, {"scanId", "assignmentId", "workloadId", "status", "expiresAt"}, set())

	common.permitted("operation", credential.workloadId, request.action, "tool-gateway", credential.audience)
	request.scanId == credential.scanId
	scan.scanId == credential.scanId
	assignment.scanId == credential.scanId
	assignment.assignmentId == credential.assignmentId
	assignment.workloadId == credential.workloadId
	common.eligible_assignment(assignment.status, assignment.expiresAt)
	credential.expiresAt <= floor(time.parse_rfc3339_ns(assignment.expiresAt) / 1000000000)

	credential.actions == [request.action]
	credential.targets == [request.target]
	common.repository(scan.repository)
	common.in_scope(scan.allowedActions, request.action)
	common.eligible_target(scan, request.action, request.target)
	applicability(ctx)
}

valid_credential(credential) if {
	common.shape(credential, {"workloadId", "actor", "audience", "tokenId", "issuedAt", "expiresAt", "scanId", "assignmentId", "targets", "actions"}, set())
	credential.workloadId == credential.actor
	common.uuid(credential.tokenId)
	common.uuid(credential.scanId)
	common.uuid(credential.assignmentId)
	common.integer(credential.issuedAt)
	common.integer(credential.expiresAt)
	credential.expiresAt > credential.issuedAt
	credential.expiresAt - credential.issuedAt <= 300
	now := floor(time.now_ns() / 1000000000)
	credential.issuedAt <= now + 5
	credential.expiresAt > now
}

applicability(ctx) if {
	ctx.request.action != "iac"
	not "terraformInventory" in object.keys(ctx)
}

# Only the PEP may attach evidence from trusted deterministic inventory.
applicability(ctx) if {
	ctx.request.action == "iac"
	inventory := ctx.terraformInventory
	common.shape(inventory, {"scanId", "snapshot", "terraformPresent"}, set())
	inventory.scanId == ctx.scan.scanId
	inventory.snapshot == ctx.scan.snapshot
	inventory.terraformPresent == true
}
