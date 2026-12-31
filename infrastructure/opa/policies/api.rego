package vio.api

import data.vio.common
import rego.v1

default decision := {"allow": false, "reasonCode": "DENIED"}

# Authorizes access to the verification handler. That handler still verifies
# the assignment credential and current scan record before disclosing scope.
decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	identity := ctx.identity
	request := ctx.request
	common.shape(identity, {"kind", "workloadId", "audience"}, set())
	identity.kind == "kubernetes-tokenreview"
	common.shape(request, {"destination", "method", "path", "scanId"}, set())
	common.uuid(request.scanId)
	request.method == "POST"
	request.path == sprintf("/internal/v1/scans/%s/assignment/verify", [request.scanId])
	common.permitted("api", identity.workloadId, "POST /internal/v1/scans/:scanId/assignment/verify", request.destination, identity.audience)
}

# This permit gates the scope reader. The Gateway must check current assignment
# eligibility and Tool Gateway must independently enforce the operation decision.
decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	identity := ctx.identity
	req := ctx.request
	common.shape(identity, {"kind", "workloadId", "audience"}, set())
	identity.kind == "kubernetes-tokenreview"
	common.shape(req, {"destination", "method", "path", "scanId"}, set())
	common.uuid(req.scanId)
	req.method == "POST"
	req.path == sprintf("/internal/v1/scans/%s/assignment/scope", [req.scanId])
	common.permitted("api", identity.workloadId, "POST /internal/v1/scans/:scanId/assignment/scope", req.destination, identity.audience)
}

# The Dispatcher still reads and verifies the immutable grant independently.
decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	identity := ctx.identity
	req := ctx.request
	common.shape(identity, {"kind", "workloadId", "audience"}, set())
	identity.kind == "kubernetes-tokenreview"
	common.shape(req, {"destination", "method", "path", "scanId"}, set())
	common.uuid(req.scanId)
	req.method == "POST"
	req.path == sprintf("/internal/v1/scans/%s/execution/scope", [req.scanId])
	common.permitted("api", identity.workloadId, "POST /internal/v1/scans/:scanId/execution/scope", req.destination, identity.audience)
}

# For the Orchestrator's initiation PEP after independent current assignment
# verification. A validated Gateway bearer by itself cannot satisfy this rule.
decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request", "scan", "assignment"}, set())
	identity := ctx.identity
	req := ctx.request
	scan := ctx.scan
	assignment := ctx.assignment
	common.shape(identity, {"kind", "workloadId", "audience"}, set())
	identity.kind == "kubernetes-tokenreview"
	common.shape(req, {"destination", "method", "path", "scanId"}, set())
	req.method == "POST"
	req.path == "/internal/v1/scans/initiate"
	common.uuid(req.scanId)
	common.shape(scan, {"scanId", "status"}, set())
	scan.scanId == req.scanId
	scan.status == "INITIALIZING"
	common.shape(assignment, {"scanId", "assignmentId", "workloadId", "status", "expiresAt"}, set())
	assignment.scanId == req.scanId
	common.uuid(assignment.assignmentId)
	assignment.workloadId == "orchestrator"
	common.eligible_assignment(assignment.status, assignment.expiresAt)
	common.permitted("api", identity.workloadId, "POST /internal/v1/scans/initiate", req.destination, identity.audience)
}

# The handoff verifier still checks the assignment proof and INITIALIZING state.
decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	identity := ctx.identity
	req := ctx.request
	common.shape(identity, {"kind", "workloadId", "audience"}, set())
	identity.kind == "kubernetes-tokenreview"
	common.shape(req, {"destination", "method", "path", "scanId"}, set())
	common.uuid(req.scanId)
	req.method == "POST"
	req.path == sprintf("/internal/v1/scans/%s/assignment/handoff/verify", [req.scanId])
	common.permitted("api", identity.workloadId, "POST /internal/v1/scans/:scanId/assignment/handoff/verify", req.destination, identity.audience)
}

# Audit authorizes each producer/event-type tuple without receiving event contents.
decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	identity := ctx.identity
	req := ctx.request
	common.shape(identity, {"kind", "workloadId", "audience"}, set())
	identity.kind == "kubernetes-tokenreview"
	common.shape(req, {"destination", "method", "path", "eventType"}, set())
	req.method == "POST"
	req.path == "/internal/v1/audit/events"
	is_string(req.eventType)
	common.permitted("api", identity.workloadId, sprintf("POST /internal/v1/audit/events %s", [req.eventType]), req.destination, identity.audience)
}

decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	common.shape(ctx.identity, {"kind", "workloadId", "audience"}, set())
	ctx.identity.kind == "kubernetes-tokenreview"
	common.shape(ctx.request, {"method", "path", "destination"}, set())
	ctx.request.method == "POST"
	ctx.request.path == "/internal/v1/bootstrap/worker-peer/review"
	common.permitted("api", ctx.identity.workloadId, "POST /internal/v1/bootstrap/worker-peer/review", ctx.request.destination, ctx.identity.audience)
}

decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	common.shape(ctx.identity, {"kind", "workloadId", "audience"}, set())
	ctx.identity.kind == "kubernetes-tokenreview"
	common.shape(ctx.request, {"method", "path", "destination", "executionId"}, set())
	ctx.request.method == "POST"
	common.uuid(ctx.request.executionId)
	ctx.request.path == sprintf("/internal/v1/executions/%s/worker/scope", [ctx.request.executionId])
	common.permitted("api", ctx.identity.workloadId, "POST /internal/v1/executions/:executionId/worker/scope", ctx.request.destination, ctx.identity.audience)
}

decision := common.allowed if {
	ctx := common.context("api")
	data.vio.scanner_worker.request_allowed(ctx, "api")
}

# The Dispatcher still verifies the grant, its current attempt and authoritative scan.
decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	common.shape(ctx.identity, {"kind", "workloadId", "audience"}, set())
	ctx.identity.kind == "kubernetes-tokenreview"
	common.shape(ctx.request, {"method", "path", "destination", "executionId"}, set())
	ctx.request.method == "POST"
	common.uuid(ctx.request.executionId)
	ctx.request.path == sprintf("/internal/v1/executions/%s/result/scope", [ctx.request.executionId])
	common.permitted("api", ctx.identity.workloadId, "POST /internal/v1/executions/:executionId/result/scope", ctx.request.destination, ctx.identity.audience)
}

# The receiver checks the independently verified current scan assignment before disclosing coverage.
decision := common.allowed if {
	ctx := common.context("api")
	common.shape(ctx, {"identity", "request"}, set())
	common.shape(ctx.identity, {"kind", "workloadId", "audience"}, set())
	ctx.identity.kind == "kubernetes-tokenreview"
	common.shape(ctx.request, {"method", "path", "destination", "scanId", "executionId"}, set())
	ctx.request.method == "GET"
	common.uuid(ctx.request.scanId)
	common.uuid(ctx.request.executionId)
	ctx.request.path == sprintf("/internal/v1/scans/%s/executions/%s/result", [ctx.request.scanId, ctx.request.executionId])
	common.permitted("api", ctx.identity.workloadId, "GET /internal/v1/scans/:scanId/executions/:executionId/result", ctx.request.destination, ctx.identity.audience)
}
