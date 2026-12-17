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
