package vio.scanner_worker

import data.vio.common
import rego.v1

eligible(binding) if {
	common.shape(binding, {"scanId", "executionId", "attempt", "assignmentId", "serviceAccount", "jobUid", "podUid", "action", "expiresAt", "snapshot"}, set())
	every id in [binding.scanId, binding.executionId, binding.assignmentId, binding.jobUid, binding.podUid] {
		common.uuid(id)
	}
	common.integer(binding.attempt)
	binding.attempt >= 1
	binding.attempt <= 9
	binding.serviceAccount == {"sast": "sast-worker", "sca": "sca-worker"}[binding.action]
	common.eligible_assignment("ACTIVE", binding.expiresAt)
	common.snapshot(binding.snapshot)
	common.uuid(binding.snapshot.artifactId)
}

request_allowed(ctx, category) if {
	common.shape(ctx, {"execution", "action", "audience"}, set())
	eligible(ctx.execution)
	common.permitted(category, ctx.execution.serviceAccount, ctx.action, "finding-processing", ctx.audience)
}
