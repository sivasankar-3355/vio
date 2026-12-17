package system.health

import rego.v1

live := true

default ready := false

ready if {
	is_string(data.vio_permissions.revision)
	some grant in data.vio_permissions.grants
	grant.category == "credential_issuance"
	some operation in data.vio_permissions.grants
	operation.category == "operation"
	some api in data.vio_permissions.grants
	api.category == "api"
	every policy in [data.vio.credential_issuance.decision, data.vio.operation.decision, data.vio.api.decision, data.vio.a2a.decision] {
		policy == data.vio.common.denied
	}
}
