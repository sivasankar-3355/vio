package vio.a2a

import rego.v1

# Existing relationships do not establish action IDs, receiver credentials or
# delegation semantics. There are no grants while those contracts are pending.
default decision := {"allow": false, "reasonCode": "DENIED"}
