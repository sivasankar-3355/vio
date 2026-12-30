"""Emit only the reviewed Kind acceptance resources. No credential values are included."""
import json
import sys

resources = []
labels = {"vio.dev/workload-acceptance": "47"}


def add(api, kind, name, namespace, **fields):
    metadata = {"name": name, "labels": labels}
    if namespace:
        metadata["namespace"] = namespace
    resources.append({"apiVersion": api, "kind": kind, "metadata": metadata, **fields})


def mesh_listener(name, namespace, port, target, callers):
    add("v1", "Service", name, namespace,
        spec={"selector": target, "ports": [{"name": "http", "port": port}]})
    principals = [f"cluster.local/ns/{ns}/sa/{sa}" for ns, sa in callers]
    for action, identity_key in [("ALLOW", "principals"), ("DENY", "notPrincipals")]:
        add("security.istio.io/v1", "AuthorizationPolicy", f"{name}-{action.lower()}", namespace,
            spec={"selector": {"matchLabels": target}, "action": action, "rules": [{
                "from": [{"source": {identity_key: principals}}],
                "to": [{"operation": {"ports": [str(port)]}}],
            }]})
    calico_ingress(name, namespace, target, callers, 15008)


def calico_ingress(name, namespace, target, callers, port, deny_others=False):
    selector = " && ".join(f'{key} == "{value}"' for key, value in target.items())
    rules = [
        {"action": "Allow", "protocol": "TCP",
         "source": {"namespaceSelector": f'kubernetes.io/metadata.name == "{ns}"',
                    "serviceAccounts": {"names": [sa]}}, "destination": {"ports": [port]}}
        for ns, sa in callers
    ]
    if deny_others:
        rules.append({"action": "Deny"})
    add("projectcalico.org/v3", "NetworkPolicy", name, namespace,
        spec={"selector": selector, "types": ["Ingress"], "ingress": rules})


if sys.argv[1] in ("receivers", "sast"):
    sast = sys.argv[1] == "sast"
    add("rbac.authorization.k8s.io/v1", "ClusterRole", "vio-audit-token-reviewer", None,
        rules=[{"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"]}])
    add("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "vio-audit-token-reviewer", None,
        roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "vio-audit-token-reviewer"},
        subjects=[{"kind": "ServiceAccount", "name": "audit-service", "namespace": "vio-platform"}])
    mesh_listener("vio-audit-ingest", "vio-platform", 3006, {"vio.dev/accept-audit": "enabled"},
                  [("vio-platform", "workload-identity-issuer")] +
                  ([("vio-platform", "finding-processing")] if sast else
                   [("vio-platform", "tool-gateway"), ("vio-app", "orchestrator-agent")]))
    if not sast:
        mesh_listener("vio-api-handoff", "vio-app", 3007, {"vio.dev/accept-handoff": "enabled"},
                      [("vio-app", "orchestrator-agent")])
        mesh_listener("vio-orchestrator-accept", "vio-app", 3008, {"vio.dev/accept-initiation": "enabled"},
                      [("vio-app", "api-gateway")])
        mesh_listener("vio-tool-accept", "vio-platform", 3009, {"vio.dev/accept-operation": "enabled"},
                      [("vio-app", "orchestrator-agent")])
    calico_ingress("vio-audit-opa-api", "vio-platform",
                   {"gateway.networking.k8s.io/gateway-name": "opa-waypoint"},
                   [("vio-platform", "audit-service")], 15008)
    add("security.istio.io/v1", "AuthorizationPolicy", "vio-audit-opa-api", "vio-platform", spec={
        "targetRefs": [{"group": "", "kind": "Service", "name": "vio-opa"}],
        "action": "ALLOW",
        "rules": [{"from": [{"source": {"principals": ["cluster.local/ns/vio-platform/sa/audit-service"]}}],
                   "to": [{"operation": {
                       "hosts": ["vio-opa.vio-platform.svc.cluster.local", "vio-opa.vio-platform.svc.cluster.local:8181"],
                       "methods": ["POST"], "paths": ["/v1/data/vio/api/decision"],
                   }}]}],
    })
    if sast:
        dispatcher = [("vio-platform", "worker-dispatcher")]
        readers = [("vio-platform", "workload-identity-issuer"), ("vio-platform", "finding-processing")]
        scanner = [("vio-workers", "sast-worker")]
        mesh_listener("vio-api-worker-peer", "vio-app", 3010, {"vio.dev/sast-gateway": "enabled"}, dispatcher)
        mesh_listener("vio-api-dispatcher-scope", "vio-app", 3005, {"vio.dev/sast-gateway": "enabled"}, dispatcher)
        mesh_listener("vio-sast-dispatcher", "vio-platform", 3011, {"vio.dev/sast-dispatcher": "enabled"}, readers)
        mesh_listener("vio-sast-issuer", "vio-platform", 3012, {"vio.dev/sast-issuer": "enabled"}, scanner)
        mesh_listener("vio-sast-results", "vio-platform", 3013, {"vio.dev/sast-results": "enabled"}, scanner)
        calico_ingress("vio-sast-opa-calls", "vio-platform",
                       {"gateway.networking.k8s.io/gateway-name": "opa-waypoint"},
                       [("vio-platform", "worker-dispatcher"), ("vio-platform", "finding-processing")], 15008)
        add("security.istio.io/v1", "AuthorizationPolicy", "vio-sast-opa-api", "vio-platform", spec={
            "targetRefs": [{"group": "", "kind": "Service", "name": "vio-opa"}],
            "action": "ALLOW",
            "rules": [{"from": [{"source": {"principals": [
                "cluster.local/ns/vio-platform/sa/worker-dispatcher",
                "cluster.local/ns/vio-platform/sa/finding-processing",
            ]}}], "to": [{"operation": {
                "hosts": ["vio-opa.vio-platform.svc.cluster.local", "vio-opa.vio-platform.svc.cluster.local:8181"],
                "methods": ["POST"], "paths": ["/v1/data/vio/api/decision"],
            }}]}],
        })
elif sys.argv[1] == "redis":
    target = {"vio.dev/accept-redis": "enabled"}
    add("v1", "Service", "vio-redis-accept", "vio-data",
        spec={"selector": target, "ports": [{"name": "redis-tls", "port": 6379}]})
    calico_ingress("vio-redis-accept", "vio-data", target,
                   [("vio-platform", "tool-gateway"), ("vio-platform", "worker-dispatcher")], 6379, deny_others=True)
else:
    sys.exit("Specify receivers or redis.")

print(json.dumps({"apiVersion": "v1", "kind": "List", "items": resources}))
