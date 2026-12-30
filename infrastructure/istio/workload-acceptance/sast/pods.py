"""Generated test pods. Secrets are created separately and never printed."""
import json
import sys

node = "docker.io/library/node:22.20.0-alpine3.21@sha256:f40aebdd0c1959821ab6d72daecafb2cd1d4c9a958e9952c1d71b84d4458f875"
redis = "docker.io/library/redis:8.2-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3"
restricted = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
              "capabilities": {"drop": ["ALL"]}}
pod_security = {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}}
label = {"vio.dev/connected-sast": "10"}

def mount(name, path, ro=False):
    return {"name": name, "mountPath": path, "readOnly": ro}

def volume(name, source):
    return {"name": name, **source}

def token(audience, path):
    return {"serviceAccountToken": {"audience": audience, "expirationSeconds": 600, "path": path}}

def base(account):
    return {"serviceAccountName": account, "automountServiceAccountToken": False,
            "restartPolicy": "Never", "enableServiceLinks": False,
            "terminationGracePeriodSeconds": 2, "securityContext": pod_security}

def make(name, account, ns, audiences=(), reviewer=False):
    spec = base(account)
    spec["activeDeadlineSeconds"] = 360
    volumes = [volume("tmp", {"emptyDir": {"sizeLimit": "32Mi"}}),
               volume("fixture", {"configMap": {"name": "vio-10-input"}})]
    mounts = [mount("tmp", "/tmp"), mount("fixture", "/fixture", True)]
    if audiences:
        volumes.append(volume("bootstrap", {"projected": {"sources": [token(x, x + ".token") for x in audiences]}}))
        mounts.append(mount("bootstrap", "/var/run/vio/bootstrap", True))
    if reviewer:
        volumes.append(volume("review", {"projected": {"sources": [
            token("https://kubernetes.default.svc.cluster.local", "token"),
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
        ]}}))
        mounts.append(mount("review", "/var/run/vio/kubernetes-api", True))
    container = {"name": "service", "image": node, "command": ["node", "-e", "setTimeout(()=>{},360000)"],
                 "env": [{"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}],
                 "securityContext": restricted, "volumeMounts": mounts,
                 "resources": {"requests": {"cpu": "25m", "memory": "48Mi"}, "limits": {"cpu": "600m", "memory": "192Mi"}}}
    spec.update(volumes=volumes, containers=[container])
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "vio-10-" + name, "namespace": ns,
            "labels": {**label, "app.kubernetes.io/name": account, "vio.dev/sast-"+name: "enabled"}}, "spec": spec}

if sys.argv[1] == "services":
    mongo = sys.argv[2]
    gateway = make("gateway", "api-gateway", "vio-app", reviewer=True)
    dispatcher = make("dispatcher", "worker-dispatcher", "vio-platform", ("vio-api-gateway",))
    issuer = make("issuer", "workload-identity-issuer", "vio-platform", ("vio-worker-execution-reader", "vio-audit-service"), True)
    issuer["spec"]["volumes"].append(volume("signing", {"secret": {"secretName": "vio-10-signing", "defaultMode": 288}}))
    issuer["spec"]["containers"][0]["volumeMounts"].append(mount("signing", "/keys", True))
    fp = make("results", "finding-processing", "vio-platform", ("vio-worker-execution-reader", "vio-audit-service"))
    spec = fp["spec"]
    spec["volumes"] += [
        volume("public", {"configMap": {"name": "vio-10-public"}}),
        volume("storage", {"secret": {"secretName": "vio-10-storage", "defaultMode": 288}}),
        volume("redis", {"secret": {"secretName": "vio-10-redis", "defaultMode": 288}}),
        volume("db", {"emptyDir": {"sizeLimit": "400Mi"}}),
    ]
    spec["containers"][0]["volumeMounts"] += [mount("public", "/keys", True), mount("storage", "/storage", True)]
    spec["containers"] += [
        {"name": "mongo", "image": mongo, "imagePullPolicy": "IfNotPresent", "command": ["mongod","--auth","--bind_ip","127.0.0.1","--dbpath","/data/db","--wiredTigerCacheSizeGB","0.25"],
         "securityContext": restricted, "volumeMounts": [mount("db", "/data/db"), mount("tmp", "/tmp")],
         "resources": {"requests": {"cpu": "50m", "memory": "256Mi"}, "limits": {"cpu": "1", "memory": "768Mi"}}},
        {"name": "redis", "image": redis, "command": ["redis-server","--bind","127.0.0.1","--aclfile","/redis/users.acl","--save","","--appendonly","no","--dir","/tmp"],
         "securityContext": restricted, "volumeMounts": [mount("redis", "/redis", True), mount("tmp", "/tmp")],
         "resources": {"requests": {"cpu": "10m", "memory": "24Mi"}, "limits": {"cpu": "200m", "memory": "96Mi"}}},
    ]
    items = [gateway, dispatcher, issuer, fp]
else:
    job_name, image = sys.argv[2:4]
    spec = base("sast-worker")
    spec["volumes"] = [
        volume("tmp", {"emptyDir": {"sizeLimit": "32Mi"}}),
        volume("fixture", {"configMap": {"name": "vio-10-execution"}}),
        volume("identity", {"projected": {"sources": [token("vio-workload-identity-issuer", "token")]}}),
    ]
    spec["containers"] = [{"name": "semgrep", "image": image, "imagePullPolicy": "Never",
        "securityContext": restricted,
        "volumeMounts": [mount("tmp", "/tmp"), mount("identity", "/identity", True), mount("fixture", "/fixture", True)],
        "resources": {"requests": {"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "32Mi"},
                      "limits": {"cpu": "1", "memory": "512Mi", "ephemeral-storage": "64Mi"}}}]
    worker_labels = {**label, "istio.io/dataplane-mode": "ambient"}
    items = [
        {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"namespace": "vio-workers", "name": job_name, "labels": label},
         "spec": {"suspend": True, "backoffLimit": 0, "parallelism": 1, "completions": 1, "activeDeadlineSeconds": 90,
                  "template": {"metadata": {"labels": worker_labels, "annotations": {"sidecar.istio.io/inject": "false"}}, "spec": spec}}},
        {"apiVersion": "security.istio.io/v1", "kind": "PeerAuthentication",
         "metadata": {"name": "vio-10-sast", "namespace": "vio-workers", "labels": label},
         "spec": {"selector": {"matchLabels": label}, "mtls": {"mode": "STRICT"}}},
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
         "metadata": {"name": "vio-10-sast", "namespace": "vio-workers", "labels": label},
         "spec": {"podSelector": {"matchLabels": label}, "policyTypes": ["Ingress","Egress"], "ingress": [],
                  "egress": [
                      {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                               "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                       "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
                      {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "vio-platform"}},
                               "podSelector": {"matchLabels": {"vio.dev/sast-"+name: "enabled"}}} for name in ["issuer", "results"]],
                       "ports": [{"protocol": "TCP", "port": 15008}]},
                  ]}}
    ]

print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
