#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

kube=(kubectl --context kind-security-lab --request-timeout=20s)
platform=vio-platform
app=vio-app
service=vio-opa.vio-platform.svc.cluster.local
decision=/v1/data/vio
image=docker.io/library/node:22.20.0-alpine3.21@sha256:f40aebdd0c1959821ab6d72daecafb2cd1d4c9a958e9952c1d71b84d4458f875
opa_image=docker.io/openpolicyagent/opa:1.23.3-static@sha256:897ef5d4b6620fdefbf24cc2bcb82d1fddc66d0f89235f4ca723710b722323a2
label=vio.dev/opa-mesh-fixture

# Protect existing resources before any fixture is created.
for namespace in "$platform" "$app"; do
  existing=$("${kube[@]}" -n "$namespace" get pod,svc,networkpolicy -l "$label=true" -o name)
  [[ -z "$existing" ]]
  [[ $("${kube[@]}" get ns "$namespace" -o jsonpath='{.metadata.labels.istio\.io/dataplane-mode}') == ambient ]]
done
[[ $("${kube[@]}" -n "$platform" get svc vio-opa -o jsonpath='{.metadata.labels.istio\.io/use-waypoint}') == opa-waypoint ]]
cleanup() {
  # Only objects carrying the disposable fixture label are removed.
  for namespace in "$platform" "$app"; do
    "${kube[@]}" -n "$namespace" delete pod,svc,networkpolicy -l "$label=true" --ignore-not-found --timeout=45s
  done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

pod() {
  local namespace=$1 name=$2 sa=$3 workload=$4 mode=$5
  "${kube[@]}" create -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: opa-probe-$name
  namespace: $namespace
  labels:
    $label: 'true'
    app.kubernetes.io/name: $workload
    istio.io/dataplane-mode: $mode
spec:
  serviceAccountName: $sa
  automountServiceAccountToken: false
  enableServiceLinks: false
  terminationGracePeriodSeconds: 1
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: $image
      command: [node, -e, 'setTimeout(() => {}, 900000)']
      resources:
        requests:
          cpu: 10m
          memory: 32Mi
        limits:
          cpu: 100m
          memory: 96Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
YAML
}

for namespace in "$platform" "$app"; do
  "${kube[@]}" create -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: opa-probe-egress
  namespace: $namespace
  labels:
    $label: 'true'
spec:
  podSelector:
    matchLabels:
      $label: 'true'
  policyTypes: [Ingress, Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - {protocol: UDP, port: 53}
        - {protocol: TCP, port: 53}
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: vio-platform
          podSelector:
            matchLabels:
              gateway.networking.k8s.io/gateway-name: opa-waypoint
      ports:
        - {protocol: TCP, port: 15008}
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: vio-platform
          podSelector:
            matchLabels:
              app.kubernetes.io/name: vio-opa
      ports:
        - {protocol: TCP, port: 8181}
        - {protocol: TCP, port: 15008}
YAML
done

pod "$platform" issuer workload-identity-issuer workload-identity-issuer ambient
pod "$platform" tool tool-gateway tool-gateway ambient
pod "$app" api api-gateway api-gateway ambient
# Use a permitted Pod label with a different SA to distinguish Istio from Calico.
pod "$platform" wrong worker-dispatcher tool-gateway ambient
pod "$platform" isolated worker-dispatcher worker-dispatcher ambient
pod "$app" plaintext api-gateway api-gateway none

for name in alternate headless; do
  cluster_ip=
  if [[ "$name" == headless ]]; then cluster_ip='clusterIP: None'; fi
  "${kube[@]}" create -f - <<YAML
apiVersion: v1
kind: Service
metadata:
  name: opa-probe-$name
  namespace: vio-platform
  labels:
    $label: 'true'
spec:
  $cluster_ip
  selector:
    app.kubernetes.io/name: vio-opa
  ports:
    - name: http
      port: 8181
      targetPort: http
    - name: http-alternate
      port: 8182
      targetPort: http
YAML
done

for namespace in "$platform" "$app"; do
  "${kube[@]}" -n "$namespace" wait --for=condition=Ready pod -l "$label=true" --timeout=100s
done
for namespace in "$platform" "$app"; do
  "${kube[@]}" -n "$namespace" get pod -l "$label=true" -o json |
    jq -e 'all(.items[]; (.spec.containers | length == 1) and .spec.automountServiceAccountToken == false and (.spec.volumes == null or .spec.volumes == []))' >/dev/null
done

fixtures=$(docker run --rm --network none -v "$PWD:/work:ro" "$opa_image" eval -f raw \
  -d /work/tests/fixtures.rego \
  '{"credential_issuance": data.vio.tests.issuance, "operation": data.vio.tests.operation_at(time.now_ns()), "api": data.vio.tests.api, "a2a": data.vio.tests.a2a}')
body() {
  jq -cn --arg kind "$1" --argjson fixtures "$fixtures" \
    '{input: {category: $kind, context: $fixtures[$kind]}}'
}
poke() {
  local namespace=$1 caller=$2 method=$3 host=$4 path=$5 payload=$6 sent_host=${7:-} port=${8:-8181}
  "${kube[@]}" -n "$namespace" exec "opa-probe-$caller" -- node -e '
const [method, url, body, host] = process.argv.slice(1);
const headers = {"content-type": "application/json", "content-length": Buffer.byteLength(body)};
if (host) headers.host = host;
headers["x-forwarded-client-cert"] = "URI=spiffe://cluster.local/ns/vio-platform/sa/workload-identity-issuer";
const request = require("node:http").request(url, { method, headers }, (response) => {
  const chunks = [];
  response.on("data", chunk => chunks.push(chunk));
  response.on("end", () => console.log(response.statusCode + " " + Buffer.concat(chunks).toString()));
});
request.setTimeout(2500, () => request.destroy());
request.on("error", error => console.log("transport " + (error.code ?? "timeout")));
request.end(body);
' "$method" "http://$host:$port$path" "$payload" "$sent_host"
}
expect_response() {
  local expected=$1 result
  shift
  result=$(poke "$@")
  case "$expected" in
    allow) [[ "$result" == '200 '* ]] && jq -e '.result == {allow: true, reasonCode: "ALLOWED"}' <<<"${result#200 }" >/dev/null ;;
    deny) [[ "$result" == '200 '* ]] && jq -e '.result == {allow: false, reasonCode: "DENIED"}' <<<"${result#200 }" >/dev/null ;;
    transport) [[ "$result" == 'transport '* ]] && [[ "$result" != *ENOTFOUND* && "$result" != *EAI_AGAIN* ]] ;;
    *) [[ "$result" == "$expected "* ]] ;;
  esac || { printf 'Expected %s for %s, got %s\n' "$expected" "$2 $3 $4 $5" "$result" >&2; return 1; }
  printf '%s %s %s%s -> %s\n' "$2" "$3" "$4" "$5" "$expected"
}

issue=$(body credential_issuance)
operation=$(body operation)
api=$(body api)
a2a=$(body a2a)
expect_response allow "$platform" issuer POST "$service" "$decision/credential_issuance/decision" "$issue"
expect_response allow "$platform" tool POST "$service" "$decision/operation/decision" "$operation"
expect_response allow "$app" api POST "$service" "$decision/api/decision" "$api"
expect_response deny "$platform" tool POST "$service" "$decision/a2a/decision" "$a2a"
expect_response deny "$platform" tool POST "$service" "$decision/operation/decision" \
  "$(jq -c '.input.context.request.scanId = "ababbaba-0000-4000-8000-222222222222"' <<<"$operation")"
expect_response deny "$platform" issuer POST "$service" "$decision/credential_issuance/decision" '{}'
expect_response 403 "$platform" wrong POST "$service" "$decision/credential_issuance/decision" "$issue"
expect_response 403 "$platform" tool POST "$service" "$decision/credential_issuance/decision" "$issue"
expect_response 403 "$platform" issuer POST "$service" "$decision/api/decision" "$api"
expect_response 403 "$platform" issuer GET "$service" "$decision/credential_issuance/decision" ''
expect_response 403 "$platform" issuer GET "$service" /health/ready ''
expect_response 403 "$platform" issuer GET "$service" /metrics ''
expect_response 403 "$platform" issuer GET "$service" /v1/config ''
expect_response 403 "$platform" issuer PUT "$service" /v1/policies/opa-fixture-test '{}'
expect_response 403 "$platform" issuer PATCH "$service" /v1/data/opa-fixture-test '[]'
expect_response 403 "$platform" issuer POST "$service" /v1/query '{}'
expect_response 403 "$platform" issuer POST "$service" "$decision/credential_issuance/decision" "$issue" other.invalid
expect_response 403 "$platform" issuer POST "$service" "$decision/credential_issuance%2Fdecision" "$issue"
expect_response 403 "$platform" issuer POST "$service" "$decision/credential_issuance//decision" "$issue"
expect_response allow "$platform" issuer POST "$service" "$decision/credential_issuance/%64ecision" "$issue"
expect_response 401 "$platform" issuer POST "$service" "$decision/credential_issuance/decision?explain=full" "$issue"
expect_response 401 "$platform" issuer POST "$service" "$decision/credential_issuance/decision?metrics=true" "$issue"
expect_response transport "$app" plaintext POST "$service" "$decision/api/decision" "$api"
expect_response transport "$platform" isolated POST "$service" "$decision/credential_issuance/decision" "$issue"
opa_pod_ip=$("${kube[@]}" -n "$platform" get pod -l app.kubernetes.io/name=vio-opa -o jsonpath='{.items[0].status.podIP}')
for host in "$opa_pod_ip" opa-probe-alternate.vio-platform.svc.cluster.local opa-probe-headless.vio-platform.svc.cluster.local; do
  expect_response transport "$platform" issuer POST "$host" "$decision/credential_issuance/decision" "$issue" "$service:8181"
done
expect_response transport "$platform" issuer POST opa-probe-alternate.vio-platform.svc.cluster.local "$decision/credential_issuance/decision" "$issue" "$service:8181" 8182

# Isolate the backend ztunnel check from Calico. This short-lived exception
# covers only the synthetic issuer Pod's HBONE leg, never application HTTP.
"${kube[@]}" create -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: opa-probe-backend-hbone
  namespace: vio-platform
  labels:
    $label: 'true'
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: vio-opa
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              $label: 'true'
              app.kubernetes.io/name: workload-identity-issuer
      ports:
        - {protocol: TCP, port: 15008}
YAML
since=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
for ((attempt = 0; attempt < 4; attempt++)); do
  expect_response transport "$platform" issuer POST "$opa_pod_ip" "$decision/credential_issuance/decision" "$issue" "$service:8181"
  logs=$("${kube[@]}" -n istio-system logs daemonset/ztunnel --since-time="$since")
  if grep -Eq 'src.workload="opa-probe-issuer".*opa-waypoint-only|opa-waypoint-only.*src.workload="opa-probe-issuer"' <<<"$logs"; then
    printf 'Backend ztunnel independently rejected the fixture with opa-waypoint-only\n'
    exit 0
  fi
done
printf 'Expected backend ztunnel DENY evidence was not observed\n' >&2
exit 1
