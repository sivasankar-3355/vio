#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
kube=(kubectl --context kind-security-lab --request-timeout=25s)
[[ $(kubectl config current-context) == kind-security-lab ]]
[[ $(kind get clusters | awk '$0=="security-lab"') == security-lab ]]
for ns in vio-app vio-platform; do
  [[ $("${kube[@]}" get namespace "$ns" -o jsonpath='{.metadata.labels.istio\.io/dataplane-mode}') == ambient ]]
  [[ $("${kube[@]}" -n "$ns" get peerauthentication default -o jsonpath='{.spec.mtls.mode}') == STRICT ]]
  [[ -z $("${kube[@]}" -n "$ns" get pods -l vio.dev/receiving-fixture=true -o name) ]]
done
[[ $("${kube[@]}" -n vio-platform get svc vio-opa -o jsonpath='{.metadata.labels.istio\.io/use-waypoint}') == opa-waypoint ]]
for pair in 'vio-app vio-api-assignment' 'vio-app vio-api-operation-scope' 'vio-platform vio-issuer-bootstrap-review'; do
  read -r ns svc <<< "$pair"
  "${kube[@]}" -n "$ns" get endpointslices -l "kubernetes.io/service-name=$svc" -o json |
    jq -e 'all(.items[].endpoints[]?; .conditions.ready != true)' >/dev/null
done
image=docker.io/library/node:22.20.0-alpine3.21@sha256:f40aebdd0c1959821ab6d72daecafb2cd1d4c9a958e9952c1d71b84d4458f875
scratch=$(mktemp -d)
acceptance=${VIO_ACCEPTANCE:-0}
expiry=$(node -e 'console.log(new Date(Date.now() + 420000).toISOString())')
cleanup() {
  local status=$? ns
  trap - EXIT
  for ns in vio-app vio-platform; do
    "${kube[@]}" -n "$ns" delete pod -l vio.dev/receiving-fixture=true --ignore-not-found --timeout=30s
  done
  rm -rf "$scratch"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
node_modules/.bin/esbuild infrastructure/istio/receiving-mesh/probe.ts --tsconfig=tsconfig.base.json \
  --bundle --platform=node --format=cjs --outfile="$scratch/probe.cjs"
for overlay in opa-mesh receiving-mesh; do
  if [[ ${VIO_VERIFY_DEPLOYED_ONLY:-0} != 1 ]]; then
    "${kube[@]}" apply --dry-run=server -k "infrastructure/istio/$overlay"
    "${kube[@]}" apply -k "infrastructure/istio/$overlay"
  fi
done
"${kube[@]}" -n vio-platform rollout status deploy/vio-opa --timeout=60s
pod() {
  local ns=$1 name=$2 account=$3 workload=$4 mode=$5 reviewer=$6 projections=$7
  "${kube[@]}" create -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: receiver-probe-$name
  namespace: $ns
  labels:
    app.kubernetes.io/name: $workload
$(if [[ $name == gateway ]]; then printf '%s\n' "    vio.dev/private-assignment: 'enabled'" "    vio.dev/operation-scope: 'enabled'"; fi)
$(if [[ $name == issuer ]]; then printf '%s\n' "    vio.dev/bootstrap-review: 'enabled'"; fi)
$(if [[ $acceptance == 1 && $name == gateway ]]; then printf '%s\n' "    vio.dev/accept-handoff: 'enabled'"; fi)
$(if [[ $acceptance == 1 && $name == orchestrator ]]; then printf '%s\n' "    vio.dev/accept-initiation: 'enabled'"; fi)
$(if [[ $acceptance == 1 && $name == tool ]]; then printf '%s\n' "    vio.dev/accept-operation: 'enabled'"; fi)
    vio.dev/receiving-fixture: 'true'
    istio.io/dataplane-mode: $mode
spec:
  serviceAccountName: $account
  automountServiceAccountToken: false
  activeDeadlineSeconds: 480
  enableServiceLinks: false
  terminationGracePeriodSeconds: 1
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: probe
      image: $image
      command: [node, -e, 'setTimeout(() => {}, 480000)']
      env:
        - {name: VIO_ACCEPTANCE, value: "$acceptance"}
        - {name: VIO_FIXTURE_EXPIRES, value: "$expiry"}
        - name: POD_IP
          valueFrom: {fieldRef: {fieldPath: status.podIP}}
      resources:
        requests: {cpu: 10m, memory: 32Mi}
        limits: {cpu: 200m, memory: 128Mi}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: [ALL]}
      volumeMounts:
        - {name: scratch, mountPath: /tmp}
$(if [[ $reviewer == true ]]; then printf '%s\n' '        - {name: reviewer, mountPath: /var/run/vio/kubernetes-api, readOnly: true}'; fi)
$(if [[ $projections != none ]]; then printf '%s\n' '        - {name: bootstrap, mountPath: /var/run/vio/bootstrap, readOnly: true}'; fi)
  volumes:
    - name: scratch
      emptyDir: {medium: Memory, sizeLimit: 8Mi}
$(if [[ $reviewer == true ]]; then cat <<'REVIEWER'
    - name: reviewer
      projected:
        sources:
          - serviceAccountToken:
              audience: https://kubernetes.default.svc.cluster.local
              expirationSeconds: 600
              path: token
          - configMap:
              name: kube-root-ca.crt
              items: [{key: ca.crt, path: ca.crt}]
REVIEWER
fi)
$(if [[ $projections != none ]]; then
  printf '%s\n' '    - name: bootstrap' '      projected:' '        sources:'
  for audience in $projections; do
    printf '%s\n' '          - serviceAccountToken:' "              audience: $audience" '              expirationSeconds: 600' "              path: $audience.token"
  done
fi)
YAML
}
pod vio-app gateway api-gateway api-gateway ambient true "vio-orchestrator vio-api-gateway"
agent_audiences='vio-workload-identity-issuer'
audit_audience=
if [[ $acceptance == 1 ]]; then
  agent_audiences+=' vio-audit-service vio-api-gateway'
  audit_audience=' vio-audit-service'
fi
pod vio-app orchestrator orchestrator-agent orchestrator-agent ambient false "$agent_audiences"
pod vio-platform issuer workload-identity-issuer workload-identity-issuer ambient true "vio-api-gateway$audit_audience"
pod vio-platform tool tool-gateway tool-gateway ambient false "vio-api-gateway vio-workload-identity-issuer$audit_audience"
pod vio-platform wrong worker-dispatcher tool-gateway ambient false none
pod vio-platform plain tool-gateway tool-gateway none false none
for ns in vio-app vio-platform; do
  "${kube[@]}" -n "$ns" wait --for=condition=Ready pod -l vio.dev/receiving-fixture=true --timeout=60s
  "${kube[@]}" -n "$ns" get pods -l vio.dev/receiving-fixture=true -o json |
    jq -e 'all(.items[]; [.spec.containers[].name] == ["probe"] and .spec.automountServiceAccountToken == false)' >/dev/null
done
fixture() {
  local ns=$1 name=$2
  shift 2
  "${kube[@]}" -n "$ns" exec -i "receiver-probe-$name" -- "$@"
}
for binding in 'vio-app gateway' 'vio-app orchestrator' 'vio-platform issuer' 'vio-platform tool'; do
  read -r ns name <<< "$binding"
  "${kube[@]}" -n "$ns" cp "$scratch/probe.cjs" "receiver-probe-$name:/tmp/probe.cjs"
  digest=$(fixture "$ns" "$name" sha256sum /tmp/probe.cjs </dev/null | awk '{print $1}')
  [[ $digest == "$(shasum -a 256 "$scratch/probe.cjs" | awk '{print $1}')" ]]
done
fixture vio-app gateway sh -c 'node /tmp/probe.cjs gateway > /tmp/gateway.log 2>&1 </dev/null &' </dev/null
if [[ $acceptance == 1 ]]; then
  fixture vio-app orchestrator sh -c 'node /tmp/probe.cjs serve-initiation > /tmp/initiate.log 2>&1 </dev/null &' </dev/null
fi
fixture vio-platform issuer sh -c 'node /tmp/probe.cjs review > /tmp/review.log 2>&1 </dev/null &' </dev/null
for pair in 'vio-app vio-api-operation-scope' 'vio-platform vio-issuer-bootstrap-review'; do
  read -r ns svc <<< "$pair"
  for ((tries=0; tries<30; tries++)); do
    if "${kube[@]}" -n "$ns" get endpointslices -l "kubernetes.io/service-name=$svc" -o json |
      jq -e 'any(.items[].endpoints[]?; .conditions.ready)' >/dev/null; then break; fi
    sleep 1
  done
  [[ $tries -lt 30 ]]
done

if [[ $acceptance == 1 ]]; then
  for pair in 'vio-app vio-api-handoff' 'vio-app vio-orchestrator-accept'; do
    read -r ns service <<< "$pair"
    for ((tries=0; tries<30; tries++)); do
      if "${kube[@]}" -n "$ns" get endpointslices -l "kubernetes.io/service-name=$service" -o json |
        jq -e 'any(.items[].endpoints[]?; .conditions.ready)' >/dev/null; then break; fi
      sleep 1
    done
    [[ $tries -lt 30 ]]
  done
  for case in valid audience proof scan; do
    fixture vio-app gateway node /tmp/probe.cjs call-initiation "$case"
  done
  fixture vio-app gateway touch /tmp/expired
  fixture vio-app gateway node /tmp/probe.cjs call-initiation expired
  fixture vio-app gateway rm /tmp/expired
  fixture vio-app orchestrator node /tmp/probe.cjs audit-lost-ack
  for case in audience sensitive wrong-event; do
    fixture vio-app orchestrator node /tmp/probe.cjs audit-denial "$case"
  done
else
  fixture vio-app gateway cat /var/run/vio/bootstrap/vio-orchestrator.token |
    fixture vio-app orchestrator node /tmp/probe.cjs initiate
fi
fixture vio-app gateway cat /var/run/vio/bootstrap/vio-api-gateway.token |
  fixture vio-app orchestrator node /tmp/probe.cjs wrong-gateway-audience

scope_path=/internal/v1/scans/11111111-1111-4111-8111-111111111111/assignment/scope
gateway_ip=$("${kube[@]}" -n vio-app get pod receiver-probe-gateway -o jsonpath='{.status.podIP}')
issuer_ip=$("${kube[@]}" -n vio-platform get pod receiver-probe-issuer -o jsonpath='{.status.podIP}')
check() {
  local ns=$1 pod=$2 url=$3 status=$4
  fixture "$ns" "$pod" node -e '
    const [url, status] = process.argv.slice(1);
    fetch(url, { method:"POST", signal: AbortSignal.timeout(2500) })
      .then((response) => {
        if (String(response.status) !== status) throw new Error("Unexpected HTTP " + response.status);
      }, (error) => { if (status !== "blocked") throw error; })
      .catch((error) => { console.error(error.message); process.exitCode = 1; });
  ' "$url" "$status"
}
for host in vio-api-operation-scope.vio-app.svc.cluster.local "$gateway_ip"; do
  check vio-platform tool "http://$host:3003$scope_path" 401
  check vio-platform wrong "http://$host:3003$scope_path" blocked
  check vio-platform plain "http://$host:3003$scope_path" blocked
  check vio-platform issuer "http://$host:3003$scope_path" blocked
done
for host in vio-issuer-bootstrap-review.vio-platform.svc.cluster.local "$issuer_ip"; do
  check vio-app orchestrator "http://$host:3004/internal/v1/bootstrap/gateway/review" 401
  check vio-app gateway "http://$host:3004/internal/v1/bootstrap/gateway/review" blocked
  check vio-platform wrong "http://$host:3004/internal/v1/bootstrap/gateway/review" blocked
done
check vio-platform tool "http://$gateway_ip:3002${scope_path%scope}verify" blocked
fixture vio-platform tool node -e '
  const token = require("node:fs").readFileSync("/var/run/vio/bootstrap/vio-workload-identity-issuer.token","utf8").trim();
  fetch(process.argv[1], { method:"POST", signal: AbortSignal.timeout(4000), headers:{authorization:"Bearer "+token} })
    .then((response) => { if (response.status !== 401) throw new Error("Wrong audience accepted"); })
    .catch((error) => { console.error(error.message); process.exitCode = 1; });
' "http://vio-api-operation-scope.vio-app.svc.cluster.local:3003$scope_path"
if [[ $acceptance == 1 ]]; then
  audit_ip=$("${kube[@]}" -n vio-platform get pod vio-47-audit -o jsonpath='{.status.podIP}')
  orchestrator_ip=$("${kube[@]}" -n vio-app get pod receiver-probe-orchestrator -o jsonpath='{.status.podIP}')
  for host in vio-audit-ingest.vio-platform.svc.cluster.local "$audit_ip"; do
    check vio-platform wrong "http://$host:3006/internal/v1/audit/events" blocked
    check vio-platform plain "http://$host:3006/internal/v1/audit/events" blocked
  done
  for host in vio-api-handoff.vio-app.svc.cluster.local "$gateway_ip"; do
    check vio-platform tool "http://$host:3007${scope_path%scope}handoff/verify" blocked
    check vio-app orchestrator "http://$host:3007${scope_path%scope}handoff/verify" 401
  done
  for host in vio-orchestrator-accept.vio-app.svc.cluster.local "$orchestrator_ip"; do
    check vio-platform tool "http://$host:3008/internal/v1/scans/initiate" blocked
  done
fi
printf '%s\n' 'Private Service DNS and direct Pod IP isolation passed'

if [[ $acceptance == 1 ]]; then
  (umask 077; fixture vio-app orchestrator cat /var/run/vio/bootstrap/vio-workload-identity-issuer.token |
    fixture vio-platform issuer node /tmp/probe.cjs issue >"$scratch/issued")
  fixture vio-platform tool node /tmp/probe.cjs receive <"$scratch/issued" &
else
  (
    fixture vio-app orchestrator cat /var/run/vio/bootstrap/vio-workload-identity-issuer.token |
      fixture vio-platform issuer node /tmp/probe.cjs issue |
      fixture vio-platform tool node /tmp/probe.cjs receive
  ) &
fi
pipeline=$!
if [[ $acceptance == 1 ]]; then
  for ((tries=0; tries<60; tries++)); do
    if fixture vio-platform tool test -e /tmp/audit-outage-ready </dev/null 2>"$scratch/wait.log"; then break; fi
    if ! kill -0 "$pipeline" 2>/dev/null; then wait "$pipeline"; exit 1; fi
    sleep 0.2
  done
  [[ $tries -lt 60 ]]
  fixture vio-app orchestrator node /tmp/probe.cjs remote-receive <"$scratch/issued"
  rm -f "$scratch/issued"
  tool_ip=$("${kube[@]}" -n vio-platform get pod receiver-probe-tool -o jsonpath='{.status.podIP}')
  for host in vio-tool-accept.vio-platform.svc.cluster.local "$tool_ip"; do
    check vio-platform wrong "http://$host:3009/" blocked
    check vio-platform plain "http://$host:3009/" blocked
  done
  audit_admin() {
    "${kube[@]}" -n vio-platform exec -i vio-47-audit -c audit -- node /tmp/audit-admin.cjs "$1" <"$VIO_AUDIT_CREDENTIALS"
  }
  audit_admin outage
  fixture vio-platform tool touch /tmp/audit-outage
  fixture vio-app gateway node /tmp/probe.cjs call-initiation outage
  fixture vio-app orchestrator cat /var/run/vio/bootstrap/vio-workload-identity-issuer.token |
    fixture vio-platform issuer node /tmp/probe.cjs issue-outage
  for ((tries=0; tries<50; tries++)); do
    if fixture vio-platform tool test -e /tmp/audit-outage-checked </dev/null 2>"$scratch/wait.log"; then break; fi
    sleep 0.2
  done
  [[ $tries -lt 50 ]]
  audit_admin restore
  fixture vio-platform tool touch /tmp/audit-restored
fi
for ((tries=0; tries<60; tries++)); do
  if fixture vio-platform tool test -e /tmp/receiver-ready </dev/null 2>"$scratch/wait.log"; then break; fi
  if ! kill -0 "$pipeline" 2>/dev/null; then wait "$pipeline"; exit 1; fi
  sleep 0.2
done
[[ $tries -lt 60 ]]
fixture vio-app gateway touch /tmp/revoked
if [[ $acceptance == 1 ]]; then fixture vio-app gateway node /tmp/probe.cjs call-initiation revoked; fi
fixture vio-platform tool touch /tmp/recheck
wait "$pipeline"
