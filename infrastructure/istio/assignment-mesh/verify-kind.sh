#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
kube=(kubectl --context kind-security-lab --request-timeout=25s)
[[ $(kubectl config current-context) == kind-security-lab ]]
[[ $(kind get clusters | awk '$0=="security-lab"') == security-lab ]]
for ns in vio-app vio-platform; do
  [[ $("${kube[@]}" get namespace "$ns" -o jsonpath='{.metadata.labels.istio\.io/dataplane-mode}') == ambient ]]
  [[ $("${kube[@]}" -n "$ns" get peerauthentication default -o jsonpath='{.spec.mtls.mode}') == STRICT ]]
  [[ -z $("${kube[@]}" -n "$ns" get pods -l vio.dev/assignment-fixture=true -o name) ]]
done
[[ $("${kube[@]}" -n vio-platform get svc vio-opa -o jsonpath='{.metadata.labels.istio\.io/use-waypoint}') == opa-waypoint ]]
if [[ -n $("${kube[@]}" -n vio-app get networkpolicy.networking.k8s.io vio-api-assignment-issuer --ignore-not-found -o name) ]]; then
  printf 'Replace the older label-only policy using the migration in the assignment mesh README before testing.\n' >&2
  exit 1
fi
[[ -z $("${kube[@]}" -n vio-app get authorizationpolicy,networkpolicies.projectcalico.org -l vio.dev/assignment-fixture=true -o name) ]]
image=docker.io/library/node:22.20.0-alpine3.21@sha256:f40aebdd0c1959821ab6d72daecafb2cd1d4c9a958e9952c1d71b84d4458f875
scratch=$(mktemp -d)
cleanup() {
  local result=$? ns
  if [[ $result != 0 ]]; then
    "${kube[@]}" -n vio-app exec assignment-probe-gateway -- cat /tmp/gateway.log || true
  fi
  for ns in vio-app vio-platform; do
    "${kube[@]}" -n "$ns" delete pod -l vio.dev/assignment-fixture=true --ignore-not-found --timeout=30s
  done
  "${kube[@]}" -n vio-app delete authorizationpolicy,networkpolicies.projectcalico.org \
    -l vio.dev/assignment-fixture=true --ignore-not-found --timeout=30s
  rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
node_modules/.bin/esbuild infrastructure/istio/assignment-mesh/probe.ts --tsconfig=tsconfig.base.json --bundle --platform=node --format=cjs --outfile="$scratch/probe.cjs"
if [[ ${VIO_VERIFY_DEPLOYED_ONLY:-0} != 1 ]]; then
  "${kube[@]}" apply --dry-run=server -k infrastructure/istio/assignment-mesh
  "${kube[@]}" apply -k infrastructure/istio/assignment-mesh
fi

pod() {
  local ns=$1 name=$2 account=$3 workload=$4 mode=$5 reviewer=$6 projections=$7 private=$8
  "${kube[@]}" create -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: assignment-probe-$name
  namespace: $ns
  labels:
    app.kubernetes.io/name: $workload
    vio.dev/private-assignment: '$private'
    vio.dev/assignment-fixture: 'true'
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
$(if [[ $projections == true ]]; then printf '%s\n' '        - {name: bootstrap, mountPath: /var/run/vio/bootstrap, readOnly: true}'; fi)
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
$(if [[ $projections == true ]]; then cat <<'BOOTSTRAP'
    - name: bootstrap
      projected:
        sources:
          - serviceAccountToken:
              audience: vio-api-gateway
              expirationSeconds: 600
              path: vio-api-gateway.token
          - serviceAccountToken:
              audience: vio-workload-identity-issuer
              expirationSeconds: 600
              path: vio-workload-identity-issuer.token
BOOTSTRAP
fi)
YAML
}

pod vio-app gateway api-gateway api-gateway ambient true false enabled
pod vio-app orchestrator orchestrator-agent orchestrator-agent ambient false true disabled
pod vio-platform issuer workload-identity-issuer workload-identity-issuer ambient true true disabled
pod vio-platform wrong worker-dispatcher workload-identity-issuer ambient false false disabled
pod vio-platform plaintext workload-identity-issuer workload-identity-issuer none false false disabled

for ns in vio-app vio-platform; do
  "${kube[@]}" -n "$ns" wait pod -l vio.dev/assignment-fixture=true --for=condition=Ready --timeout=90s
  [[ $("${kube[@]}" -n "$ns" get pod -l vio.dev/assignment-fixture=true -o jsonpath='{range .items[*]}{.spec.containers[*].name}{"\n"}{end}' | sort -u) == probe ]]
done
upload() {
  "${kube[@]}" -n "$1" exec -i "assignment-probe-$2" -- node -e 'process.stdin.pipe(require("node:fs").createWriteStream("/tmp/probe.cjs"))' < "$scratch/probe.cjs"
}
upload vio-app gateway
for caller in issuer wrong plaintext; do upload vio-platform "$caller"; done
"${kube[@]}" -n vio-app exec assignment-probe-gateway -- sh -c 'node /tmp/probe.cjs gateway >/tmp/gateway.log 2>&1 </dev/null &'
for attempt in {1..12}; do
  if "${kube[@]}" -n vio-platform exec assignment-probe-issuer -- node -e 'fetch("http://vio-api-assignment.vio-app.svc.cluster.local:3002/", {signal:AbortSignal.timeout(1500)}).then(r=>{if(r.status!==404)process.exit(1)},()=>process.exit(1))'; then break; fi
  [[ $attempt != 12 ]]
  sleep 1
done

# Pipe bound credentials directly between fixture processes. Never print them.
for mode in wrong correct; do
  audience=vio-workload-identity-issuer
  [[ $mode == correct ]] || audience=vio-api-gateway
  "${kube[@]}" -n vio-app exec assignment-probe-orchestrator -- cat "/var/run/vio/bootstrap/$audience.token" |
    "${kube[@]}" -n vio-platform exec -i assignment-probe-issuer -- node /tmp/probe.cjs "$mode"
done
gateway_ip=$("${kube[@]}" -n vio-app get pod assignment-probe-gateway -o jsonpath='{.status.podIP}')
[[ -n "$gateway_ip" ]]
"${kube[@]}" -n vio-platform exec assignment-probe-issuer -- node /tmp/probe.cjs issuer-direct "$gateway_ip"
for caller in wrong plaintext; do
  "${kube[@]}" -n vio-platform exec "assignment-probe-$caller" -- node /tmp/probe.cjs network
  "${kube[@]}" -n vio-platform exec "assignment-probe-$caller" -- node /tmp/probe.cjs network "$gateway_ip"
done

# Simulate an overbroad public ALLOW only on the disposable Gateway. Let the
# enrolled fixture reach ztunnel over HBONE so Calico cannot mask the mesh DENY.
"${kube[@]}" create -f - <<'POLICIES'
apiVersion: projectcalico.org/v3
kind: NetworkPolicy
metadata:
  name: assignment-probe-hbone
  namespace: vio-app
  labels: {vio.dev/assignment-fixture: 'true'}
spec:
  order: 10
  selector: vio.dev/assignment-fixture == "true" && vio.dev/private-assignment == "enabled"
  types: [Ingress]
  ingress:
    - action: Allow
      protocol: TCP
      source:
        namespaceSelector: kubernetes.io/metadata.name == "vio-platform"
        selector: vio.dev/assignment-fixture == "true"
        serviceAccounts:
          names: [worker-dispatcher]
      destination:
        ports: [15008]
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: assignment-probe-public-allow
  namespace: vio-app
  labels: {vio.dev/assignment-fixture: 'true'}
spec:
  selector:
    matchLabels:
      vio.dev/assignment-fixture: 'true'
      vio.dev/private-assignment: enabled
  action: ALLOW
  rules:
    - from:
        - source:
            principals: [cluster.local/ns/vio-platform/sa/worker-dispatcher]
      to:
        - operation:
            ports: ['3000', '3002']
POLICIES
since=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
for attempt in {1..4}; do
  "${kube[@]}" -n vio-platform exec assignment-probe-wrong -- node /tmp/probe.cjs network
  "${kube[@]}" -n vio-platform exec assignment-probe-wrong -- node /tmp/probe.cjs network "$gateway_ip"
  logs=$("${kube[@]}" -n istio-system logs daemonset/ztunnel --since-time="$since")
  if grep -Eq 'src.workload="assignment-probe-wrong".*vio-api-assignment-deny-other-callers|vio-api-assignment-deny-other-callers.*src.workload="assignment-probe-wrong"' <<<"$logs"; then
    printf 'ztunnel enforced the private-port DENY despite overlapping ALLOW and direct Pod IP requests\n'
    break
  fi
  [[ $attempt != 4 ]]
done
"${kube[@]}" get tigerastatus
