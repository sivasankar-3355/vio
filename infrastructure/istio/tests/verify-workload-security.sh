#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."

context=kind-security-lab
kube=(kubectl --context "$context" --request-timeout=25s)
[[ $(kubectl config current-context) == "$context" ]]
[[ $(kind get clusters | awk '$0=="security-lab"') == security-lab ]]
[[ $(kind get nodes --name security-lab) == security-lab-control-plane ]]

for ns in vio-app vio-platform; do
  [[ $("${kube[@]}" get ns "$ns" -o jsonpath='{.metadata.labels.istio\.io/dataplane-mode}') == ambient ]]
  [[ $("${kube[@]}" -n "$ns" get peerauthentication default -o jsonpath='{.spec.mtls.mode}') == STRICT ]]
done
for ns in vio-app vio-platform vio-workers; do
  [[ $("${kube[@]}" get ns "$ns" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}') == restricted ]]
done
"${kube[@]}" -n istio-system rollout status deployment/istiod --timeout=60s
for component in istio-cni-node ztunnel; do
  "${kube[@]}" -n istio-system rollout status "daemonset/$component" --timeout=60s
done
"${kube[@]}" -n vio-platform rollout status deploy/vio-opa --timeout=60s
"${kube[@]}" -n vio-platform wait --for=condition=Programmed gateway/opa-waypoint --timeout=60s
"${kube[@]}" get tigerastatus calico -o json |
  jq -e 'any(.status.conditions[]; .type == "Available" and .status == "True") and
    any(.status.conditions[]; .type == "Degraded" and .status == "False")' >/dev/null
for overlay in opa-mesh assignment-mesh receiving-mesh; do
  "${kube[@]}" apply --dry-run=server -k "infrastructure/istio/$overlay" >/dev/null
done
for pair in 'vio-app vio-api-assignment' 'vio-app vio-api-operation-scope' 'vio-platform vio-issuer-bootstrap-review'; do
  read -r ns service <<< "$pair"
  "${kube[@]}" -n "$ns" get endpointslices -l "kubernetes.io/service-name=$service" -o json |
    jq -e 'all(.items[].endpoints[]?; .conditions.ready != true)' >/dev/null
done

# Read only the reviewed role and its binding. Check effective rights separately.
"${kube[@]}" get clusterrole vio-token-reviewer -o json |
  jq -e '.rules == [{apiGroups:["authentication.k8s.io"],resources:["tokenreviews"],verbs:["create"]}]' >/dev/null
"${kube[@]}" get clusterrolebinding vio-token-reviewer -o json |
  jq -e '.roleRef == {apiGroup:"rbac.authorization.k8s.io",kind:"ClusterRole",name:"vio-token-reviewer"}
    and (.subjects | sort_by(.namespace, .name)) == [
      {kind:"ServiceAccount",namespace:"vio-app",name:"api-gateway"},
      {kind:"ServiceAccount",namespace:"vio-platform",name:"workload-identity-issuer"}
    ]' >/dev/null

# Inspect the two deployed Vio workloads without fetching Secret values.
"${kube[@]}" -n vio-platform get pods -l app.kubernetes.io/name=vio-opa -o json |
  jq -e '(.items | length) == 1 and all(.items[];
    .spec.serviceAccountName == "opa" and .spec.automountServiceAccountToken == false and
    all(.spec.volumes[]?; .secret == null and
      all(.projected.sources[]?; .secret == null and .serviceAccountToken == null)))' >/dev/null
"${kube[@]}" -n vio-platform get pods -l gateway.networking.k8s.io/gateway-name=opa-waypoint -o json |
  jq -e '(.items | length) == 1 and all(.items[];
    .spec.serviceAccountName == "opa-waypoint" and .spec.automountServiceAccountToken == false and
    all(.spec.volumes[]?; .secret == null and all(.projected.sources[]?; .secret == null)) and
    [.spec.volumes[]?.projected.sources[]?.serviceAccountToken.audience | select(. != null)] == ["istio-ca"])' >/dev/null
printf '%s\n' 'Deployed OPA and waypoint ServiceAccounts, projections and Secret mount checks passed.'

node infrastructure/kubernetes/overlays/kind/verify-bootstrap.mjs

export VIO_VERIFY_DEPLOYED_ONLY=1
bash infrastructure/opa/tests/verify-mesh.sh
bash infrastructure/istio/assignment-mesh/verify-kind.sh
bash infrastructure/istio/receiving-mesh/verify-kind.sh

printf '%s\n' 'Local Kind workload security fixtures completed.'
