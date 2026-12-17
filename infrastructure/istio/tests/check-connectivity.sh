#!/usr/bin/env bash
set -euo pipefail

context=kind-security-lab
namespace=vio-ambient-test
kube=(kubectl --context "$context" -n "$namespace" --request-timeout=15s)
destination_ip=$("${kube[@]}" get pod destination -o jsonpath='{.status.podIP}')
service_ip=$("${kube[@]}" get svc destination -o jsonpath='{.spec.clusterIP}')
opa=("$(kubectl --context "$context" -n vio-platform get svc vio-opa -o jsonpath='{.spec.clusterIP}')")
opa+=("$(kubectl --context "$context" -n vio-platform get pods -l app.kubernetes.io/name=vio-opa -o jsonpath='{.items[0].status.podIP}')")
dns=destination.vio-ambient-test.svc.cluster.local

"${kube[@]}" exec allowed -- nslookup "$dns" | grep -F "$service_ip"
for host in "$dns" "$service_ip" "$destination_ip"; do
  result=$("${kube[@]}" exec allowed -- wget -T 3 -qO- "http://$host:8080/")
  [[ "$result" == ambient-test ]]
  printf 'allowed HTTP via %s\n' "$host"
done

expect_blocked() {
  local client=$1 url=$2 result
  # The remote shell must run and wget must time out. A kubectl error or an
  # HTTP denial from the destination cannot satisfy a NetworkPolicy probe.
  result=$("${kube[@]}" exec "$client" -- sh -c 'wget -T 3 -O /dev/null "$1" 2>&1 || true' probe "$url")
  if [[ "$result" != *"timed out"* ]]; then
    printf 'Expected a connection timeout from %s to %s\n' "$client" "$url" >&2
    return 1
  fi
  printf 'blocked %s to %s\n' "$client" "$url"
}

for host in "$service_ip" "$destination_ip"; do
  expect_blocked denied "http://$host:8080/"
done
for host in "${opa[@]}"; do
  [[ -n "$host" ]]
  expect_blocked allowed "http://$host:8181/health/live"
done
