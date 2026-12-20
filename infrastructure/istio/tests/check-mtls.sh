#!/usr/bin/env bash
set -euo pipefail

phase=${1:-}
case "$phase" in
  permissive|strict) ;;
  *) printf 'Usage: bash %s permissive|strict\n' "$0" >&2; exit 2 ;;
esac

context=kind-security-lab
namespace=vio-ambient-test
kube=(kubectl --context "$context" -n "$namespace" --request-timeout=15s)
hostnames=(
  destination.vio-ambient-test.svc.cluster.local
  "$("${kube[@]}" get svc destination -o jsonpath='{.spec.clusterIP}')"
  "$("${kube[@]}" get pod destination -o jsonpath='{.status.podIP}')"
)

for client in allowed allowed-replica alternate plaintext; do
  "${kube[@]}" exec "$client" -- nslookup "${hostnames[0]}" | grep -F "${hostnames[1]}" >/dev/null
  for host in "${hostnames[@]}"; do
    # Preserve kubectl failure separately from BusyBox's HTTP/TCP outcome.
    result=$("${kube[@]}" exec "$client" -- sh -c '
      output=$(wget -T 3 -O - "$1" 2>&1)
      printf "wget_status=%s\n%s\n" "$?" "$output"
    ' probe "http://$host:8080/")
    if [[ "$phase" == strict && "$client" == plaintext ]]; then
      [[ "$result" != *"wget_status=0"* && "$result" != *"ambient-test"$'\n'* ]] || exit 1
      case "$result" in
        *"Connection reset by peer"*|*"connection closed prematurely"*|*"Connection refused"*) ;;
        *) printf 'Unexpected plaintext failure from %s to %s: %s\n' "$client" "$host" "$result" >&2; exit 1 ;;
      esac
      printf '%s %s %s: transport rejected\n' "$phase" "$client" "$host"
    else
      [[ "$result" == "wget_status=0"$'\n'* && "$result" == *ambient-test* ]] || exit 1
      printf '%s %s %s: HTTP response received\n' "$phase" "$client" "$host"
    fi
  done
done

bash "$(dirname "$0")/check-connectivity.sh"
