#!/usr/bin/env bash
set -euo pipefail

kube=(kubectl --context kind-security-lab -n vio-ambient-test --request-timeout=15s)
dns=destination.vio-ambient-test.svc.cluster.local
service=$("${kube[@]}" get svc destination -o jsonpath='{.spec.clusterIP}')
pod=$("${kube[@]}" get pod destination -o jsonpath='{.status.podIP}')
claimed_identity='X-Forwarded-Client-Cert: URI=spiffe://cluster.local/ns/vio-ambient-test/sa/allowed'

request() {
  local expected=$1 client=$2 method=$3 host=$4 path=$5 result
  result=$("${kube[@]}" exec "$client" -- sh -c '
    method=$1 url=$2 claim=$3
    set -- -T 3 -S -O -
    if [ "$method" = POST ]; then
      set -- "$@" --header "Content-Type: application/json" --post-data "{}"
    fi
    if [ -n "$claim" ]; then set -- "$@" --header "$claim"; fi
    output=$(wget "$@" "$url" 2>&1)
    printf "wget_status=%s\n%s\n" "$?" "$output"
  ' probe "$method" "http://$host:8080$path" "${6:-}")
  case "$expected" in
    ok) [[ "$result" == "wget_status=0"$'\n'* && "$result" == *ambient-test* ]] ;;
    http-denied) [[ "$result" == *'HTTP/1.1 403'* ]] ;;
    transport-denied)
      [[ "$result" != "wget_status=0"$'\n'* ]] || return 1
      case "$result" in
        *'Connection reset by peer'*|*'connection closed prematurely'*|*'Connection refused'*|*'error getting response'*) ;;
        *) printf 'Unexpected transport result: %s\n' "$result" >&2; return 1 ;;
      esac
      ;;
  esac || { printf 'Expected %s for %s %s %s%s. Got %s\n' "$expected" "$client" "$method" "$host" "$path" "$result" >&2; return 1; }
  printf '%s %s %s %s%s\n' "$expected" "$client" "$method" "$host" "$path"
}

case "${1:-}" in
  setup-endpoints)
    "${kube[@]}" exec -i destination -- sh -ec '
      mkdir -p /tmp/www/cgi-bin
      cat > /tmp/www/cgi-bin/evaluate
      chmod 700 /tmp/www/cgi-bin/evaluate
      for name in other-evaluation policy-write policy-data; do
        cp /tmp/www/cgi-bin/evaluate "/tmp/www/cgi-bin/$name"
      done
    ' <<'CGI'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\nambient-test %s\n' "$SCRIPT_NAME"
CGI
    ;;
  baseline|default-deny|l4)
    for host in "$dns" "$service" "$pod"; do
      case "$1" in
        baseline) allowed=ok; alternate=ok ;;
        default-deny) allowed=transport-denied; alternate=transport-denied ;;
        l4) allowed=ok; alternate=transport-denied ;;
      esac
      request "$allowed" allowed GET "$host" /
      request "$alternate" alternate GET "$host" / "$claimed_identity"
      request transport-denied plaintext GET "$host" /
    done
    if [[ "$1" == baseline ]]; then
      for endpoint in evaluate other-evaluation policy-write policy-data; do
        request ok allowed POST "$dns" "/cgi-bin/$endpoint"
      done
      request ok allowed GET "$dns" /cgi-bin/evaluate
    fi
    ;;
  waypoint)
    for host in "$dns" "$service"; do
      request ok allowed POST "$host" /cgi-bin/evaluate
      request http-denied alternate POST "$host" /cgi-bin/evaluate "$claimed_identity"
    done
    request http-denied allowed GET "$dns" /cgi-bin/evaluate
    for path in / /cgi-bin/other-evaluation /cgi-bin/policy-write /cgi-bin/policy-data /cgi-bin//evaluate /cgi-bin%2Fevaluate; do
      request http-denied allowed POST "$dns" "$path"
    done
    request ok allowed POST "$dns" /cgi-bin/%65valuate
    request ok allowed POST "$dns" /cgi-bin/./evaluate
    request ok allowed POST "$dns" '/cgi-bin/evaluate?mode=test'
    headless=headless-destination.vio-ambient-test.svc.cluster.local
    "${kube[@]}" exec allowed -- nslookup "$headless" | grep -F "$pod" >/dev/null
    other_service=$("${kube[@]}" get svc alternate-destination -o jsonpath='{.spec.clusterIP}')
    for host in "$pod" "$other_service" "$headless"; do
      for client in allowed alternate plaintext; do
        request transport-denied "$client" POST "$host" /cgi-bin/evaluate
      done
    done
    ;;
  *) printf 'Usage: bash %s setup-endpoints|baseline|default-deny|l4|waypoint\n' "$0" >&2; exit 2 ;;
esac
