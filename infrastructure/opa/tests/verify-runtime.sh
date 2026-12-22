#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(dirname "$0")/.."
opa_bin="${OPA_BIN:-opa}"
port="${OPA_TEST_PORT:-18451}"
scratch="$(mktemp -d)"
server_pid=
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=vio-opa-test-ca \
  -out "$scratch/ca.pem" -keyout "$scratch/ca.key" >"$scratch/openssl.log" 2>&1
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$scratch/server.ext"
printf 'extendedKeyUsage=clientAuth\n' >"$scratch/client.ext"
for name in server client other; do
  extension=client
  if [[ "$name" == server ]]; then extension=server; fi
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=vio-opa-test-$name" \
    -out "$scratch/$name.csr" -keyout "$scratch/$name.key" >>"$scratch/openssl.log" 2>&1
  openssl x509 -req -in "$scratch/$name.csr" -CA "$scratch/ca.pem" -CAkey "$scratch/ca.key" \
    -CAcreateserial -days 1 -extfile "$scratch/$extension.ext" \
    -out "$scratch/$name.pem" >>"$scratch/openssl.log" 2>&1
done

# This supplemental HTTP rule exists only in the disposable loopback test.
cat >"$scratch/test-http.rego" <<'REGO'
package system.authz

import rego.v1

allow if {
  input.identity == "CN=vio-opa-test-client"
  input.method == "POST"
  some category in {"api", "operation", "credential_issuance", "a2a"}
  input.path == ["v1", "data", "vio", category, "decision"]
  input.params == {}
}
REGO

"$opa_bin" run --server --addr="127.0.0.1:$port" --authentication=tls --authorization=basic \
  --tls-cert-file="$scratch/server.pem" --tls-private-key-file="$scratch/server.key" \
  --tls-ca-cert-file="$scratch/ca.pem" --log-level=error \
  --ignore=mesh_http_authz.rego policies "$scratch/test-http.rego" >"$scratch/opa.log" 2>&1 &
server_pid=$!
base="https://127.0.0.1:$port"
client() {
  local name="$1"
  shift
  curl -sS --max-time 3 --cacert "$scratch/ca.pem" --cert "$scratch/$name.pem" \
    --key "$scratch/$name.key" "$@"
}

ready=false
for ((attempt = 0; attempt < 30; attempt++)); do
  if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
  if client client --fail "$base/health/ready" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 0.2
done
if [[ "$ready" != true ]]; then
  cat "$scratch/opa.log" >&2
  exit 1
fi

decision() {
  local category="$1" fixture="$2" expected="$3" reason=DENIED
  if [[ "$expected" == true ]]; then reason=ALLOWED; fi
  "$opa_bin" eval -f raw -d policies -d tests/fixtures.rego \
    "{\"input\": {\"category\": \"$category\", \"context\": $fixture}}" >"$scratch/input.json"
  client client --fail -H 'Content-Type: application/json' --data-binary "@$scratch/input.json" \
    "$base/v1/data/vio/$category/decision" |
    jq -e --argjson allow "$expected" --arg reason "$reason" \
      '.result == {allow: $allow, reasonCode: $reason}' >/dev/null
  printf 'Decision %s -> %s\n' "$category" "$reason"
}

decision credential_issuance data.vio.tests.issuance true
decision operation 'data.vio.tests.operation_at(time.now_ns())' true
decision operation 'object.union(data.vio.tests.operation_at(time.now_ns()), {"request": {"scanId": data.vio.tests.other_id}})' false
decision api data.vio.tests.api true
decision a2a data.vio.tests.a2a false

denied() {
  local name="$1" method="$2" path="$3" status
  status="$(client "$name" -o /dev/null -w '%{http_code}' -X "$method" "$base$path")"
  case "$status" in
    401|403) printf 'HTTP authorization denied %s %s (%s)\n' "$method" "$path" "$status" ;;
    *) printf 'Unexpected HTTP status %s for %s %s\n' "$status" "$method" "$path" >&2; return 1 ;;
  esac
}

denied other POST /v1/data/vio/api/decision
denied client PUT /v1/policies/fixture
denied client DELETE /v1/policies/fixture
denied client PUT /v1/data/vio_permissions
denied client PATCH /v1/data/vio_permissions
denied client DELETE /v1/data/vio_permissions
denied client GET /v1/data
denied client POST /v1/query
denied client GET /metrics
denied client POST '/v1/data/vio/api/decision?explain=full'
if curl -sS --max-time 3 --cacert "$scratch/ca.pem" "$base/health/live" >/dev/null 2>&1; then
  printf 'Expected the TLS handshake to reject a missing client certificate\n' >&2
  exit 1
fi
printf 'TLS rejected a connection without a client certificate\n'
