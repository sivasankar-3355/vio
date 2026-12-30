#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
kube=(kubectl --context kind-security-lab --request-timeout=30s)
[[ $(kubectl config current-context) == kind-security-lab ]]
[[ $(kind get clusters | awk '$0=="security-lab"') == security-lab ]]
dir=infrastructure/istio/workload-acceptance
scratch=$(mktemp -d)
chmod 700 "$scratch"
created_namespace=0
created=0
cleanup() {
  local status=$?
  trap - EXIT
  set +e
  if [[ $created == 1 ]]; then
    for ns in vio-app vio-platform vio-workers vio-data; do
      "${kube[@]}" -n "$ns" delete pod,secret,configmap -l vio.dev/redis-acceptance=47 --ignore-not-found --timeout=30s
    done
    "${kube[@]}" delete -f "$scratch/resources.json" --ignore-not-found
  fi
  if [[ $created_namespace == 1 ]]; then
    "${kube[@]}" delete namespace vio-data --ignore-not-found --timeout=90s
  fi
  rm -rf "$scratch"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ -z $("${kube[@]}" get ns vio-data --ignore-not-found -o name) ]]; then
  "${kube[@]}" create -f - <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  name: vio-data
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
YAML
  created_namespace=1
fi
[[ $("${kube[@]}" get ns vio-data -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}') == restricted ]]
for ns in vio-app vio-platform vio-workers vio-data; do
  [[ -z $("${kube[@]}" -n "$ns" get pod,secret,configmap -l vio.dev/redis-acceptance=47 -o name) ]]
done
python3 "$dir/resources.py" redis >"$scratch/resources.json"
[[ -z $("${kube[@]}" get -f "$scratch/resources.json" --ignore-not-found -o name) ]]
"${kube[@]}" create --dry-run=server -f "$scratch/resources.json" >/dev/null
created=1
"${kube[@]}" create -f "$scratch/resources.json"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Vio Disposable Redis CA'   -keyout "$scratch/ca.key" -out "$scratch/ca.crt" 2>"$scratch/tls.log"
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=vio-redis-accept.vio-data.svc.cluster.local'   -keyout "$scratch/server.key" -out "$scratch/server.csr" 2>>"$scratch/tls.log"
printf '%s\n' 'subjectAltName=DNS:vio-redis-accept.vio-data.svc.cluster.local' 'extendedKeyUsage=serverAuth' >"$scratch/ext"
openssl x509 -req -days 1 -in "$scratch/server.csr" -CA "$scratch/ca.crt" -CAkey "$scratch/ca.key"   -CAcreateserial -extfile "$scratch/ext" -out "$scratch/server.crt" 2>>"$scratch/tls.log"
openssl rand -hex 32 >"$scratch/publisher"
openssl rand -hex 32 >"$scratch/consumer"
{
  printf '%s\n' 'user default off'
  printf 'user publisher on >%s ~vio:execution:* +info +ping +quit +client|setname +client|setinfo +eval +evalsha +exists +incr +hget +hmget +hset +hmset +lpush +llen +zadd +xadd +xtrim\n' "$(cat "$scratch/publisher")"
  printf 'user consumer on >%s ~vio:execution:* +info +ping +quit +client|setname +client|setinfo +eval +evalsha +del +exists +get +hdel +hexists +hget +hgetall +hincrby +hmget +hmset +hset +incr +llen +lpush +lrem +ltrim +pexpire +pttl +rpoplpush +sadd +scard +set +srem +xadd +xtrim +zadd +zcard +zpopmin +zrange +zrangebyscore +zrem +zremrangebyrank +zremrangebyscore +zrevrange +zrevrangebyscore +zscore\n' "$(cat "$scratch/consumer")"
} >"$scratch/users.acl"
"${kube[@]}" -n vio-data create secret generic vio-47-redis --from-file="$scratch/ca.crt" --from-file="$scratch/server.crt"   --from-file="$scratch/server.key" --from-file="$scratch/users.acl" --dry-run=client -o json |
  jq '.metadata.labels={"vio.dev/redis-acceptance":"47"}' | "${kube[@]}" create -f -
"${kube[@]}" -n vio-data create -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: vio-47-redis
  labels:
    vio.dev/accept-redis: enabled
    vio.dev/redis-acceptance: "47"
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  restartPolicy: Never
  activeDeadlineSeconds: 420
  terminationGracePeriodSeconds: 1
  securityContext:
    runAsNonRoot: true
    runAsUser: 999
    runAsGroup: 999
    fsGroup: 999
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: redis
      image: docker.io/library/redis:8.2-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3
      command: [redis-server, --port, "0", --tls-port, "6379", --tls-auth-clients, "no", --tls-ca-cert-file, /cert/ca.crt, --tls-cert-file, /cert/server.crt, --tls-key-file, /cert/server.key, --aclfile, /cert/users.acl, --save, "", --appendonly, "no", --dir, /tmp]
      resources:
        requests: {cpu: 20m, memory: 24Mi}
        limits: {cpu: 300m, memory: 128Mi}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: cert, mountPath: /cert, readOnly: true}
        - {name: scratch, mountPath: /tmp}
  volumes:
    - name: cert
      secret: {secretName: vio-47-redis, defaultMode: 288}
    - name: scratch
      emptyDir: {sizeLimit: 8Mi}
YAML

pod() {
  local ns=$1 name=$2 account=$3 mode=$4
  if [[ $mode != denied ]]; then
    "${kube[@]}" -n "$ns" create secret generic "vio-47-redis-$mode" --from-file=password="$scratch/$mode" --dry-run=client -o json |
      jq '.metadata.labels={"vio.dev/redis-acceptance":"47"}' | "${kube[@]}" create -f -
  fi
  if [[ -z $("${kube[@]}" -n "$ns" get configmap vio-47-redis-ca --ignore-not-found -o name) ]]; then
    "${kube[@]}" -n "$ns" create configmap vio-47-redis-ca --from-file="$scratch/ca.crt" --dry-run=client -o json |
      jq '.metadata.labels={"vio.dev/redis-acceptance":"47"}' | "${kube[@]}" create -f -
  fi
  "${kube[@]}" -n "$ns" create -f - <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: vio-47-redis-$name
  labels: {vio.dev/redis-acceptance: "47"}
spec:
  serviceAccountName: $account
  automountServiceAccountToken: false
  activeDeadlineSeconds: 360
  terminationGracePeriodSeconds: 1
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: probe
      image: docker.io/library/node:22.20.0-alpine3.21@sha256:f40aebdd0c1959821ab6d72daecafb2cd1d4c9a958e9952c1d71b84d4458f875
      command: [node, -e, 'setTimeout(() => {}, 360000)']
      resources:
        requests: {cpu: 10m, memory: 32Mi}
        limits: {cpu: 200m, memory: 128Mi}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: scratch, mountPath: /tmp}
        - {name: ca, mountPath: /var/run/vio/redis-ca, readOnly: true}
$(if [[ $mode != denied ]]; then printf '%s\n' '        - {name: auth, mountPath: /var/run/vio/redis-auth, readOnly: true}'; fi)
  volumes:
    - name: scratch
      emptyDir: {sizeLimit: 8Mi}
    - name: ca
      configMap: {name: vio-47-redis-ca}
$(if [[ $mode != denied ]]; then printf '%s\n' '    - name: auth' "      secret: {secretName: vio-47-redis-$mode, defaultMode: 288}"; fi)
YAML
}
pod vio-platform publish tool-gateway publisher
pod vio-platform consume worker-dispatcher consumer
pod vio-app agent orchestrator-agent denied
pod vio-workers worker sast-worker denied
pod vio-platform unrelated audit-service denied

node_modules/.bin/esbuild "$dir/redis-probe.ts" --bundle --platform=node --format=cjs   --loader:.lua=text --outfile="$scratch/redis-probe.cjs"
for ns in vio-data vio-platform vio-app vio-workers; do
  "${kube[@]}" -n "$ns" wait --for=condition=Ready pod -l vio.dev/redis-acceptance=47 --timeout=90s
done
ip=$("${kube[@]}" -n vio-data get pod vio-47-redis -o jsonpath='{.status.podIP}')
for probe in 'vio-platform publish publisher' 'vio-platform consume consumer' 'vio-app agent network-denied' 'vio-workers worker network-denied' 'vio-platform unrelated network-denied'; do
  read -r ns name mode <<< "$probe"
  "${kube[@]}" -n "$ns" cp "$scratch/redis-probe.cjs" "vio-47-redis-$name:/tmp/redis-probe.cjs"
  "${kube[@]}" -n "$ns" exec "vio-47-redis-$name" -- node /tmp/redis-probe.cjs "$mode" "$ip"
done
