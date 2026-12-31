#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ ${VIO_ACCEPTANCE:-0} == 1 ]]
[[ $(kubectl config current-context) == kind-security-lab ]]
[[ $(kind get nodes --name security-lab) == security-lab-control-plane ]]
kube=(kubectl --context kind-security-lab --request-timeout=25s)
[[ $("${kube[@]}" get nodes -o name) == node/security-lab-control-plane ]]
[[ $("${kube[@]}" get ns vio-workers -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}') == restricted ]]
[[ -z $("${kube[@]}" -n vio-workers get pod,job,cronjob,deployment,daemonset,statefulset,replicaset -o name) ]]
[[ -z $("${kube[@]}" get ns vio-workers -o jsonpath='{.metadata.labels.istio\.io/dataplane-mode}') ]]
[[ -z $("${kube[@]}" -n vio-workers get networkpolicy -o name) ]]
[[ -z $("${kube[@]}" -n vio-workers get networkpolicies.projectcalico.org -o name) ]]
dir=infrastructure/istio/workload-acceptance/sast
scratch=$(mktemp -d)
chmod 700 "$scratch"
umask 077
tag="vio-sast-connected:$(openssl rand -hex 6)"
mongo_source='docker.io/library/mongo@sha256:d0d926f94df099bff534b7ee5b5986458131a22489dfff8664509af0c1e2ca9c'
created=0
ambient_enrolled=0
loaded=0
job=
cleanup() {
  local status=$?
  trap - EXIT
  if [[ $created == 1 ]]; then
    if [[ $status != 0 ]]; then
      for pair in 'vio-app gateway' 'vio-platform dispatcher' 'vio-platform issuer' 'vio-platform results'; do
        read -r ns service <<< "$pair"
        "${kube[@]}" -n "$ns" exec "vio-10-$service" -c service -- cat /tmp/service.log >&2 || true
      done
    fi
    if [[ -n "$job" ]]; then
      "${kube[@]}" -n vio-workers delete job "$job" --ignore-not-found --cascade=foreground --timeout=15s || status=1
    fi
    for ns in vio-app vio-platform; do
      "${kube[@]}" -n "$ns" delete pod -l vio.dev/connected-sast=10 --ignore-not-found --timeout=20s || status=1
      "${kube[@]}" -n "$ns" delete configmap vio-10-input --ignore-not-found || status=1
    done
    "${kube[@]}" -n vio-platform delete secret vio-10-signing vio-10-storage vio-10-redis --ignore-not-found || status=1
    "${kube[@]}" -n vio-platform delete configmap vio-10-public --ignore-not-found || status=1
    "${kube[@]}" -n vio-workers delete configmap vio-10-execution --ignore-not-found || status=1
    "${kube[@]}" -n vio-workers delete networkpolicy,peerauthentication vio-10-sast --ignore-not-found || status=1
  fi
  if [[ $ambient_enrolled == 1 ]]; then
    "${kube[@]}" label ns vio-workers istio.io/dataplane-mode- >/dev/null || status=1
  fi
  if [[ $loaded == 1 ]]; then docker exec security-lab-control-plane crictl rmi "$tag" >/dev/null 2>&1 || status=1; fi
  docker image rm "$tag" >/dev/null 2>&1 || true
  rm -rf "$scratch"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Reuse the cached, pinned ARM64 MongoDB image also used by the Audit fixture.
docker exec security-lab-control-plane crictl images --digests --no-trunc |
  awk -v digest="${mongo_source#*@}" '
    $1=="docker.io/library/mongo" && $3==digest &&
    $4=="sha256:00eb3c882069f9bfb1f36e1fa9ece2b5f0f28448059b3f5d38e815fae14fd16d" {found=1}
    END {exit !found}'
python3 "$dir/pods.py" services "$mongo_source" >"$scratch/services.json"
[[ -z $("${kube[@]}" get -f "$scratch/services.json" --ignore-not-found -o name) ]]
for ns in vio-app vio-platform; do
  [[ -z $("${kube[@]}" -n "$ns" get configmap vio-10-input --ignore-not-found -o name) ]]
done
[[ -z $("${kube[@]}" -n vio-platform get secret vio-10-signing vio-10-storage vio-10-redis --ignore-not-found -o name) ]]
[[ -z $("${kube[@]}" -n vio-platform get configmap vio-10-public --ignore-not-found -o name) ]]
[[ -z $("${kube[@]}" -n vio-workers get configmap vio-10-execution --ignore-not-found -o name) ]]
[[ -z $("${kube[@]}" -n vio-workers get networkpolicy,peerauthentication vio-10-sast --ignore-not-found -o name) ]]
node_modules/.bin/esbuild workers/sast/prepare-fixture.ts --tsconfig=tsconfig.base.json --bundle --platform=node --format=cjs --outfile="$scratch/prepare.cjs"
node_modules/.bin/esbuild workers/sast/connected-entry.ts --tsconfig=tsconfig.base.json --bundle --platform=node --format=cjs --outfile="$scratch/fixture.cjs"
node_modules/.bin/esbuild "$dir/services.ts" --tsconfig=tsconfig.base.json --bundle --platform=node --format=cjs --outfile="$scratch/services.cjs"
node "$scratch/prepare.cjs" "$scratch"
job=$(jq -r '"vio-" + .execution.executionId + "-a1"' "$scratch/manifest.json")
[[ "$job" =~ ^vio-[a-f0-9-]{36}-a1$ ]]
[[ -z $("${kube[@]}" -n vio-workers get job "$job" --ignore-not-found -o name) ]]
cp workers/sast/{rules.yaml,Dockerfile.fixture} "$scratch/"
chmod 644 "$scratch/fixture.cjs" "$scratch/rules.yaml"
printf '*\n!fixture.cjs\n!rules.yaml\n!Dockerfile.fixture\n' > "$scratch/.dockerignore"
docker build --network=none -q -f "$scratch/Dockerfile.fixture" -t "$tag" "$scratch"
kind load docker-image --name security-lab "$tag"
loaded=1
node --input-type=module - "$scratch" <<'JS'
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { calculateJwkThumbprint } from 'jose';
const dir=process.argv[2];
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
writeFileSync(dir+'/signing.pem',privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
writeFileSync(dir+'/public.pem',publicKey.export({type:'spki',format:'pem'}));
writeFileSync(dir+'/kid.json',JSON.stringify(await calculateJwkThumbprint(publicKey.export({format:'jwk'}))));
JS
for name in mongo-admin mongo redis-admin redis redis-consumer api-reader; do openssl rand -hex 32 >"$scratch/$name"; done
{
  printf 'user default on >%s ~* &* +@all\n' "$(cat "$scratch/redis-admin")"
  printf 'user sast-results on >%s ~vio:results:* +info +ping +quit +eval +evalsha +exists +incr +hget +hmget +hset +hmset +lpush +llen +zadd +xadd +xtrim\n' "$(cat "$scratch/redis")"
  printf 'user sast-consumer on >%s ~vio:results:* +info +ping +quit +client|setname +client|setinfo +eval +evalsha +del +exists +get +hdel +hexists +hget +hgetall +hincrby +hmget +hmset +hset +incr +llen +lpush +lrem +ltrim +pexpire +pttl +rpoplpush +sadd +scard +set +srem +xadd +xtrim +zadd +zcard +zpopmin +bzpopmin +zrange +zrangebyscore +zrem +zremrangebyrank +zremrangebyscore +zrevrange +zrevrangebyscore +zscore
' "$(cat "$scratch/redis-consumer")"
} >"$scratch/users.acl"
cat "$scratch/mongo-admin" "$scratch/mongo" "$scratch/redis-admin" "$scratch/api-reader" >"$scratch/storage-admin"
created=1
for ns in vio-app vio-platform; do
  "${kube[@]}" -n "$ns" create configmap vio-10-input --from-file="$scratch/manifest.json" --from-file="$scratch/input.tar.gz"
done
"${kube[@]}" -n vio-platform create configmap vio-10-public --from-file="$scratch/public.pem" --from-file="$scratch/kid.json"
"${kube[@]}" -n vio-platform create secret generic vio-10-signing --from-file="$scratch/signing.pem"
"${kube[@]}" -n vio-platform create secret generic vio-10-storage --from-file="$scratch/mongo" --from-file="$scratch/redis" --from-file="$scratch/redis-consumer" --from-file="$scratch/api-reader"
"${kube[@]}" -n vio-platform create secret generic vio-10-redis --from-file="$scratch/users.acl"
"${kube[@]}" create --dry-run=server -f "$scratch/services.json" >/dev/null
"${kube[@]}" create -f "$scratch/services.json"
for pair in 'vio-app gateway' 'vio-platform dispatcher' 'vio-platform issuer' 'vio-platform results'; do
  read -r ns service <<< "$pair"
  "${kube[@]}" -n "$ns" wait --for=condition=Ready "pod/vio-10-$service" --timeout=60s
  "${kube[@]}" -n "$ns" cp -c service "$scratch/services.cjs" "vio-10-$service:/tmp/services.cjs"
  # Local files are held in the Pod scratch directory by the non-root service process.
  "${kube[@]}" -n "$ns" exec "vio-10-$service" -c service -- chmod 600 /tmp/services.cjs
done
"${kube[@]}" -n vio-platform exec -i vio-10-results -c service -- node /tmp/services.cjs setup <"$scratch/storage-admin"
for pair in 'vio-app gateway' 'vio-platform dispatcher' 'vio-platform issuer' 'vio-platform results'; do
  read -r ns service <<< "$pair"
  mode=$service
  [[ "$service" != results ]] || mode=finding
  "${kube[@]}" -n "$ns" exec "vio-10-$service" -c service -- sh -c 'node /tmp/services.cjs "$1" >/tmp/service.log 2>&1 </dev/null &' sh "$mode"
done
for pair in 'vio-app gateway 3010' 'vio-platform dispatcher 3011' 'vio-platform issuer 3012' 'vio-platform results 3013'; do
  read -r ns service port <<< "$pair"
  "${kube[@]}" -n "$ns" exec "vio-10-$service" -c service -- node -e '
    let left=70; const url="http://"+process.env.POD_IP+":"+process.argv[1]+"/";
    const check=()=>fetch(url,{signal:AbortSignal.timeout(1500)}).then(r=>{if(r.status!==404)process.exit(1)},()=>--left?setTimeout(check,300):process.exit(1));
    check();
  ' "$port"
done
python3 "$dir/pods.py" worker "$job" "$tag" >"$scratch/worker.json"
"${kube[@]}" create --dry-run=server -f "$scratch/worker.json" >/dev/null
"${kube[@]}" create -f "$scratch/worker.json"
# Istiod discovers namespaces with the Ambient label. The suspended fixture
# Job is the sole workload in this namespace throughout the disposable run.
[[ -z $("${kube[@]}" -n vio-workers get pods -o name) ]]
[[ $("${kube[@]}" -n vio-workers get jobs -o name) == "job.batch/$job" ]]
"${kube[@]}" label ns vio-workers istio.io/dataplane-mode=ambient >/dev/null
ambient_enrolled=1
job_uid=$("${kube[@]}" -n vio-workers get job "$job" -o jsonpath='{.metadata.uid}')
jq --arg uid "$job_uid" '.execution + {jobUid:$uid}' "$scratch/manifest.json" >"$scratch/execution.json"
"${kube[@]}" -n vio-workers create configmap vio-10-execution --from-file="$scratch/execution.json"
"${kube[@]}" -n vio-workers patch job "$job" --type=merge -p '{"spec":{"suspend":false}}' >/dev/null
pod=
for ((i=0; i<55; i++)); do
  pod=$("${kube[@]}" -n vio-workers get pods -l "batch.kubernetes.io/job-name=$job" -o json |
    jq -r --arg uid "$job_uid" --arg name "$job" '
      [.items[] | select(.spec.serviceAccountName=="sast-worker" and .spec.automountServiceAccountToken==false and
        (.spec.containers | map(.name))==["semgrep"] and .status.phase=="Running" and any(.metadata.ownerReferences[]; .kind=="Job" and .controller==true and .uid==$uid and .name==$name))] |
      if length==1 then .[0].metadata.name else empty end')
  [[ -z "$pod" ]] || break
  sleep .3
done
[[ -n "$pod" ]]
pod_uid=$("${kube[@]}" -n vio-workers get pod "$pod" -o jsonpath='{.metadata.uid}')
node --input-type=module - "$job" "$job_uid" "$pod_uid" <<'JS' >"$scratch/authority.json"
import { randomUUID } from 'node:crypto';
const [jobName,jobUid,podUid]=process.argv.slice(2);
console.log(JSON.stringify({jobName,jobUid,podUid,assignmentId:randomUUID(),startedAt:new Date().toISOString(),expiresAt:new Date(Date.now()+80000).toISOString()}));
JS
for pair in 'vio-app gateway' 'vio-platform dispatcher'; do
  read -r ns service <<< "$pair"
  "${kube[@]}" -n "$ns" exec -i "vio-10-$service" -c service -- sh -c 'cat >/tmp/authority.pending && mv /tmp/authority.pending /tmp/authority.json' <"$scratch/authority.json"
done
"${kube[@]}" -n vio-workers exec "$pod" -- touch /tmp/authorized
for ((i=0; i<65; i++)); do
  if "${kube[@]}" -n vio-workers exec "$pod" -- test -e /tmp/receipt.json 2>/dev/null; then break; fi
  if [[ $("${kube[@]}" -n vio-workers get pod "$pod" -o jsonpath='{.status.phase}') == Failed ]]; then
    "${kube[@]}" -n vio-workers logs "$pod" >&2
    exit 1
  fi
  sleep .35
done
if [[ $i == 65 ]]; then
  "${kube[@]}" -n vio-workers logs "$pod" >&2
  exit 1
fi
"${kube[@]}" -n vio-workers exec "$pod" -- cat /tmp/receipt.json >"$scratch/receipt.json"
artifact=$(jq -er '.artifactId | select(test("^[a-f0-9-]{36}$"))' "$scratch/receipt.json")
if [[ ${VIO_FINDING_PROCESSING_ACCEPTANCE:-0} == 1 ]]; then
  { cat "$scratch/storage-admin"; printf '%s\n' "$artifact"; } |
    "${kube[@]}" -n vio-platform exec -i vio-10-results -c service -- node /tmp/services.cjs verify
  "${kube[@]}" -n vio-workers exec "$pod" -- touch /tmp/complete-fixture
  "${kube[@]}" -n vio-workers wait --for=condition=complete "job/$job" --timeout=30s
  "${kube[@]}" -n vio-workers logs "$pod" | grep -F 'Connected SAST path passed'
  finish_time=$("${kube[@]}" -n vio-workers get job "$job" -o jsonpath='{.status.completionTime}')
  node -e 'process.stdout.write(new Date(Date.parse(process.argv[1]) + 999).toISOString())' "$finish_time" |
    "${kube[@]}" -n vio-platform exec -i vio-10-dispatcher -c service -- sh -c 'cat >/tmp/completed'
  printf '%s\n' "$artifact" |
    "${kube[@]}" -n vio-platform exec -i vio-10-results -c service -- node /tmp/services.cjs process
  "${kube[@]}" -n vio-app exec vio-10-gateway -c service -- touch /tmp/revoked
  printf '%s\n' "$artifact" |
    "${kube[@]}" -n vio-platform exec -i vio-10-results -c service -- node /tmp/services.cjs replay-revoked
  exit 0
fi
"${kube[@]}" -n vio-app exec vio-10-gateway -c service -- touch /tmp/revoked
"${kube[@]}" -n vio-workers exec "$pod" -- touch /tmp/recheck
kubectl --context kind-security-lab -n vio-workers wait --for=condition=complete "job/$job" --timeout=30s
"${kube[@]}" -n vio-workers logs "$pod" | grep -F 'Connected SAST path passed'
{ cat "$scratch/storage-admin"; printf '%s\n' "$artifact"; } |
  "${kube[@]}" -n vio-platform exec -i vio-10-results -c service -- node /tmp/services.cjs verify
