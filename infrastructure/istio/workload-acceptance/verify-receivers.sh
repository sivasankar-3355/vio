#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
kube=(kubectl --context kind-security-lab --request-timeout=35s)
[[ $(kubectl config current-context) == kind-security-lab ]]
[[ $(kind get clusters | awk '$0=="security-lab"') == security-lab ]]
dir=infrastructure/istio/workload-acceptance
mode=${1:-receivers}
[[ "$mode" == receivers || "$mode" == sast ]]
if [[ $mode == sast ]]; then
  node_modules/.bin/tsc -p "$dir/sast/tsconfig.json"
fi
scratch=$(mktemp -d)
chmod 700 "$scratch"
name=vio-47-acceptance-policies
audit=vio-47-audit
old=$("${kube[@]}" -n vio-platform get deployment vio-opa -o jsonpath='{.spec.template.spec.volumes[?(@.name=="policy")].configMap.name}')
[[ "$old" == vio-opa-policies-* ]]
[[ -z $("${kube[@]}" -n vio-platform get configmap "$name" --ignore-not-found -o name) ]]
[[ -z $("${kube[@]}" -n vio-platform get pod "$audit" --ignore-not-found -o name) ]]
python3 "$dir/resources.py" "$mode" >"$scratch/resources.json"
[[ -z $("${kube[@]}" get -f "$scratch/resources.json" --ignore-not-found -o name) ]]
original_args=$("${kube[@]}" -n vio-platform get deployment vio-opa -o json | jq -ce '.spec.template.spec.containers[] | select(.name=="opa") | .args')
fixture_args=$(jq -ce 'if index("/policies/sast_worker.rego") then . else . + ["/policies/sast_worker.rego"] end' <<<"$original_args")
patch_opa() {
  local patch
  patch=$(jq -cn --arg cm "$1" --argjson args "$2" '{spec:{template:{spec:{
    volumes:[{name:"policy",configMap:{name:$cm}}],containers:[{name:"opa",args:$args}]
  }}}}')
  "${kube[@]}" -n vio-platform patch deployment vio-opa --type=strategic -p "$patch" >/dev/null
}
patched=0
created=0
cleanup() {
  local status=$?
  trap - EXIT
  set +e
  if [[ $patched == 1 ]]; then
    patch_opa "$old" "$original_args" || status=1
    "${kube[@]}" -n vio-platform rollout status deployment/vio-opa --timeout=90s || status=1
  fi
  if [[ $created == 1 ]]; then
    "${kube[@]}" -n vio-platform delete pod "$audit" --ignore-not-found --timeout=30s || status=1
    "${kube[@]}" -n vio-platform delete secret "$audit" --ignore-not-found || status=1
    "${kube[@]}" -n vio-platform delete configmap "$name" --ignore-not-found || status=1
    "${kube[@]}" delete -f "$scratch/resources.json" --ignore-not-found || status=1
  fi
  rm -rf "$scratch"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${kube[@]}" create --dry-run=server -f "$scratch/resources.json" >/dev/null
[[ -z $("${kube[@]}" -n vio-platform get secret "$audit" --ignore-not-found -o name) ]]
created=1
"${kube[@]}" create -f "$scratch/resources.json"
"${kube[@]}" -n vio-platform create configmap "$name" --from-file=infrastructure/opa/policies
patch_opa "$name" "$fixture_args"
patched=1
"${kube[@]}" -n vio-platform rollout status deployment/vio-opa --timeout=90s
openssl rand -hex 32 >"$scratch/admin"
openssl rand -hex 32 >"$scratch/writer"
"${kube[@]}" -n vio-platform create secret generic "$audit" --from-file=writer="$scratch/writer"
"${kube[@]}" create -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: vio-47-audit
  namespace: vio-platform
  labels:
    app.kubernetes.io/name: audit-service
    vio.dev/accept-audit: enabled
spec:
  serviceAccountName: audit-service
  automountServiceAccountToken: false
  enableServiceLinks: false
  restartPolicy: Never
  activeDeadlineSeconds: 600
  terminationGracePeriodSeconds: 3
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: audit
      image: docker.io/library/node:22.20.0-alpine3.21@sha256:f40aebdd0c1959821ab6d72daecafb2cd1d4c9a958e9952c1d71b84d4458f875
      command: [node, -e, 'setTimeout(() => {}, 600000)']
      env:
        - name: POD_IP
          valueFrom: {fieldRef: {fieldPath: status.podIP}}
      resources:
        requests: {cpu: 25m, memory: 48Mi}
        limits: {cpu: 400m, memory: 192Mi}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: scratch, mountPath: /tmp}
        - {name: api, mountPath: /var/run/vio/kubernetes-api, readOnly: true}
        - {name: writer, mountPath: /var/run/vio/mongo, readOnly: true}
    - name: mongo
      image: docker.io/library/mongo@sha256:d0d926f94df099bff534b7ee5b5986458131a22489dfff8664509af0c1e2ca9c
      command: [mongod, --auth, --bind_ip, 127.0.0.1, --dbpath, /data/db, --wiredTigerCacheSizeGB, "0.25"]
      resources:
        requests: {cpu: 50m, memory: 256Mi}
        limits: {cpu: "1", memory: 768Mi}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: data, mountPath: /data/db}
        - {name: mongo-tmp, mountPath: /tmp}
  volumes:
    - name: scratch
      emptyDir: {sizeLimit: 24Mi}
    - name: data
      emptyDir: {sizeLimit: 400Mi}
    - name: mongo-tmp
      emptyDir: {sizeLimit: 16Mi}
    - name: writer
      secret: {secretName: vio-47-audit, defaultMode: 288}
    - name: api
      projected:
        sources:
          - serviceAccountToken: {audience: 'https://kubernetes.default.svc.cluster.local', expirationSeconds: 600, path: token}
          - configMap:
              name: kube-root-ca.crt
              items: [{key: ca.crt, path: ca.crt}]
YAML
"${kube[@]}" -n vio-platform wait --for=condition=Ready "pod/$audit" --timeout=180s
for script in audit-probe audit-admin; do
  node_modules/.bin/esbuild "$dir/$script.ts" --tsconfig=tsconfig.base.json --bundle --platform=node --format=cjs --outfile="$scratch/$script.cjs"
  "${kube[@]}" -n vio-platform cp -c audit "$scratch/$script.cjs" "$audit:/tmp/$script.cjs"
done
"${kube[@]}" -n vio-platform exec "$audit" -c audit -- node -e 'const net=require("node:net"); let left=40; const poll=()=>{const c=net.connect(27017,"127.0.0.1",()=>c.end());c.on("error",()=>--left?setTimeout(poll,250):process.exit(1));}; poll();'
cat "$scratch/admin" "$scratch/writer" >"$scratch/credentials"
audit_admin() {
  "${kube[@]}" -n vio-platform exec -i "$audit" -c audit -- node /tmp/audit-admin.cjs "$1" <"$scratch/credentials"
}
audit_admin setup
"${kube[@]}" -n vio-platform exec "$audit" -c audit -- sh -c 'node /tmp/audit-probe.cjs >/tmp/audit.log 2>&1 </dev/null &'
"${kube[@]}" -n vio-platform exec "$audit" -c audit -- node -e 'let left=60;const poll=()=>fetch("http://"+process.env.POD_IP+":3006/").then(r=>{if(r.status!==404)process.exit(1)},()=>--left?setTimeout(poll,250):process.exit(1));poll();'
"${kube[@]}" auth can-i create tokenreviews.authentication.k8s.io --as system:serviceaccount:vio-platform:audit-service
for permission in 'get secrets' 'create pods' 'create serviceaccounts/token' 'create jobs.batch' 'create rolebindings.rbac.authorization.k8s.io'; do
  read -r verb resource <<< "$permission"
  if "${kube[@]}" -n vio-platform auth can-i "$verb" "$resource" --as system:serviceaccount:vio-platform:audit-service --quiet; then exit 1; fi
done
export VIO_ACCEPTANCE=1 VIO_VERIFY_DEPLOYED_ONLY=1 VIO_AUDIT_CREDENTIALS="$scratch/credentials"
if [[ $mode == sast ]]; then
  bash workers/sast/verify-connected-kind.sh
  audit_admin verify-sast
else
  bash infrastructure/istio/receiving-mesh/verify-kind.sh
  audit_admin verify
fi
