#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
context=kind-security-lab
kube=(kubectl --context "$context" --request-timeout=30s)
[[ $(kubectl config current-context) == "$context" ]]
[[ $(kind get nodes --name security-lab) == security-lab-control-plane ]]
[[ $("${kube[@]}" get nodes -o name) == node/security-lab-control-plane ]]
[[ $("${kube[@]}" get namespace vio-workers -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}') == restricted ]]
[[ -z $("${kube[@]}" -n vio-workers get networkpolicy -o name) ]]
[[ -z $("${kube[@]}" -n vio-workers get networkpolicies.projectcalico.org -o name) ]]
scratch=$(mktemp -d)
name="vio-sast-fixture-$(openssl rand -hex 5)"
image="vio-sast-fixture:${name#vio-sast-fixture-}"
created=0
loaded=0
cleanup() {
  local status=$?
  trap - EXIT
  if [[ $created == 1 ]]; then
    "${kube[@]}" -n vio-workers delete job "$name" --ignore-not-found --cascade=foreground --timeout=20s || status=1
    "${kube[@]}" -n vio-workers delete configmap,networkpolicy "$name" --ignore-not-found || status=1
  fi
  if [[ $loaded == 1 ]]; then
    docker exec security-lab-control-plane crictl rmi "$image" >/dev/null 2>&1 || status=1
  fi
  docker image rm "$image" >/dev/null 2>&1 || true
  rm -rf "$scratch"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
[[ -z $("${kube[@]}" -n vio-workers get job,configmap,networkpolicy "$name" --ignore-not-found -o name) ]]
node_modules/.bin/esbuild workers/sast/fixture-entry.ts --tsconfig=tsconfig.base.json --bundle --platform=node --format=cjs --outfile="$scratch/fixture.cjs"
node_modules/.bin/esbuild workers/sast/prepare-fixture.ts --tsconfig=tsconfig.base.json --bundle --platform=node --format=cjs --outfile="$scratch/prepare.cjs"
node "$scratch/prepare.cjs" "$scratch"
cp workers/sast/{rules.yaml,Dockerfile.fixture} "$scratch/"
printf '*\n!fixture.cjs\n!rules.yaml\n!Dockerfile.fixture\n' > "$scratch/.dockerignore"
docker build --network=none -q -f "$scratch/Dockerfile.fixture" -t "$image" "$scratch"
kind load docker-image --name security-lab "$image"
loaded=1
created=1
"${kube[@]}" -n vio-workers create configmap "$name" --from-file="$scratch/manifest.json" --from-file="$scratch/input.tar.gz"
"${kube[@]}" create -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: $name
  namespace: vio-workers
spec:
  podSelector: {matchLabels: {vio.dev/fixture: $name}}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress: []
---
apiVersion: batch/v1
kind: Job
metadata:
  name: $name
  namespace: vio-workers
spec:
  backoffLimit: 0
  completions: 1
  parallelism: 1
  activeDeadlineSeconds: 90
  template:
    metadata:
      labels: {vio.dev/fixture: $name}
      annotations: {sidecar.istio.io/inject: "false"}
    spec:
      serviceAccountName: sast-worker
      automountServiceAccountToken: false
      enableServiceLinks: false
      restartPolicy: Never
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: semgrep
          image: $image
          imagePullPolicy: Never
          resources:
            requests: {cpu: 100m, memory: 128Mi, ephemeral-storage: 32Mi}
            limits: {cpu: "1", memory: 512Mi, ephemeral-storage: 64Mi}
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: scratch, mountPath: /tmp}
            - {name: fixture, mountPath: /fixture, readOnly: true}
      volumes:
        - name: scratch
          emptyDir: {sizeLimit: 32Mi}
        - name: fixture
          configMap: {name: $name}
YAML
kubectl --context "$context" -n vio-workers wait --for=condition=complete "job/$name" --timeout=95s
"${kube[@]}" -n vio-workers get pods -l "vio.dev/fixture=$name" -o json |
  jq -e '(.items | length == 1) and all(.items[]; .spec.automountServiceAccountToken == false and ([.spec.containers[].name] == ["semgrep"]) and all(.spec.volumes[]; has("projected") | not))' >/dev/null
"${kube[@]}" -n vio-workers logs "job/$name" >"$scratch/report.json"
jq -c '{outcome,scannedFiles,omittedFiles,rules:[.findings[].ruleId]}' "$scratch/report.json"
jq -e --slurpfile m "$scratch/manifest.json" '
  .toolVersion == "1.189.0" and .ruleset == "vio-sast-v1" and
  .executionId == $m[0].execution.executionId and .artifactId == $m[0].execution.artifactId and
  .outcome == "partial" and .scannedFiles == 2 and .omittedFiles == 1 and
  (([.findings[].ruleId] | sort) == ["vio-browser-inner-html","vio-python-shell-enabled","vio-python-sql-string-format"]) and
  (all(.findings[]; (keys | sort) == ["endLine","path","ruleId","startLine"]))
' "$scratch/report.json" >/dev/null
printf '%s\n' 'Pinned offline Semgrep Job verified three curated findings and the exact synthetic snapshot.'
read -r pod uid < <("${kube[@]}" -n vio-workers get pods -l "vio.dev/fixture=$name" -o json |
  jq -r '.items[0].metadata | [.name,.uid] | @tsv')
review() {
  local audience=$1
  "${kube[@]}" -n vio-workers create token sast-worker --audience=vio-workload-identity-issuer --duration=10m \
    --bound-object-kind=Pod --bound-object-name="$pod" --bound-object-uid="$uid" |
    jq -Rs --arg audience "$audience" '{apiVersion:"authentication.k8s.io/v1",kind:"TokenReview",spec:{token:gsub("[[:space:]]";""),audiences:[$audience]}}' |
    "${kube[@]}" --as=system:serviceaccount:vio-platform:workload-identity-issuer create --raw /apis/authentication.k8s.io/v1/tokenreviews -f -
}
review vio-workload-identity-issuer | jq -e --arg uid "$uid" '
  .status.authenticated == true and .status.audiences == ["vio-workload-identity-issuer"] and
  .status.user.username == "system:serviceaccount:vio-workers:sast-worker" and
  .status.user.extra["authentication.kubernetes.io/pod-uid"] == [$uid]
' >/dev/null
review vio-finding-processing | jq -e '(.status.authenticated // false) == false' >/dev/null
printf '%s\n' 'The existing Issuer RBAC verified the exact synthetic SAST Pod identity and denied the wrong audience.'
