#!/bin/bash
set -euo pipefail

endpoint=http://127.0.0.1:11434
state_dir="$(/usr/bin/getconf DARWIN_USER_TEMP_DIR)vio-ollama"
ollama_bin="$(command -v ollama)" || { echo 'Ollama is missing from PATH.' >&2; exit 1; }

if lsof -nP -iTCP:11434 -sTCP:LISTEN >/dev/null ||
   curl --noproxy '*' -sS --connect-timeout 1 --max-time 2 "$endpoint/" >/dev/null 2>&1 ||
   pgrep -x Ollama >/dev/null ||
   pgrep -f '(^|/)ollama serve( |$)' >/dev/null; then
  echo 'An Ollama instance or a listener on port 11434 already exists.' >&2
  exit 1
fi

umask 077
if ! mkdir "$state_dir"; then
  echo 'Vio Ollama state already exists. Use scripts/stop-ollama.sh to check it.' >&2
  exit 1
fi

OLLAMA_HOST=127.0.0.1:11434 \
OLLAMA_NUM_PARALLEL=1 \
OLLAMA_MAX_LOADED_MODELS=1 \
OLLAMA_CONTEXT_LENGTH=4096 \
OLLAMA_KEEP_ALIVE=2m \
OLLAMA_NO_CLOUD=1 \
  nohup "$ollama_bin" serve </dev/null >"$state_dir/server.log" 2>&1 &
pid=$!
printf '%s\n' "$pid" >"$state_dir/pid"

for ((attempt = 0; attempt < 150; attempt++)); do
  if ! kill -0 "$pid" 2>/dev/null; then
    break
  fi
  if [[ ! -s "$state_dir/identity" ]] &&
     [[ "$(ps -ww -p "$pid" -o command=)" == "$ollama_bin serve" ]]; then
    ps -ww -p "$pid" -o lstart= -o command= >"$state_dir/identity"
  fi
  if [[ -s "$state_dir/identity" ]] &&
     lsof -a -p "$pid" -nP -iTCP:11434 -sTCP:LISTEN -Fn | grep -Fxq 'n127.0.0.1:11434' &&
     curl --noproxy '*' -fsS --max-time 1 "$endpoint/api/version" >/dev/null 2>&1; then
    printf 'Ollama is ready at %s (PID %s). Log: %s/server.log\n' "$endpoint" "$pid" "$state_dir"
    exit 0
  fi
  sleep 0.2
done

printf 'Ollama did not become ready. See %s/server.log.\n' "$state_dir" >&2
exit 1
