#!/bin/bash
set -euo pipefail

state_dir="$(/usr/bin/getconf DARWIN_USER_TEMP_DIR)vio-ollama"
if [[ ! -d "$state_dir" ]]; then
  echo 'No Vio-managed Ollama server is recorded.'
  exit 0
fi
if [[ ! -s "$state_dir/pid" ]]; then
  echo 'Vio Ollama state has no PID. Startup may still be in progress.' >&2
  exit 1
fi

read -r pid <"$state_dir/pid"
if [[ ! "$pid" =~ ^[1-9][0-9]*$ ]]; then
  echo 'Invalid Ollama PID in Vio state.' >&2
  exit 1
fi

is_managed_server() {
  [[ -s "$state_dir/identity" ]] &&
    [[ "$(ps -ww -p "$pid" -o lstart= -o command=)" == "$(cat "$state_dir/identity")" ]]
}

if kill -0 "$pid" 2>/dev/null; then
  if ! is_managed_server; then
    echo 'The recorded PID could not be verified as the Vio-managed Ollama server.' >&2
    exit 1
  fi
  if lsof -a -p "$pid" -nP -iTCP:11434 -sTCP:LISTEN -Fn | grep -Fxq 'n127.0.0.1:11434' &&
     OLLAMA_HOST=127.0.0.1:11434 ollama ps | awk 'NR > 1 && $1 == "qwen3.5:4b" { found=1 } END { exit !found }'; then
    OLLAMA_HOST=127.0.0.1:11434 ollama stop qwen3.5:4b ||
      echo 'The explicit model unload failed. Server shutdown will release its memory.' >&2
  fi
  if is_managed_server; then
    kill -TERM "$pid"
  fi
  for ((attempt = 0; attempt < 50; attempt++)); do
    if ! is_managed_server; then
      break
    fi
    sleep 0.2
  done
  if is_managed_server; then
    echo 'Ollama is still shutting down. Retry this command to check its status.' >&2
    exit 1
  fi
fi

rm -f "$state_dir/pid" "$state_dir/identity" "$state_dir/server.log"
rmdir "$state_dir"
echo 'Vio-managed Ollama is stopped.'
