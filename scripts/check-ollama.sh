#!/bin/bash
set -euo pipefail

export OLLAMA_HOST=127.0.0.1:11434
echo "Ollama API health at http://$OLLAMA_HOST"
curl --noproxy '*' --connect-timeout 2 --max-time 5 -fsS "http://$OLLAMA_HOST/api/version"
printf '\n\nInstalled models\n'
ollama list
printf '\nLoaded models\n'
ollama ps
