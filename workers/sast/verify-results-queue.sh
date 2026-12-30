#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
image='docker.io/library/redis:8.2-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3'
export VIO_SAST_RESULTS_REDIS_ADMIN VIO_SAST_RESULTS_REDIS_PASSWORD
VIO_SAST_RESULTS_REDIS_ADMIN=$(openssl rand -hex 32)
VIO_SAST_RESULTS_REDIS_PASSWORD=$(openssl rand -hex 32)
container=$(docker run --detach --publish 127.0.0.1::6379 --memory 128m --cpus 0.5   -e VIO_SAST_RESULTS_REDIS_ADMIN "$image" sh -c   'exec redis-server --requirepass "$VIO_SAST_RESULTS_REDIS_ADMIN" --save "" --appendonly no')
trap 'docker rm -fv "$container" >/dev/null' EXIT
export REDISCLI_AUTH="$VIO_SAST_RESULTS_REDIS_ADMIN"
for attempt in {1..30}; do
  if docker exec -e REDISCLI_AUTH "$container" redis-cli ping 2>/dev/null | grep -qx PONG; then break; fi
  if [[ "$attempt" == 30 ]]; then echo 'Disposable Redis did not become ready' >&2; exit 1; fi
  sleep 0.2
done
printf '>%s' "$VIO_SAST_RESULTS_REDIS_PASSWORD" |
  docker exec -i -e REDISCLI_AUTH "$container" redis-cli -x ACL SETUSER sast-results reset on     '~vio:results:*' +info +ping +quit +eval +evalsha     +exists +incr +hget +hmget +hset +hmset +lpush +llen +zadd +xadd +xtrim |
  grep -qx OK
unset REDISCLI_AUTH
export VIO_SAST_RESULTS_REDIS_PORT
VIO_SAST_RESULTS_REDIS_PORT=$(docker port "$container" 6379/tcp | awk -F: '/^127\.0\.0\.1:/ {print $2}')
[[ "$VIO_SAST_RESULTS_REDIS_PORT" =~ ^[0-9]+$ ]]
VIO_SAST_TEST_OPA=1 npm run test:findings:integration
