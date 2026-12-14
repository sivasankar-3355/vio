# Local MongoDB

Vio uses the official `mongo:8.0.32` Docker image, verified as native `linux/arm64` on Docker Desktop for Apple Silicon. Compose publishes it on `127.0.0.1:27017` with authentication and an isolated project network. The named volume `vio-mongodb_mongo-data` stores `/data/db`. The authenticated health check tests the final server using the API identity. The service has no automatic restart policy.

The local limits are 1 GiB memory, one CPU, and a 0.25 GiB WiredTiger cache. Logs rotate at 5 MB with two files. The official entrypoint starts with the permissions needed to prepare the volume and drops to the image's MongoDB account. The container uses Docker's default isolation plus `no-new-privileges`, a read-only init script, and a writable data volume. A fixed non-root entrypoint, an entirely read-only root filesystem, and further capability restrictions require separate compatibility testing. Docker administrators can inspect container environment variables and access the volume. TLS, backups, high availability, production secret delivery and deployment network controls are deferred.

## First initialization

Run from the repository root with Docker Desktop running. Check for an existing service on port 27017 before startup. Keep existing local credentials and volumes. If neither environment file exists and the volume is new, generate independent passwords using this subshell. The files are created with owner-only access and are ignored by Git.

```sh
(
  set -euC
  test ! -e infrastructure/docker/mongodb/.env
  test ! -e apps/api/.env
  umask 077
  mongo_admin_password=$(openssl rand -hex 32)
  mongo_api_password=$(openssl rand -hex 32)
  printf 'MONGO_INITDB_ROOT_USERNAME=vio_local_admin\nMONGO_INITDB_ROOT_PASSWORD=%s\nVIO_MONGO_API_USERNAME=vio_api\nVIO_MONGO_API_PASSWORD=%s\n' \
    "$mongo_admin_password" "$mongo_api_password" > infrastructure/docker/mongodb/.env
  printf 'MONGODB_URI=mongodb://vio_api:%s@127.0.0.1:27017/vio?authSource=vio\n' \
    "$mongo_api_password" > apps/api/.env
)
```

The Compose example is a reference for variable names. Replace its placeholders before use. If either file already exists, retain it and configure missing settings with matching credentials. Use percent-encoded URI credentials if manually supplying reserved characters.

The official image creates the administrator in `admin` with the `root` role. The init script creates the API user in `vio` with no roles. It can authenticate and run a basic ping. Collection and administrator operations require privileges it lacks. Supply only the API URI to the API process. The administrator is for initialization and local database administration.

Init scripts run only during first initialization of an empty data directory. Editing the environment files does not rotate credentials on an initialized volume. Change the relevant user through authenticated database administration and update the corresponding ignored files.

## Commands

Run Compose commands from this directory.

```sh
docker compose config --quiet
docker compose up -d --wait
docker compose ps
docker compose logs --tail=50 mongodb
docker stats --no-stream "$(docker compose ps -q mongodb)"
docker compose stop
```

`stop` preserves both the container and volume. Plain `docker compose down` removes the container and project network and retains the named volume. Commands using `down --volumes` or `docker volume rm` are destructive. Use `config --quiet` to validate without printing interpolated credentials.

From the repository root, run `node infrastructure/docker/mongodb/verify-local.mjs` for a live check. It connects to the loopback deployment, tests authentication and authorization, writes and reads a temporary record under a uniquely named database, restarts and recreates only the Compose MongoDB container, then verifies the same named volume and removes its temporary collection and user. Run it when a brief interruption to the Vio database is acceptable. The temporary identity has `readWrite` only in its disposable database. Regular workspace tests mock MongoDB.

Start the API from the root with `npx nx serve api`, then check `curl -i http://127.0.0.1:3000/health/live` and `curl -i http://127.0.0.1:3000/health/ready`.
