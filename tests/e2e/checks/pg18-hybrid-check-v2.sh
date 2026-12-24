#!/usr/bin/env bash
# One throwaway container. Checks: base OS, OpenSSL version, PostgreSQL 18 server with
# ssl_groups = X25519MLKEM768 only, one hybrid connection (must succeed), one plain-X25519
# client (must be refused). Prints the image digest. Removes everything it created.
# NOT YET RUN: Docker Hub returned 429 for postgres:18 in this sandbox.
set -euo pipefail
IMAGE="${1:-postgres:18}"
NAME="pg18-hybrid-check-$$"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker pull "$IMAGE" >/dev/null
DIGEST="$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE")"
echo "image: $DIGEST"

docker run -d --name "$NAME" "$IMAGE" sleep infinity >/dev/null
docker exec "$NAME" sh -c '. /etc/os-release; echo "base: $PRETTY_NAME"; openssl version'
docker exec "$NAME" sh -c 'openssl version | grep -qE "OpenSSL 3\.[5-9]" || { echo "OpenSSL < 3.5: no ML-KEM"; exit 1; }'

docker exec -u postgres "$NAME" sh -c '
  set -e
  echo -n check-pw > /tmp/pw
  mkdir -p /tmp/pgdata && initdb -D /tmp/pgdata -U tenant --pwfile=/tmp/pw --auth=scram-sha-256 >/dev/null
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -keyout /tmp/pgdata/server.key -out /tmp/pgdata/server.crt -days 2 -subj /CN=check >/dev/null 2>&1
  # ECDSA P-256 signed with SHA-256 (not Ed25519): libpq derives SCRAM channel binding from a digest, which Ed25519 does not have (NID UNDEF).
  chmod 600 /tmp/pgdata/server.key
  printf "%s\n" "ssl = on" "ssl_cert_file = '\''/tmp/pgdata/server.crt'\''" "ssl_key_file = '\''/tmp/pgdata/server.key'\''" \
    "ssl_min_protocol_version = TLSv1.3" "ssl_groups = '\''X25519MLKEM768'\''" >> /tmp/pgdata/postgresql.conf
  pg_ctl -D /tmp/pgdata -o "-k /tmp" -w -l /tmp/pg.log start >/dev/null
'

# Client-side proof of the negotiated group (OpenSSL 3.5+ on the client).
docker exec "$NAME" sh -c "printf 'x' | openssl s_client -connect 127.0.0.1:5432 -starttls postgres -tls1_3 -groups X25519MLKEM768 -brief 2>&1 | grep -iE 'group|protocol|cipher'" || { echo "FAIL: client did not negotiate X25519MLKEM768"; exit 1; }

# One hybrid connection with SCRAM channel binding required: must succeed.
# The connection string requires channel binding, so libpq fails if it cannot be used.
docker exec -u postgres -e PGPASSWORD=check-pw "$NAME" sh -c \
  "psql 'host=127.0.0.1 user=tenant dbname=postgres sslmode=require channel_binding=require' -tAc \"select 'hybrid ok, ssl=' || ssl || ' version=' || version || ' cipher=' || cipher from pg_stat_ssl where pid = pg_backend_pid()\"" \
  || { echo "FAIL: hybrid connection with channel binding did not succeed"; exit 1; }

# Server-side group, if this build's pg_stat_ssl exposes it (column name checked, not assumed).
docker exec -u postgres -e PGPASSWORD=check-pw "$NAME" sh -c \
  "psql 'host=127.0.0.1 user=tenant dbname=postgres sslmode=require' -tAc \"select column_name from information_schema.columns where table_name = 'pg_stat_ssl' and column_name like '%group%'\"" \
  | sed 's/^/pg_stat_ssl group column: /'

# One plain-X25519 client: must be refused (no fallback to X25519).
if docker exec "$NAME" sh -c "printf 'x' | openssl s_client -connect 127.0.0.1:5432 -starttls postgres -tls1_3 -groups X25519 -brief >/tmp/refused.txt 2>&1"; then
  echo "FAIL: plain X25519 was accepted"; exit 1
else
  echo "plain X25519 refused, as required"
fi

docker exec -u postgres "$NAME" pg_ctl -D /tmp/pgdata -m fast -w stop >/dev/null || true
echo "done (container removed on exit)"
