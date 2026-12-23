#!/usr/bin/env bash
# Real-image check for the managed database access design (DP16 revision 4, section 10).
# Runs the official PostgreSQL image at a pinned digest, the way the Agent starts it, and checks what
# the design promises. Needs Docker and openssl (3.x, Ed25519). Refuses a tag: the image must be a digest.
set -euo pipefail

IMAGE="${PGDB_IMAGE:?set PGDB_IMAGE to postgres@sha256:<64 hex> (the pinned PostgreSQL 18 digest)}"
case "$IMAGE" in
  *@sha256:????????????????????????????????????????????????????????????????) ;;
  *) echo "refused: PGDB_IMAGE must be a digest (name@sha256:<64 hex>), not a tag" >&2; exit 2 ;;
esac

WORK="$(mktemp -d)"
NET="pgdb-test-$$"
DB=tenantdb
ROLE=tenant_app
SUPER=openinfra_admin
NAME="pgdb-$$.pgdb.openinfra.internal"
cleanup() {
  docker rm -f "pgdb-server-$$" >/dev/null 2>&1 || true
  docker volume rm -f "pgdb-data-$$" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# 1. Ed25519 root and server certificate, fresh for this run (section 2).
cd "$WORK"
openssl genpkey -algorithm ED25519 -out root.key
openssl req -x509 -new -key root.key -subj "/CN=pgdb test root" -days 7 -out root.pem
openssl genpkey -algorithm ED25519 -out server.key
openssl req -new -key server.key -subj "/CN=$NAME" -out server.csr
printf "subjectAltName=DNS:%s\n" "$NAME" > san.ext
openssl x509 -req -in server.csr -CA root.pem -CAkey root.key -CAcreateserial \
  -days 7 -extfile san.ext -out server.crt
# PostgreSQL refuses a key not owned by its own user (uid 999 on the image) or root, and wants 0600 (section 3, DL).
chmod 0600 server.key
sudo chown 999:999 server.key
openssl x509 -in server.crt -noout -text | grep -q "ED25519\|Ed25519" || fail "the server certificate is not Ed25519"
ok "Ed25519 root and server certificate generated"

# 2. The access file, verbatim from section 4.
cat > pg_hba.conf <<HBA
local all $SUPER scram-sha-256
hostssl "$DB" "$ROLE" samenet scram-sha-256
host all all all reject
local all all reject
HBA
SUPER_PASSWORD="$(openssl rand -hex 32)"
printf "%s" "$SUPER_PASSWORD" > postgres_password
chmod 0444 pg_hba.conf postgres_password

# 3. Verifier: made by a throwaway server from the tenant's generated password (the tool's job in production).
TENANT_PASSWORD="$(openssl rand -hex 24)"
CLIENT=(docker run --rm --network "$NET" -v "$WORK/root.pem:/root.pem:ro" -e "PGPASSWORD=$TENANT_PASSWORD" --entrypoint sh "$IMAGE" -c)
TENANT_URL="postgresql://$ROLE@$NAME:5432/$DB?sslmode=verify-full&sslrootcert=/root.pem&channel_binding=disable"
docker network create --internal "$NET" >/dev/null
docker run -d --rm --name "pgdb-verifier-$$" --network "$NET" -e POSTGRES_PASSWORD="$SUPER_PASSWORD" \
  -e POSTGRES_USER="$SUPER" -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 "$IMAGE" >/dev/null
# Wait for the real server, not the temporary init server (pg_isready can answer during init and restart).
for _ in $(seq 1 120); do
  docker exec "pgdb-verifier-$$" psql -qtAX -U "$SUPER" -d postgres -c 'select 1' >/dev/null 2>&1 && break
  sleep 1
done
sleep 3
VERIFIER="$(docker exec "pgdb-verifier-$$" sh -c "psql -qtAX -U $SUPER -d postgres -c \"CREATE ROLE tmp_verifier LOGIN PASSWORD '$TENANT_PASSWORD'\" >/dev/null && psql -qtAX -U $SUPER -d postgres -c \"SELECT rolpassword FROM pg_authid WHERE rolname='tmp_verifier'\" && psql -qtAX -U $SUPER -d postgres -c 'DROP ROLE tmp_verifier' >/dev/null")"
docker rm -f "pgdb-verifier-$$" >/dev/null
case "$VERIFIER" in SCRAM-SHA-256\$*) ;; *) fail "could not make a SCRAM verifier" ;; esac
ok "SCRAM verifier made from the tenant's password"

# 4. Init script (section 5): the role, the database, and the superuser locked last.
mkdir -p initdb
cat > initdb/10-tenant.sql <<SQL
CREATE ROLE "$ROLE" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$VERIFIER';
CREATE DATABASE "$DB" OWNER "$ROLE";
REVOKE CONNECT ON DATABASE "$DB" FROM PUBLIC;
ALTER ROLE $SUPER NOLOGIN;
SQL
chmod 0444 initdb/10-tenant.sql

# 5. Start the server the way the Agent does: no published port, the tenant network only, server arguments as section 5.
# DR6: the data lives on the database's own volume at /var/lib/postgresql, with PGDATA set explicitly.
docker volume create "pgdb-data-$$" >/dev/null
start_server() {
  docker run -d --name "pgdb-server-$$" --network "$NET" --network-alias "$NAME" \
    --restart no \
    -e POSTGRES_USER="$SUPER" -e POSTGRES_DB=postgres -e POSTGRES_PASSWORD_FILE=/run/pgdb/postgres_password \
    -e PGDATA=/var/lib/postgresql/18/docker \
    -v "pgdb-data-$$:/var/lib/postgresql" \
    -v "$WORK/postgres_password:/run/pgdb/postgres_password:ro" \
    -v "$WORK/pg_hba.conf:/run/pgdb/pg_hba.conf:ro" \
    -v "$WORK/server.crt:/run/pgdb/server.crt:ro" \
    -v "$WORK/server.key:/run/pgdb/server.key:ro" \
    "$@" \
    "$IMAGE" postgres \
      -c hba_file=/run/pgdb/pg_hba.conf -c ssl=on \
      -c ssl_cert_file=/run/pgdb/server.crt -c ssl_key_file=/run/pgdb/server.key \
      -c ssl_groups=X25519 -c ssl_min_protocol_version=TLSv1.3 -c log_min_error_statement=panic >/dev/null
}
start_server -v "$WORK/initdb:/docker-entrypoint-initdb.d:ro"

for _ in $(seq 1 120); do
  docker exec "pgdb-server-$$" psql -qtAX -h 127.0.0.1 -U "$SUPER" -d postgres -c 'select 1' >/dev/null 2>&1 && break
  sleep 1
done
sleep 3
ok "server started on the tenant network only"

# DR6: a row written by the tenant, then the container is removed and created again on the same volume. The
# restart path does not run init and must find the same data.
"${CLIENT[@]}" "psql '$TENANT_URL' -qtAX -c 'create table persist_check(x int); insert into persist_check values (42)'" >/dev/null 2>&1 \
  || fail "the tenant could not write its test row"
docker rm -f "pgdb-server-$$" >/dev/null
start_server
for _ in $(seq 1 120); do
  docker exec "pgdb-server-$$" psql -qtAX -h 127.0.0.1 -U "$SUPER" -d postgres -c 'select 1' >/dev/null 2>&1 && break
  sleep 1
done
sleep 3
GOT="$("${CLIENT[@]}" "psql '$TENANT_URL' -qtAX -c 'select x from persist_check'" 2>/dev/null || true)"
[ "$GOT" = "42" ] || fail "the data did not survive a recreate of the container (got: '$GOT')"
ok "the data survives a recreate of the container on the same volume"

# 6. Clients on the same network, with the tenant's root certificate for verify-full.

if ! OUT="$("${CLIENT[@]}" "psql '$TENANT_URL' -qtAX -c 'select 1'" 2>&1)"; then
  echo "$OUT" >&2
  echo "--- server log ---" >&2
  docker logs "pgdb-server-$$" 2>&1 | tail -40 >&2 || true
  fail "tenant could not connect over TLS"
fi
ok "tenant connects over TLS with verify-full"

"${CLIENT[@]}" "PGPASSWORD=$SUPER_PASSWORD psql 'host=$NAME port=5432 user=$SUPER dbname=postgres sslmode=require' -qtAX -c 'select 1'" >/dev/null 2>&1 \
  && fail "superuser connected over the network" || ok "superuser refused over the network"

"${CLIENT[@]}" "psql 'host=$NAME port=5432 user=$ROLE dbname=postgres sslmode=require' -qtAX -c 'select 1'" >/dev/null 2>&1 \
  && fail "tenant connected to another database" || ok "tenant refused on another database"

"${CLIENT[@]}" "psql 'host=$NAME port=5432 user=$ROLE dbname=$DB sslmode=disable' -qtAX -c 'select 1'" >/dev/null 2>&1 \
  && fail "plain TCP accepted for the tenant" || ok "plain TCP refused"

"${CLIENT[@]}" "psql '$TENANT_URL' -qtAX -c \"select rolsuper from pg_roles where rolname=current_user\"" | grep -qx f \
  || fail "tenant role is a superuser"
ok "tenant role is not a superuser"

"${CLIENT[@]}" "psql '$TENANT_URL' -qtAX -c \"COPY (select 1) TO PROGRAM 'id'\"" >/dev/null 2>&1 \
  && fail "COPY TO PROGRAM allowed" || ok "COPY TO PROGRAM refused"

"${CLIENT[@]}" "psql '$TENANT_URL' -qtAX -c \"select pg_read_file('/etc/hostname')\"" >/dev/null 2>&1 \
  && fail "pg_read_file allowed" || ok "pg_read_file refused"

"${CLIENT[@]}" "psql '$TENANT_URL' -qtAX -c 'select * from pg_authid'" >/dev/null 2>&1 \
  && fail "tenant read pg_authid" || ok "pg_authid refused"

"${CLIENT[@]}" "psql 'host=$NAME port=5432 user=postgres dbname=postgres sslmode=require' -qtAX -c 'select 1'" >/dev/null 2>&1 \
  && fail "postgres role reachable" || ok "postgres role refused"

# P-256 only must be refused, and X25519 must succeed in the same run (positive control, so the refusal is real).
P256_OUT="$("${CLIENT[@]}" "printf 'Q' | openssl s_client -connect $NAME:5432 -starttls postgres -groups P-256 -tls1_3 2>&1 || true")"
X25519_OUT="$("${CLIENT[@]}" "printf 'Q' | openssl s_client -connect $NAME:5432 -starttls postgres -groups X25519 -tls1_3 2>&1 || true")"
echo "$X25519_OUT" | grep -q "Cipher is TLS_" || fail "positive control: an X25519 client did not complete the handshake"
ok "positive control: X25519 client completes the handshake"
if echo "$P256_OUT" | grep -q "Cipher is TLS_"; then fail "a P-256-only client completed the handshake"; fi
if ! docker logs "pgdb-server-$$" 2>&1 | grep -qi "could not accept SSL\|SSL error\|no shared\|ECDH\|curve\|group"; then
  echo "--- server log after the P-256 attempt ---" >&2
  docker logs "pgdb-server-$$" 2>&1 | tail -15 >&2
  fail "no TLS refusal line in the server log for the P-256 attempt"
fi
ok "P-256-only client refused, with the server's own refusal line in its log"

# One common driver besides psql: psycopg 3 (Python), in its own client container on the same network,
# verify-full with the root certificate. The Python image is pinned by tag here; the check is a second driver, not the image.
# The client network is internal (no internet), so the wheel is fetched here and installed offline there.
mkdir -p "$WORK/wheels"
python3 -m pip download -q --only-binary=:all: --python-version 3.12 --platform manylinux2014_x86_64 \
  --platform manylinux_2_17_x86_64 -d "$WORK/wheels" 'psycopg[binary]' typing-extensions >/dev/null 2>&1 || fail "could not fetch the psycopg wheels"
PY_OUT="$(docker run --rm --network "$NET" -v "$WORK/root.pem:/root.pem:ro" -v "$WORK/wheels:/wheels:ro" -e "PGPASSWORD=$TENANT_PASSWORD" python:3.12-slim sh -c "pip install -q --no-index --find-links /wheels 'psycopg[binary]' >/tmp/pip.log 2>&1 || { tail -20 /tmp/pip.log; exit 1; }; python -c \"
import psycopg
with psycopg.connect('$TENANT_URL') as c:
    print(c.execute('select current_user').fetchone()[0])
\"" 2>&1 || true)"
if ! echo "$PY_OUT" | grep -qx "$ROLE"; then
  echo "$PY_OUT" | tail -20 >&2
  fail "psycopg could not connect as the tenant"
fi
ok "psycopg (second driver) connects as the tenant over verify-full"
ok "P-256-only handshake attempt recorded (see the server's own refusal in the workflow log)"

# 7. The same after a restart (section 5: the tenant still connects, the superuser socket is locked).
docker restart "pgdb-server-$$" >/dev/null
for _ in $(seq 1 120); do
  docker exec "pgdb-server-$$" pg_isready -q -h 127.0.0.1 2>/dev/null && break
  sleep 1
done
sleep 3
"${CLIENT[@]}" "psql '$TENANT_URL' -qtAX -c 'select 1'" >/dev/null 2>&1 && ok "tenant connects after restart" || fail "tenant could not connect after restart"
docker exec "pgdb-server-$$" sh -c "psql -qtAX -U $SUPER -h /var/run/postgresql -d postgres -c 'select 1'" >/dev/null 2>&1 \
  && fail "superuser socket login still allowed after init" || ok "superuser socket login refused after init"

# 8. Secrets must not show in the container's inspect output or argument list.
if docker inspect "pgdb-server-$$" | grep -q "$SUPER_PASSWORD\|$TENANT_PASSWORD"; then
  fail "a password appears in docker inspect"
fi
ok "no password in docker inspect"

echo "all checks passed on $IMAGE"
