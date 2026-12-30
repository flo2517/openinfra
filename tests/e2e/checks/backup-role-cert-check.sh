#!/usr/bin/env bash
# ADR-058 amendment 4 check, self-contained. It starts its own PostgreSQL server, makes its own
# authorities and certificates, runs each case, and stops and removes everything on exit.
#
#   usage: backup-role-cert-check.sh <bin dir with initdb, pg_ctl, psql, pg_basebackup> <port>
#
# Run as root: the server runs as the user "postgres" (it refuses root); the client keys are read as root.
# Exit status 0 only when every case gives its expected result.
set -uo pipefail
BIN="$1"; PORT="$2"
# BR11 and item 6: the tenant's connection string disables channel binding. With an Ed25519 server
# certificate libpq cannot compute the digest it needs, so every client in this check uses the string the
# tenant gets (verify-full with the tenant's root, channel_binding=disable).
export PGCHANNELBINDING=disable
W="$(mktemp -d)"
cleanup(){ runuser -u postgres -- "$BIN/pg_ctl" -D "$W/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$W"; }
trap cleanup EXIT
chmod 755 "$W"
ADMIN_PW="$(openssl rand -hex 16)"
printf '%s' "$ADMIN_PW" > "$W/pw"
# Authorities: the database's own (trusted for the client certificates and for the job's server check) and another database's.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/ca.key" -out "$W/ca.crt" -days 2 -subj "/CN=db-ca" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/other.key" -out "$W/other.crt" -days 2 -subj "/CN=other-ca" 2>/dev/null
# The server certificate, signed by the database's own authority, for localhost.
openssl req -newkey rsa:2048 -nodes -keyout "$W/srv.key" -out "$W/srv.csr" -subj "/CN=localhost" 2>/dev/null
# BR11: the tenant's server certificate is self-signed, Ed25519 (item 6), and is the only root the job and the tenant's clients accept.
openssl req -x509 -newkey ed25519 -nodes -keyout "$W/tsrv.key" -out "$W/tsrv.crt" -days 2 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$W/san.ext"
openssl x509 -req -in "$W/srv.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -out "$W/srv.crt" -days 2 -extfile "$W/san.ext" 2>/dev/null
leaf(){ openssl req -newkey rsa:2048 -nodes -keyout "$W/$1.key" -out "$W/$1.csr" -subj "/CN=openinfra_backup" 2>/dev/null
  openssl x509 -req -in "$W/$1.csr" -CA "$2" -CAkey "$3" -CAcreateserial -out "$W/$1.crt" -days "$4" 2>/dev/null; chmod 600 "$W/$1.key"; }
leaf valid "$W/ca.crt" "$W/ca.key" 1; leaf expired "$W/ca.crt" "$W/ca.key" 0; leaf foreign "$W/other.crt" "$W/other.key" 1
# The server side reads its files as the postgres user.
chown -R postgres "$W"; chmod 600 "$W/srv.key" "$W/tsrv.key"; chmod 644 "$W/srv.crt" "$W/ca.crt" "$W/tsrv.crt"
runuser -u postgres -- "$BIN/initdb" -D "$W/data" -U openinfra_admin --auth=scram-sha-256 --pwfile="$W/pw" >"$W/initdb.log" 2>&1 || { echo "initdb failed, see $W/initdb.log"; cat "$W/initdb.log"; exit 1; }
cp "$W/tsrv.crt" "$W/data/server.crt"; cp "$W/tsrv.key" "$W/data/server.key"; cp "$W/ca.crt" "$W/data/client-ca.crt"
chown postgres "$W/data/server.crt" "$W/data/server.key" "$W/data/client-ca.crt"; chmod 600 "$W/data/server.key"
cat >> "$W/data/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = $PORT
ssl = on
ssl_cert_file = '$W/data/server.crt'
ssl_key_file = '$W/data/server.key'
ssl_ca_file = '$W/data/client-ca.crt'
hba_file = '$W/hba.conf'
unix_socket_directories = '$W'
max_wal_senders = 1
wal_level = replica
CONF
chown postgres "$W/data/postgresql.conf"
# Setup access: the admin with its password, to create the role and the tenant database.
printf 'local all all scram-sha-256\nhost all all 127.0.0.1/32 scram-sha-256\n' > "$W/hba.conf"; chown postgres "$W/hba.conf"
runuser -u postgres -- "$BIN/pg_ctl" -D "$W/data" -l "$W/server.log" -w start >/dev/null || { echo "server did not start, see $W/server.log"; exit 1; }
ADM=(env PGPASSWORD="$ADMIN_PW" "$BIN/psql" -h 127.0.0.1 -p "$PORT" -U openinfra_admin -d postgres -v ON_ERROR_STOP=1 -Atq)
"${ADM[@]}" -c "CREATE ROLE openinfra_backup LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS" >/dev/null || { echo "role not created"; exit 1; }
"${ADM[@]}" -c "CREATE DATABASE tenantdb" >/dev/null || { echo "database not created"; exit 1; }
# The amendment's access file: the backup role by certificate on the replication line only; everything else refused.
printf 'local all all reject\nhostssl replication openinfra_backup 127.0.0.1/32 cert clientcert=verify-full\nhost all all all reject\n' > "$W/hba.conf"
runuser -u postgres -- "$BIN/pg_ctl" -D "$W/data" -w reload >/dev/null
C="host=127.0.0.1 port=$PORT dbname=replication user=openinfra_backup sslmode=verify-full sslrootcert=$W/tsrv.crt"
fails=0
expect(){ want=$1; name=$2; shift 2; "$@" >"$W/out.tar" 2>"$W/err"; rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ] && [ -s "$W/out.tar" ]; } || { [ "$want" = refused ] && [ $rc -ne 0 ]; }; then echo "PASS $name"; else echo "FAIL $name (rc=$rc): $(tail -1 "$W/err")"; fails=$((fails+1)); fi; }
# BR4 (replaced text): a session opened with a valid leaf keeps running. max_wal_senders = 1 refuses any
# second session, and the walsender's process title names the role, so the Agent can see a foreign session.
mkdir -p "$W/wal"; chown postgres "$W/wal"
"$BIN/pg_receivewal" -d "$C sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D "$W/wal" >"$W/receivewal.log" 2>&1 &
RW=$!
sleep 3
expect refused "second session while one is open (max_wal_senders = 1)" "$BIN/pg_basebackup" -d "$C sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D - -Ft -X fetch -w
if ps -eo args | grep -q "^[^ ]*postgres: walsender openinfra_backup"; then echo "PASS walsender title names the role"; else echo "FAIL walsender title names the role"; fails=$((fails+1)); fi
kill "$RW" 2>/dev/null; wait "$RW" 2>/dev/null
expect ok "valid certificate takes a base backup with -X fetch" "$BIN/pg_basebackup" -d "$C sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D - -Ft -X fetch -c fast -w
expect refused "no client certificate" "$BIN/pg_basebackup" -d "$C require_auth=none" -D - -Ft -X fetch -w
expect refused "expired certificate" "$BIN/pg_basebackup" -d "$C sslcert=$W/expired.crt sslkey=$W/expired.key require_auth=none" -D - -Ft -X fetch -w
expect refused "another authority's certificate" "$BIN/pg_basebackup" -d "$C sslcert=$W/foreign.crt sslkey=$W/foreign.key require_auth=none" -D - -Ft -X fetch -w
expect refused "scram requirement with a certificate login" "$BIN/pg_basebackup" -d "$C sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=scram-sha-256" -D - -Ft -X fetch -w
expect refused "a certificate signed by an authority, as a root the server does not present" "$BIN/pg_basebackup" -d "host=127.0.0.1 port=$PORT dbname=replication user=openinfra_backup sslmode=verify-full sslrootcert=$W/srv.crt sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D - -Ft -X fetch -w
expect refused "another database's authority as the trust root" "$BIN/pg_basebackup" -d "host=127.0.0.1 port=$PORT dbname=replication user=openinfra_backup sslmode=verify-full sslrootcert=$W/other.crt sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D - -Ft -X fetch -w
expect refused "-X stream with a tar on stdout" "$BIN/pg_basebackup" -d "$C sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D - -Ft -X stream -w
expect refused "normal connection to tenantdb with a valid certificate" env PGSSLMODE=verify-full PGSSLROOTCERT="$W/tsrv.crt" PGSSLCERT="$W/valid.crt" PGSSLKEY="$W/valid.key" "$BIN/psql" "host=127.0.0.1 port=$PORT dbname=tenantdb user=openinfra_backup" -Atc "select 1"
# Refused by the access file, not by a client setting that is wrong: only then does the case prove the rule.
if grep -q 'pg_hba.conf rejects connection' "$W/err"; then echo "PASS the access file is what refuses it"; else echo "FAIL not refused by the access file: $(tail -1 "$W/err")"; fails=$((fails+1)); fi
if [ $fails -eq 0 ]; then echo "all cases passed"; else echo "$fails case(s) failed"; exit 1; fi
