#!/usr/bin/env bash
# ADR-058 amendment 4 check: the backup role accepts only a client certificate from its database's own
# CA, and the base backup refuses everything else. Usage: backup-role-cert-check.sh <pg_bin_dir> <port>
# Needs a PostgreSQL server on 127.0.0.1:<port> run with the amendment's access file, the role
# openinfra_backup (LOGIN REPLICATION, no password), and tenantdb. Run as root (key permissions).
set -uo pipefail
BIN="$1"; PORT="$2"; W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/ca.key" -out "$W/ca.crt" -days 2 -subj "/CN=db-ca" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/other.key" -out "$W/other.crt" -days 2 -subj "/CN=other-ca" 2>/dev/null
leaf(){ openssl req -newkey rsa:2048 -nodes -keyout "$W/$1.key" -out "$W/$1.csr" -subj "/CN=openinfra_backup" 2>/dev/null
  openssl x509 -req -in "$W/$1.csr" -CA "$2" -CAkey "$3" -CAcreateserial -out "$W/$1.crt" -days "$4" 2>/dev/null; chmod 600 "$W/$1.key"; }
leaf valid "$W/ca.crt" "$W/ca.key" 1; leaf expired "$W/ca.crt" "$W/ca.key" 0; leaf foreign "$W/other.crt" "$W/other.key" 1
C="host=127.0.0.1 port=$PORT dbname=replication user=openinfra_backup sslmode=verify-full sslrootcert=$W/ca.crt"
fails=0
expect(){ want=$1; name=$2; shift 2; "$@" >"$W/out.tar" 2>"$W/err"; rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ] && [ -s "$W/out.tar" ]; } || { [ "$want" = refused ] && [ $rc -ne 0 ]; }; then echo "PASS $name"; else echo "FAIL $name (rc=$rc)"; fails=$((fails+1)); fi; }
expect ok "valid certificate takes a base backup with -X fetch" "$BIN/pg_basebackup" -d "$C sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D - -Ft -X fetch -c fast -w
expect refused "no client certificate" "$BIN/pg_basebackup" -d "$C require_auth=none" -D - -Ft -X fetch -w
expect refused "expired certificate" "$BIN/pg_basebackup" -d "$C sslcert=$W/expired.crt sslkey=$W/expired.key require_auth=none" -D - -Ft -X fetch -w
expect refused "another authority's certificate" "$BIN/pg_basebackup" -d "$C sslcert=$W/foreign.crt sslkey=$W/foreign.key require_auth=none" -D - -Ft -X fetch -w
expect refused "scram requirement with a certificate login" "$BIN/pg_basebackup" -d "$C sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=scram-sha-256" -D - -Ft -X fetch -w
expect refused "server checked against the server certificate as root" "$BIN/pg_basebackup" -d "host=127.0.0.1 port=$PORT dbname=replication user=openinfra_backup sslmode=verify-full sslrootcert=$W/valid.crt sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D - -Ft -X fetch -w
expect refused "-X stream with a tar on stdout" "$BIN/pg_basebackup" -d "$C sslcert=$W/valid.crt sslkey=$W/valid.key require_auth=none" -D - -Ft -X stream -w
expect refused "normal connection to tenantdb with a valid certificate" "$BIN/psql" "host=127.0.0.1 port=$PORT dbname=tenantdb user=openinfra_backup sslmode=verify-full sslrootcert=$W/ca.crt sslcert=$W/valid.crt sslkey=$W/valid.key" -Atc "select 1"
[ $fails -eq 0 ] && echo "all checks passed" || { echo "$fails check(s) failed"; exit 1; }
