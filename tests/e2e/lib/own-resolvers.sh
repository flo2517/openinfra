#!/usr/bin/env bash
# Local DNSSEC test resolvers for the own-domain checks (ADR-082 Amendment 1), suite 109.
#
# One signed zone ($own_zone) is served by nsd on 127.0.0.4:5353. Three unbound instances on
# 127.0.0.1, 127.0.0.2 and 127.0.0.3 (ports 8530 to 8532) validate it, with the zone's KSK as a
# static trust anchor. Each unbound serves plain DNS on 127.0.0.x:5300+i, and stunnel terminates
# DNS over TLS (RFC 7858) on 127.0.0.x:8530+i with one test certificate issued by a test CA. The
# gateway names the three as three operators (--own-operator), so nothing depends on a real domain.
#
# good.<zone> is signed. bad.<zone> is added after signing, so it has no signature in a signed
# zone, and a validating resolver answers SERVFAIL for it. Those are the start check's two names.
#
# Each resolver has its own TLS server name in its own registered domain (op-alpha.test, op-beta.test,
# op-gamma.test), because the gateway refuses two resolvers in one registered domain (three operators).
# All three names are on the one test certificate.
#
# Sets: own_resolvers_dir, own_zone, own_ca_file, own_server_names (three names), own_dot_addrs (three host:port).
# Needs nsd, unbound, stunnel4, bind9utils (dnssec-keygen, dnssec-signzone, dnssec-dsfromkey) and openssl.
own_resolvers_start() {
  local dir="$1" zone="$2" i addr ksk ds_line ds_rdata
  own_zone="$zone"
  own_resolvers_dir="$dir"
  own_ca_file="$dir/ca.crt"
  own_server_names=("ns.op-alpha.test" "ns.op-beta.test" "ns.op-gamma.test")
  own_dot_addrs=("127.0.0.1:8530" "127.0.0.2:8531" "127.0.0.3:8532")
  mkdir -p "$dir/zone" "$dir/unbound" "$dir/nsd"

  # The test CA and the resolvers' certificate (the SAN is the name the gateway checks).
  openssl req -x509 -newkey ed25519 -nodes -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 2 \
    -subj "/CN=e2e own-domain test CA" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null || return 1
  openssl req -newkey ed25519 -nodes -keyout "$dir/tls.key" -out "$dir/tls.csr" \
    -subj "/CN=${own_server_names[0]}" 2>/dev/null || return 1
  openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=DNS:%s,DNS:%s,DNS:%s\nextendedKeyUsage=serverAuth\n' "${own_server_names[@]}") \
    -out "$dir/tls.crt" 2>/dev/null || return 1

  # The TLS front end's key and certificate in one file (stunnel wants both).
  cat "$dir/tls.crt" "$dir/tls.key" >"$dir/tls.pem"
  chmod 0600 "$dir/tls.pem"

  # The signed zone. The KSK's DS record is the resolvers' trust anchor.
  cat >"$dir/zone/$zone.db" <<ZONE
\$ORIGIN $zone.
\$TTL 60
@ IN SOA ns.$zone. hostmaster.$zone. 1 3600 600 86400 60
@ IN NS ns.$zone.
ns IN A 127.0.0.4
good IN TXT "v=oi4 h=0000"
ZONE
  (
    cd "$dir/zone" || exit 1
    ksk="$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -n ZONE "$zone")" || exit 1
    dnssec-keygen -q -a ECDSAP256SHA256 -n ZONE "$zone" >/dev/null || exit 1
    dnssec-signzone -S -3 - -N increment -o "$zone" -f "$zone.signed" "$zone.db" >/dev/null || exit 1
    # bad.<zone> is added after signing: no RRSIG, so a validator refuses it (SERVFAIL).
    printf 'bad IN TXT "v=oi4 h=1111"\n' >>"$zone.signed"
    dnssec-dsfromkey -2 "$ksk.key" >"$dir/ds.txt" || exit 1
  ) || return 1
  # dnssec-dsfromkey prints "<zone> IN DS <keytag> <alg> <digest type> <digest>".
  read -r _owner _class _type ds_rdata <"$dir/ds.txt" || return 1
  ds_line="$zone. IN DS $ds_rdata"

  cat >"$dir/nsd/nsd.conf" <<NSD
server:
  ip-address: 127.0.0.4
  port: 5353
  zonesdir: "$dir/zone"
  database: ""
  pidfile: "$dir/nsd/nsd.pid"
  logfile: "$dir/nsd/nsd.log"
  username: "$(id -un)"
  verbosity: 0
remote-control:
  control-enable: no
zone:
  name: "$zone"
  zonefile: "$zone.signed"
NSD
  nsd -c "$dir/nsd/nsd.conf" -d >"$dir/nsd/stdout.log" 2>&1 &
  own_nsd_pid=$!

  # The Ubuntu unbound package ships an AppArmor profile for /usr/sbin/unbound that allows only its
  # own folders, so a config under $dir gives "Permission denied" whoever owns it. The profile follows
  # the program's path, so the instances run a copy of the binary from $dir/bin, with no profile.
  own_log_unbound_state "$dir" "before"
  mkdir -p "$dir/bin"
  cp "$(command -v unbound)" "$dir/bin/unbound" || return 1
  chmod 0755 "$dir/bin/unbound"
  for i in 0 1 2; do
    addr="${own_dot_addrs[$i]%:*}"
    cat >"$dir/unbound/r$i.conf" <<UB
server:
  interface: $addr
  port: $((5300 + i))
  access-control: 127.0.0.0/8 allow
  do-not-query-localhost: no
  trust-anchor: "$ds_line"
  chroot: ""
  directory: "$dir/unbound"
  username: "$(id -un)"
  logfile: "$dir/unbound/r$i.log"
  use-syslog: no
  pidfile: "$dir/unbound/r$i.pid"
forward-zone:
  name: "$zone."
  forward-addr: 127.0.0.4@5353
UB
    if ! "$dir/bin/unbound" -c "$dir/unbound/r$i.conf"; then
      own_log_unbound_state "$dir" "after"
      return 1
    fi
  done
  # DNS over TLS: one stunnel with a service per resolver, each TLS port in front of its plain port.
  {
    echo "foreground = no"
    echo "pid = $dir/stunnel.pid"
    echo "cert = $dir/tls.pem"
    for i in 0 1 2; do
      addr="${own_dot_addrs[$i]%:*}"
      echo "[dot$i]"
      echo "accept = $addr:$((8530 + i))"
      echo "connect = $addr:$((5300 + i))"
    done
  } >"$dir/stunnel.conf"
  stunnel4 "$dir/stunnel.conf" || return 1
  return 0
}

# own_publish_txt adds one TXT record to the local signed zone and serves it: the unsigned source
# gets the record, the zone is signed again with the same keys (bad.<zone> is added after signing
# and stays unsigned), and nsd is restarted on the new file. $1 is the full owner name, $2 the string.
own_publish_txt() {
  local owner="$1" txt="$2" dir="$own_resolvers_dir" zone="$own_zone" pid
  printf '%s IN TXT "%s"\n' "$owner" "$txt" >>"$dir/zone/$zone.db" || return 1
  (
    cd "$dir/zone" || exit 1
    dnssec-signzone -S -3 - -N increment -o "$zone" -f "$zone.signed" "$zone.db" >/dev/null || exit 1
    printf 'bad IN TXT "v=oi4 h=1111"\n' >>"$zone.signed"
  ) || return 1
  pid="$(cat "$dir/nsd/nsd.pid" 2>/dev/null || true)"
  [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
  for _ in $(seq 1 10); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  nsd -c "$dir/nsd/nsd.conf" -d >>"$dir/nsd/stdout.log" 2>&1 &
  for _ in $(seq 1 20); do
    kdig +short @127.0.0.4 -p 5353 "$owner" TXT 2>/dev/null | grep -q . && return 0
    sleep 0.5
  done
  return 1
}

# own_log_unbound_state prints what decides whether unbound may read its config: the user, the
# directory's mode, the AppArmor profile and state, and the kernel's denied lines (if any).
own_log_unbound_state() {
  local dir="$1" when="$2"
  echo "unbound state ($when): id=$(id -un) uid=$(id -u)"
  echo "unbound state ($when): $(ls -ld "$dir" 2>&1)"
  echo "unbound state ($when): $(ls -l "$dir/unbound" 2>&1 | head -4)"
  echo "unbound state ($when): profile $(ls -l /etc/apparmor.d/usr.sbin.unbound 2>&1)"
  echo "unbound state ($when): aa-status for unbound:"
  sudo aa-status 2>/dev/null | grep -i unbound || echo "  (no unbound line, or aa-status unavailable)"
  echo "unbound state ($when): kernel denied lines for unbound:"
  { sudo dmesg 2>/dev/null || dmesg 2>/dev/null; } | grep -i 'apparmor.*denied.*unbound' | tail -5 || true
}

own_resolvers_stop() {
  local f
  for f in "$own_resolvers_dir"/unbound/*.pid "$own_resolvers_dir"/nsd/nsd.pid "$own_resolvers_dir"/stunnel.pid; do
    [[ -f "$f" ]] && kill "$(cat "$f")" 2>/dev/null || true
  done
  return 0
}
