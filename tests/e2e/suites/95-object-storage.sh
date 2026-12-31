#!/usr/bin/env bash
# Suite 95: decentralized object storage (ADR-068 slices 1 to 3, its Amendment 3
# and ADR-074, issue #58).
#
# Three disposable Provider Agents join the real chain with their storage node
# on. A tenant drives `tenantctl object` against them: the client learns each
# node's TLS key from the finalized provider registry, so a passing put also
# proves that the key a joined Agent registered is the key its node presents.
#
# Asserted: three copies and identical bytes back; an audit that names a lost
# copy and a repair that restores it; a damaged copy that repair detects and
# replaces; put, get, list, delete, multipart upload and byte range through
# `tenantctl s3 serve`; a bucket published on chain, then recovered into an
# empty index and read back with the Control Plane stopped; a read and a
# 2-of-3 write with one node's Agent stopped; a storage
# key the operators did not list is refused; a key that is not listed reads an
# object under the tenant's read grant (ADR-068 Amendment 1), and is refused
# with an expired grant, with another key's, for an object outside it and once
# the lease has ended; that Agent stores an object on the three nodes under a
# write grant (ADR-068 Amendment 2), is refused outside the grant, and the
# tenant lists it and removes it by name; `repair --all` restores a node's lost
# copies and publishes the bucket again, and left running it waits for a node
# that comes back; the nodes are found through a mailbox they publish to, and
# one that is started on another port is followed there with nothing copied;
# `rm` leaves no blob on any node.
#
# Needs the Compose stack (`make dev-up`). Not in CI, like the other suites
# that need it.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane

chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
tenantctl="$E2E_BIN_DIR/tenantctl"

work="$(mktemp -d)"
register_cleanup "rm -rf \"$work\""

# The tenant: a storage client key and a secrets root, both throwaway.
for name in storage other; do
  (umask 077 && head -c 32 /dev/urandom >"$work/$name.key")
done
tenant_key="$("$tenantctl" object key --key "$work/storage.key" 2>/dev/null)"
[[ "$tenant_key" =~ ^[0-9a-f]{64}$ ]] || fail "no storage public key"
head -c 32 /dev/urandom >"$work/root.seed" && chmod 600 "$work/root.seed" # a plain 32-byte root: secrets init now seals it under a passphrase, which these suites do not use
# What the operators list so that the tenant may grant reads.
grant_key_id="$("$tenantctl" object grant-key --key "$work/storage.key")"
[[ "$grant_key_id" =~ ^[0-9a-f]{64}$ ]] || fail "no grant key id"
# Who reads under a grant: the Agent of a lease, and a key that is not it.
(umask 077 && head -c 32 /dev/urandom >"$work/stranger.key")

# A mailbox of the suite's own, where the nodes publish their addresses. They
# are on loopback, which only the development switches accept.
mailbox=http://127.0.0.1:50195
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
"$E2E_BIN_DIR/mailbox" --chain "$chain" --listen 127.0.0.1:50195 --storage-records \
  --endpoint-warmup 0 >"$work/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
export AGENT_ENDPOINT_MAILBOXES="$mailbox" AGENT_ALLOW_HTTP_MAILBOXES=true
follow=(--mailboxes "$mailbox" --allow-http-mailboxes --allow-private-addresses)

nodes=()
accounts=()
for i in 1 2 3; do
  cat >"$work/storage-$i.yaml" <<YAML
storage:
  enabled: true
  listen_address: 127.0.0.1:$((50180 + i))
  advertised_address: 127.0.0.1:$((50180 + i))
  allow_private_address: true
  write_grants: true
  quota_bytes: 1000000000
  tenants:
    - public_key: "$tenant_key"
      quota_bytes: 500000000
      grant_key_id: "$grant_key_id"
YAML
  # The nodes read the chain: to publish their address, and to check a grant's
  # lease.
  provider_id="$(E2E_AGENT_CHAIN_MODE=verify start_provider_agent "$work/node-$i" "$((50183 + i))" "$work/storage-$i.yaml")" \
    || fail "storage node $i did not join: $provider_id"
  account="$(cd "$work/node-$i" && "$E2E_BIN_DIR/agent-cli" account)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for node $i"
  accounts+=("$account")
  nodes+=("$account@127.0.0.1:$((50180 + i))")
done
node_list="$(IFS=,; echo "${nodes[*]}")"
log "three storage nodes are ACTIVE"

# object <command> [flags...] -- as the listed tenant.
object() {
  local command="$1"
  shift
  local flags=(--index "$work/index.json")
  [[ "$command" == ls ]] || flags+=(--key "$work/storage.key" --chain "$chain")
  case "$command" in put | get | rm | repair | prune) flags+=(--root "$work/root.seed") ;; esac
  "$tenantctl" object "$command" "${flags[@]}" "$@"
}

round_trip() {
  # round_trip <name> -- the object comes back byte for byte.
  rm -f "$work/$1.out"
  object get --name "$1" --out "$work/$1.out" || fail "get $1"
  cmp "$work/$1" "$work/$1.out" || fail "$1 came back different"
}

blob_files() {
  # blob_files <node> -- the blobs a node holds, not their leaf caches.
  find "$work/node-$1" -path '*/blobs/*' -type f ! -name '*.leaves'
}

: >"$work/empty"
head -c 10 /dev/urandom >"$work/small"
head -c $((5 * 1024 * 1024 + 12345)) /dev/urandom >"$work/big"
for name in empty small big; do
  output="$(object put --nodes "$node_list" --name "$name" --file "$work/$name")" || fail "put $name"
  grep -q "3/3 copies" <<<"$output" || fail "put $name: $output"
  round_trip "$name"
  object audit --name "$name" >/dev/null || fail "audit $name"
done
log "three copies of each object, identical on the way back"

# A lost copy: node 1 has one blob per object, so removing all three is one
# lost copy of each.
while IFS= read -r blob; do rm "$blob"; done < <(blob_files 1)
object audit --name big >/dev/null 2>&1 && fail "the audit passed with a copy missing"
object repair --nodes "$node_list" --name big || fail "repair after a loss"
object audit --name big >/dev/null || fail "audit after repair"

# A damaged copy. An audit samples one leaf; repair reads every copy.
victim="$(blob_files 2 | head -n 1)"
[[ -n "$victim" ]] || fail "node 2 holds nothing"
printf 'damaged' | dd of="$victim" bs=1 seek=100 conv=notrunc status=none
for name in empty small big; do
  object repair --nodes "$node_list" --name "$name" 2>>"$work/repair.log" || fail "repair $name"
done
grep -q "does not match" "$work/repair.log" || fail "repair did not notice the damaged copy"
log "a lost copy and a damaged one were detected and restored"

# A read grant: the reader is no tenant of the nodes. It is node 3's Agent, on
# whose identity key a lease of one hour is made. The tenant holds the lease: a
# node takes a write grant only from the key in force of the account that does
# (ADR-068 Amendment 5).
e2e_client() {
  # e2e_client <test> <what it is for> -- with its E2E_* variables already set.
  E2E_CHAIN="$chain" go test -C "$repo_root/control-plane" -tags e2e -count=1 -run "^$1\$" \
    ./pkg/tenantobjects/ >"$work/grant.log" 2>&1 || fail "$2: $(cat "$work/grant.log")"
}
# Below the lease pallet's RESERVED_ID_BASE (2^32): `create_lease` refuses the
# ids above it, which belong to on-chain scheduling.
lease=$((4000000000 + RANDOM))
SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$tenant_key:storage-lease" >"$work/fund.log" 2>&1 || fail "funding the tenant's key: $(cat "$work/fund.log")"
# The storage key as the PEM the lease tests sign with: PKCS#8 of an Ed25519 key
# is a fixed header and the seed.
(umask 077 && {
  echo '-----BEGIN PRIVATE KEY-----'
  { printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20' && cat "$work/storage.key"; } | base64
  echo '-----END PRIVATE KEY-----'
} >"$work/storage.pem")
E2E_BRIDGE_KEY="$work/storage.pem" E2E_PROVIDER="${accounts[2]}" \
  E2E_LEASE="$lease" E2E_CONSUMER_OUT="$work/consumer" e2e_client TestE2ECreateLease "no lease for node 3"
consumer="$(cat "$work/consumer")"
[[ "$consumer" == "$tenant_key" ]] || fail "the lease is held by $consumer, not by the tenant"
(umask 077 && cp "$work/node-3/identity.key" "$work/reader.key")

grant() {
  # grant <file> <object> <ttl>
  "$tenantctl" object grant --index "$work/index.json" --root "$work/root.seed" --key "$work/storage.key" \
    --chain "$chain" --lease "$lease" --account "$consumer" --name "$2" --ttl "$3" --out "$work/$1" >/dev/null
}
read_under() {
  # read_under <reader> <grant> <grant naming the blob> <ok|refused>
  E2E_NODE="${nodes[1]}" E2E_READER_KEY="$work/$1.key" E2E_GRANT="$work/$2" E2E_BLOB_OF="$work/$3" \
    E2E_EXPECT="$4" e2e_client TestE2EGrantedRead "$1 reading with $2 a blob of $3, expected $4"
}
wait_until 60 2 "the lease to be finalized" grant big.grant big 10m || fail "grant big"
grant small.grant small 10m || fail "grant small"
grant short.grant big 2s || fail "grant a short time"
grant long.grant big 2h 2>/dev/null && fail "a grant past the end of the lease was made"
read_under reader big.grant big.grant ok
read_under reader small.grant small.grant ok
sleep 3
read_under reader short.grant big.grant refused
read_under stranger big.grant big.grant refused
read_under reader big.grant small.grant refused
log "a granted read works; an expired grant, another key and another object are refused"

# A write grant (ADR-068 Amendment 2): the same Agent stores an object on the
# three nodes. No command of the tenant signs such a grant yet, so the test does.
sleep 5 # a node gives one source four new places for non-tenants in 4 seconds
segment="$(head -c 16 /dev/urandom | od -An -v -tx1 | tr -d ' \n')"
written="observation/$lease/stdout/$segment/00000000000000000001.sealed"
head -c 4096 /dev/urandom >"$work/written"
E2E_NODES="$node_list" E2E_STORAGE_KEY="$work/storage.key" E2E_GRANT_SEED="$work/storage.key.mldsa" \
  E2E_WRITER_KEY="$work/reader.key" E2E_STRANGER_KEY="$work/stranger.key" E2E_LEASE="$lease" \
  E2E_NAME="$written" E2E_FILE="$work/written" E2E_BLOB_OUT="$work/written.id" \
  e2e_client TestE2EGrantedWrite "a granted write"
blob="$(cat "$work/written.id")"
copies() {
  find "$work/node-1" "$work/node-2" "$work/node-3" -path '*/blobs/*' -type f -name "$blob" | wc -l
}
[[ "$(copies)" == 3 ]] || fail "the written object is not on the three nodes"
# named <names|rm-name> [flags...] -- what was written under the grant, asked of
# each node with the storage key alone.
named() {
  "$tenantctl" object "$1" --key "$work/storage.key" --chain "$chain" --nodes "$node_list" "${@:2}"
}
output="$(named names --prefix "observation/$lease/")" || fail "names"
[[ "$(grep -c $'\theld\t"'"$written"'"$' <<<"$output")" == 3 ]] || fail "names: $output"
named rm-name --name "$written" || fail "rm-name"
[[ "$(copies)" == 0 ]] || fail "rm-name left the object on a node"
output="$(named names --prefix "observation/$lease/")" || fail "names after rm-name"
[[ "$(grep -c $'\tdeleted\t"'"$written"'"$' <<<"$output")" == 3 ]] || fail "names after rm-name: $output"
log "a granted write is on three nodes, refused outside its grant, and removed by name"

# The lease ends before its term: the node refuses the grant it served.
E2E_CHAIN="$chain" E2E_BRIDGE_KEY="$work/storage.pem" \
  E2E_PROVIDER_SEED="$work/reader.key" E2E_LEASE="$lease" \
  go test -C "$repo_root/control-plane" -tags e2e -count=1 -run '^TestE2EEndLease$' \
  ./internal/blockchainbridge/ >"$work/grant.log" 2>&1 || fail "ending the lease: $(cat "$work/grant.log")"
sleep 8 # longer than the node keeps an answer of the chain
read_under reader big.grant big.grant refused
grant after.grant big 10m 2>/dev/null && fail "a grant for a lease that is over was made"
log "the grant ends with its lease"

# The S3 gateway over the same nodes, driven by curl's own request signing.
"$tenantctl" s3 credentials --out "$work/s3.credentials" >/dev/null
s3_id="$(sed -n 's/^aws_access_key_id = //p' "$work/s3.credentials")"
s3_secret="$(sed -n 's/^aws_secret_access_key = //p' "$work/s3.credentials")"
s3=http://127.0.0.1:50190
"$tenantctl" s3 serve --credentials "$work/s3.credentials" --buckets "$work/buckets" \
  --root "$work/root.seed" --key "$work/storage.key" --chain "$chain" \
  --nodes "$node_list" --listen 127.0.0.1:50190 >"$work/s3.log" 2>&1 &
s3_pid=$!
register_cleanup "kill $s3_pid >/dev/null 2>&1 || true; wait $s3_pid 2>/dev/null || true"
wait_until 15 1 "the S3 gateway to listen" grep -q "serving http" "$work/s3.log" || fail "the S3 gateway did not start"

s3_status() {
  # s3_status <curl args...> -- the HTTP status; the body goes to $work/s3.out.
  curl -sS --noproxy '*' -o "$work/s3.out" -w '%{http_code}' \
    --aws-sigv4 aws:amz:us-east-1:s3 --user "$s3_id:$s3_secret" \
    -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' "$@"
}
[[ "$(s3_status -T "$work/big" "$s3/e2e-bucket/dir/big")" == 200 ]] || fail "S3 put"
[[ "$(s3_status "$s3/e2e-bucket/dir/big")" == 200 ]] || fail "S3 get"
cmp "$work/big" "$work/s3.out" || fail "S3 get came back different"
[[ "$(s3_status "$s3/e2e-bucket?list-type=2&prefix=dir%2F")" == 200 ]] || fail "S3 list"
grep -q '<Key>dir/big</Key>' "$work/s3.out" || fail "S3 list does not name the object"
[[ "$(s3_status "$s3/e2e-bucket?list-type=2&delimiter=%2F")" == 200 ]] || fail "S3 list with a delimiter"
grep -q '<Prefix>dir/</Prefix></CommonPrefixes>' "$work/s3.out" || fail "S3 list does not name the common prefix"
[[ "$(s3_status "$s3/")" == 200 ]] || fail "S3 list buckets"
grep -q '<Name>e2e-bucket</Name>' "$work/s3.out" || fail "S3 does not list the bucket"
[[ "$(s3_status -X DELETE "$s3/e2e-bucket/dir/big")" == 204 ]] || fail "S3 delete"
[[ "$(s3_status "$s3/e2e-bucket/dir/big")" == 404 ]] || fail "S3 get after delete"

# A multipart upload of two parts makes one object; a byte range of it; an
# aborted upload is gone.
start_upload() {
  [[ "$(s3_status -X POST "$s3/e2e-bucket/mp?uploads")" == 200 ]] || fail "S3 create multipart upload"
  upload="$(sed -n 's/.*<UploadId>\([0-9a-f]*\)<\/UploadId>.*/\1/p' "$work/s3.out")"
}
start_upload
parts=""
for n in 1 2; do
  [[ "$(s3_status -D "$work/s3.headers" -T "$work/big" "$s3/e2e-bucket/mp?partNumber=$n&uploadId=$upload")" == 200 ]] \
    || fail "S3 upload part $n"
  etag="$(tr -d '\r"' <"$work/s3.headers" | sed -n 's/^[Ee][Tt]ag: //p')"
  parts+="<Part><PartNumber>$n</PartNumber><ETag>$etag</ETag></Part>"
done
[[ "$(s3_status -X POST --data-binary "<CompleteMultipartUpload>$parts</CompleteMultipartUpload>" \
  "$s3/e2e-bucket/mp?uploadId=$upload")" == 200 ]] || fail "S3 complete multipart upload"
cat "$work/big" "$work/big" >"$work/twice"
[[ "$(s3_status "$s3/e2e-bucket/mp")" == 200 ]] || fail "S3 get of a multipart object"
cmp "$work/twice" "$work/s3.out" || fail "the multipart object came back different"
[[ "$(s3_status -r 100-199 "$s3/e2e-bucket/mp")" == 206 ]] || fail "S3 byte range"
cmp <(head -c 200 "$work/twice" | tail -c 100) "$work/s3.out" || fail "the byte range came back different"
[[ "$(s3_status -X DELETE "$s3/e2e-bucket/mp")" == 204 ]] || fail "S3 delete of a multipart object"
start_upload
[[ "$(s3_status -T "$work/big" "$s3/e2e-bucket/mp?partNumber=1&uploadId=$upload")" == 200 ]] || fail "S3 upload part"
[[ "$(s3_status -X DELETE "$s3/e2e-bucket/mp?uploadId=$upload")" == 204 ]] || fail "S3 abort multipart upload"
[[ "$(s3_status "$s3/e2e-bucket/mp")" == 404 ]] || fail "an aborted upload left an object"
log "the S3 gateway stores, returns, lists and deletes, in one piece and in parts"

# A published bucket (ADR-074): the list of objects goes to the nodes, sealed,
# and its pointer to the chain. A wallet pays the fee and the deposit.
(umask 077 && head -c 32 /dev/urandom >"$work/wallet.key")
wallet_account="$("$tenantctl" account --wallet "$work/wallet.key" 2>/dev/null)"
[[ "$wallet_account" =~ ^[0-9a-f]{64}$ ]] || fail "no wallet account"
SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$wallet_account:storage-tenant" >"$work/fund.log" 2>&1 || fail "funding the tenant: $(cat "$work/fund.log")"

bucket() {
  # bucket <command> <index> [flags...]
  local command="$1" index="$2"
  shift 2
  "$tenantctl" object "$command" --index "$index" --root "$work/root.seed" --key "$work/storage.key" \
    --chain "$chain" --wallet "$work/wallet.key" "$@"
}

register_cleanup "\"\${compose[@]}\" start control-plane >/dev/null 2>&1 || true"
"${compose[@]}" stop control-plane >/dev/null || fail "stopping the control plane"
output="$(bucket publish "$work/index.json" --bucket e2e-published --nodes "$node_list")" || fail "publish"
grep -q "sequence 1, 3 objects" <<<"$output" || fail "publish: $output"
output="$(bucket pull "$work/recovered.json" --bucket e2e-published --nodes "$node_list")" || fail "pull"
grep -q "sequence 1, 3 objects" <<<"$output" || fail "pull: $output"
"$tenantctl" object get --index "$work/recovered.json" --key "$work/storage.key" --chain "$chain" \
  --root "$work/root.seed" --name big --out "$work/recovered.out" || fail "get through the recovered index"
cmp "$work/big" "$work/recovered.out" || fail "the recovered object is different"
output="$("$tenantctl" object buckets --root "$work/root.seed" --key "$work/storage.key" --chain "$chain" \
  --wallet "$work/wallet.key" --nodes "$node_list")" || fail "buckets"
grep -q '"e2e-published"' <<<"$output" || fail "buckets: $output"
# A second publication from the recovered index moves the sequence on, and the
# first index is then behind.
output="$(bucket publish "$work/recovered.json" --bucket e2e-published --nodes "$node_list")" || fail "publish again"
grep -q "sequence 2" <<<"$output" || fail "publish again: $output"
if output="$(bucket publish "$work/index.json" --bucket e2e-published --nodes "$node_list" 2>&1)"; then
  fail "a stale index published over a newer one"
fi
grep -q "published from elsewhere since" <<<"$output" || fail "the stale publication was refused for another reason: $output"
bucket pull "$work/index.json" --bucket e2e-published --nodes "$node_list" >/dev/null || fail "pull after publish"
# `repair --all`: node 1 loses what it holds, the list included. One pass copies
# every object back and publishes the list again.
while IFS= read -r blob; do rm "$blob"; done < <(blob_files 1)
output="$(bucket repair "$work/index.json" --all --bucket e2e-published --nodes "$node_list")" || fail "repair --all: $output"
grep -q "3 object(s) checked: 3 repaired, 0 waiting, 0 not repaired" <<<"$output" || fail "repair --all: $output"
grep -q "published \"e2e-published\" again: sequence 3" <<<"$output" || fail "repair --all did not publish again: $output"
output="$(bucket repair "$work/index.json" --all --bucket e2e-published --nodes "$node_list")" || fail "repair --all again: $output"
grep -q "3 object(s) checked: 0 repaired" <<<"$output" || fail "repair --all again: $output"
# Removing the record also removes the manifests, so that rm can leave the
# nodes empty below.
"$tenantctl" object unpublish --index "$work/index.json" --root "$work/root.seed" --key "$work/storage.key" \
  --chain "$chain" --wallet "$work/wallet.key" || fail "unpublish"
"${compose[@]}" start control-plane >/dev/null || fail "restarting the control plane"
wait_service_healthy control-plane 60 || fail "control-plane did not become healthy again"
log "a bucket was published, recovered without its index and unpublished"

# `repair --all --every`: left running. A node that is stopped and back within
# the grace costs no copy; a copy a node says it lost is restored at the next
# pass, without waiting.
restart_node_1() {
  ( cd "$work/node-1" || exit 1
    eval "$(agent_client_tls_env)"
    eval "$(agent_server_tls_env)"
    exec "$E2E_BIN_DIR/agent-cli" start >>"$work/node-1/start.log" 2>&1
  ) &
  echo $! >"$work/node-1/agent.pid"
  register_cleanup "kill $! >/dev/null 2>&1 || true; wait $! 2>/dev/null || true"
}
passes() {
  # passes <n> -- the loop has finished at least <n> passes.
  (($(grep -c 'object(s) checked' "$work/loop.log" || true) >= $1))
}
pass_is() {
  # pass_is <n> <what it says>
  wait_until 200 5 "pass $1 of repair --every" passes "$1" || fail "no pass $1: $(cat "$work/loop.log")"
  [[ "$(grep 'object(s) checked' "$work/loop.log" | sed -n "$1p")" == "$2" ]] \
    || fail "pass $1: $(cat "$work/loop.log")"
}
written() {
  # written <node> -- when each of its blobs was written.
  blob_files "$1" | sort | xargs -r stat -c '%n %y'
}
before="$(written 1)"
node_1="$(cat "$work/node-1/agent.pid")"
stopped() { ! kill -0 "$1" 2>/dev/null; }
kill "$node_1"
wait_until 30 1 "node 1 to stop" stopped "$node_1" || fail "node 1 did not stop"
"$tenantctl" object repair --all --every 1m --index "$work/index.json" --root "$work/root.seed" \
  --key "$work/storage.key" --chain "$chain" --nodes "$node_list" >"$work/loop.log" 2>&1 &
loop_pid=$!
register_cleanup "kill $loop_pid >/dev/null 2>&1 || true; wait $loop_pid 2>/dev/null || true"
pass_is 1 "3 object(s) checked: 0 repaired, 3 waiting, 0 not repaired"
restart_node_1
pass_is 2 "3 object(s) checked: 0 repaired, 0 waiting, 0 not repaired"
[[ "$(written 1)" == "$before" ]] || fail "a node back within the grace was written to again"
while IFS= read -r blob; do rm "$blob"; done < <(blob_files 1)
pass_is 3 "3 object(s) checked: 3 repaired, 0 waiting, 0 not repaired"
kill "$loop_pid"
wait "$loop_pid" || fail "repair --every did not stop cleanly: $(cat "$work/loop.log")"
log "repair left running waited for a node that came back, and restored a lost copy"

# A node that moved (ADR-068 Amendment 3). The tenant finds the nodes by what
# they published, then node 1 is started on another port and `repair`, still
# given the old address, follows it: the node has its copy, so nothing is sent.
listed() {
  # listed <account@host:port>... -- `object nodes` prints each of them.
  local out
  out="$("$tenantctl" object nodes --key "$work/storage.key" --chain "$chain" "${follow[@]}" 2>"$work/nodes.log")" \
    || return 1
  local node
  for node in "$@"; do grep -qx "$node" <<<"$out" || return 1; done
}
wait_until 80 5 "the three storage records" listed "${nodes[@]}" \
  || fail "the nodes were not found: $(cat "$work/nodes.log" "$work/mailbox.log" | tail -n 20)"
log "the three nodes are found by their records"

kill "$(cat "$work/node-1/agent.pid")"
wait_until 30 1 "node 1 to stop" stopped "$(cat "$work/node-1/agent.pid")" || fail "node 1 did not stop"
sed -i 's/127\.0\.0\.1:50181$/127.0.0.1:50187/' "$work/node-1/config.yaml"
[[ "$(grep -c '127\.0\.0\.1:50187$' "$work/node-1/config.yaml")" == 2 ]] || fail "node 1 was not moved"
restart_node_1
moved="${accounts[0]}@127.0.0.1:50187"
wait_until 80 5 "node 1's new record" listed "$moved" \
  || fail "node 1's new address was not published: $(tail -n 20 "$work/node-1/start.log")"
before="$(written 1) $(written 2) $(written 3)"
output="$(object repair --name big --nodes "$node_list" "${follow[@]}" 2>&1)" || fail "repair after a move: $output"
grep -q "^moved.*${nodes[0]} -> $moved$" <<<"$output" || fail "repair did not follow node 1: $output"
grep -q '"big": 3 good copies' <<<"$output" || fail "repair after a move: $output"
output="$(object repair --all --nodes "$node_list" "${follow[@]}" 2>&1)" || fail "repair --all after a move: $output"
grep -q "3 object(s) checked: 0 repaired, 0 waiting, 0 not repaired" <<<"$output" || fail "repair --all after a move: $output"
[[ "$(grep -c "^moved.*-> $moved$" <<<"$output")" == 2 ]] || fail "repair --all did not follow node 1: $output"
[[ "$(written 1) $(written 2) $(written 3)" == "$before" ]] || fail "something was copied after a move"
object audit --name big --allow-private-addresses >"$work/audit.log" 2>&1 || fail "audit at the new address: $(cat "$work/audit.log")"
grep -q "^ok.*$moved$" "$work/audit.log" || fail "node 1 is not audited at its new address: $(cat "$work/audit.log")"
log "a node started on another port was found, and nothing was copied"

kill "$(cat "$work/node-1/agent.pid")"
round_trip big
output="$(object put --nodes "$node_list" --name while-down --file "$work/small")" || fail "put with a node down"
grep -q "2/3 copies" <<<"$output" || fail "put with a node down: $output"
log "reads and writes continue with one node stopped"

if "$tenantctl" object get --index "$work/index.json" --key "$work/other.key" --chain "$chain" \
  --root "$work/root.seed" --name big --out "$work/unlisted.out" >/dev/null 2>&1; then
  fail "a key no operator listed was served"
fi
[[ ! -e "$work/unlisted.out" ]] || fail "a refused get left a file"

# The two running nodes must be left empty. Node 1 is stopped: its copies stay
# on its disk, unreadable once the index has dropped their keys.
for name in empty small big while-down; do
  object rm --name "$name" || log "rm $name reported a holder it could not reach"
done
[[ -z "$(blob_files 2)$(blob_files 3)" ]] || fail "blobs remain after rm"
log "PASS"
