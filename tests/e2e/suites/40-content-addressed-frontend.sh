#!/usr/bin/env bash
# Suite 40: ADR-037 (content-addressed dashboard frontend distribution,
# issue #35) end to end against the real Compose stack -- the self-hosted
# kubo node actually pinning and serving a release's bytes, the signed
# manifest actually being verifiable, GET /.well-known/openinfra-frontend
# actually serving it, and the dashboard's CORS/origin-allowlist actually
# rejecting a disallowed Origin and honoring one the just-published
# release trusts -- proving ADR-037 §11(a)/(b)/(d) are live, not
# aspirational.
#
# Not run in CI today (like 00/10/20 -- see tests/e2e/AGENTS.md): needs
# the full Compose stack (postgres, control-plane, ipfs) up via `make
# dev-up` first, same precondition every non-migrations suite already
# has. §11(c) (read-only rendering from a third-party public mirror
# gateway, e.g. dweb.link) and §11(e) (a real browser's CSP <meta>
# enforcement) are deliberately out of this suite's scope -- (c) needs
# real internet egress to a gateway this project does not operate, and
# (e) needs a real browser engine, neither of which this shell-based
# harness can exercise; both are named here as the concrete remaining gap
# against ADR-037 §11's full list, not silently skipped.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres control-plane ipfs

control_plane_http="${CONTROL_PLANE_HTTP_ADDR:-127.0.0.1:$(e2e_port CONTROL_PLANE_HTTP_PORT 8080)}"
work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""

# --- 1) a real, minimal release tree, pinned via the real kubo node -----
# Deliberately not control-plane/internal/dashboard/assets itself (this
# suite must not depend on that directory's exact current contents, only
# on the mechanism): a fixed two-file tree this suite fully controls.
release_tree="$work_dir/release"
mkdir -p "$release_tree"
# The page carries its own CSP (ADR-037 §5: a <meta> tag, since a gateway
# cannot set headers). §11(e) checks it in a real browser below.
cat >"$release_tree/index.html" <<'HTML'
<!doctype html>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; connect-src 'self'">
<html>e2e-40 release</html>
HTML
expected_index="$(cat "$release_tree/index.html")"
printf '{"api_origin":"","allowed_login_origins":["https://e2e-40-allowed.example.org"]}' >"$release_tree/config.json"

# ipfs add needs the tree *inside* the ipfs container -- docker cp it in,
# run the exact reproducibility-load-bearing flags ADR-037 §2 step 2
# fixes, read the CID back out.
container_tree="/tmp/e2e-40-release-$run_id"
docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml" \
  cp "$release_tree" "ipfs:$container_tree"
cid="$(docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml" \
  exec -T ipfs ipfs add -Q -r --cid-version=1 --raw-leaves "$container_tree" | tr -d '\r')"
[[ "$cid" =~ ^bafy ]] || fail "ipfs add did not return a CIDv1 (got: $cid)"
log "pinned release tree as $cid"

# The self-hosted gateway must actually serve it, byte for byte -- ADR-037
# §1's "content-addressing is native" claim, checked against the real
# node, not asserted.
gateway_port="${IPFS_GATEWAY_PORT:-$((8081 + ${OPENINFRA_PORT_OFFSET:-0}))}"
served="$(curl -fsS "http://127.0.0.1:${gateway_port}/ipfs/${cid}/index.html")"
[[ "$served" == "$expected_index" ]] || fail "kubo gateway did not serve the pinned tree's exact bytes"
log "self-hosted gateway served the pinned CID's exact bytes"

# --- 1b) §11(c): a second, independent gateway serves the same CID -----------
# A second kubo node (started here, not in Compose) pins the same tree. Content
# addressing makes the CID identical, so the same bytes must come back from it.
node_b="e2e-40-ipfs-b-$run_id"
gateway_b_port="${IPFS_GATEWAY_PORT_B:-8082}"
register_cleanup "docker rm -f '$node_b' >/dev/null 2>&1 || true"
docker run -d --name "$node_b" -p "127.0.0.1:${gateway_b_port}:8080" \
  ipfs/kubo:v0.35.0@sha256:6b59935acc23eed3181a0d4684e51e0d59597f028d593cdfe1cd1ed694d53fa6 >/dev/null \
  || fail "could not start the second kubo node"
# `ipfs id` works offline, so it proves nothing about the daemon. Ready means the
# gateway answers (the empty identity CID needs no content) and the container is up.
ready=0
for _ in $(seq 1 40); do
  if [[ "$(docker inspect -f '{{.State.Running}}' "$node_b" 2>/dev/null)" == true ]] \
    && curl -fsS -m 3 -o /dev/null "http://127.0.0.1:${gateway_b_port}/ipfs/bafkqaaa"; then
    ready=1; break
  fi
  sleep 3
done
if (( ready != 1 )); then
  docker logs "$node_b" 2>&1 | tail -40 >&2 || true
  fail "the second kubo node never became ready"
fi
docker cp "$release_tree" "$node_b:$container_tree" || fail "could not copy the tree into the second node"
cid_b="$(docker exec "$node_b" ipfs add -Q -r --cid-version=1 --raw-leaves "$container_tree" | tr -d '\r')"
[[ "$cid_b" == "$cid" ]] || fail "the second node computed CID $cid_b for the same tree, want $cid"
served_b="$(curl -fsS "http://127.0.0.1:${gateway_b_port}/ipfs/${cid}/index.html")"
[[ "$served_b" == "$expected_index" ]] || fail "the second gateway did not serve the same bytes for $cid"
log "second gateway serves the same CID and bytes ($cid)"

# --- 1c) §11(e): a real browser on the release page enforces its CSP -------
csp_dir="$repo_root/tests/e2e/lib/csp-check"
# Pinned by digest; the image-pinning test reads this literal.
csp_image='mcr.microsoft.com/playwright:v1.63.0-jammy@sha256:167d0506cfbe3c294fb214b2d11737326eeee028aa611fa1ba538e5057675847'
docker run --rm --network host --ipc=host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$csp_dir:/pkg:ro" "$csp_image" \
  sh -c 'cp -r /pkg /tmp/check && cd /tmp/check && npm install --ignore-scripts --no-audit --no-fund playwright-core@1.63.0 >/tmp/npm.log 2>&1 || { cat /tmp/npm.log; exit 3; }; exec node check.mjs "$1"' _ \
  "http://127.0.0.1:${gateway_port}/ipfs/${cid}/index.html" \
  || fail "the browser CSP check failed (ADR-037 §11(e))"

# --- 1d) §10: the dashboard shell loads offline from its service-worker cache --
# The real dashboard (served by the Control Plane, not a release tree): load it
# once so the worker installs and takes control, cut the network, reload.
offline_dir="$repo_root/tests/e2e/lib/offline-check"
# The cache name lives in the dashboard's sw.js; the check reads it from there,
# so a version bump in the worker cannot leave the check looking for the old one.
sw_file="$repo_root/control-plane/internal/dashboard/assets/sw.js"
cache_name=$(sed -n "s/^const CACHE_NAME = '\([^']*\)';.*/\1/p" "$sw_file" | head -1)
[[ -n "$cache_name" ]] || fail "sw.js has no CACHE_NAME constant for the offline check (ADR-037 §10)"
docker run --rm --network host --ipc=host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$offline_dir:/pkg:ro" "$csp_image" \
  sh -c 'cp -r /pkg /tmp/check && cd /tmp/check && npm install --ignore-scripts --no-audit --no-fund playwright-core@1.63.0 >/tmp/npm.log 2>&1 || { cat /tmp/npm.log; exit 3; }; exec node check.mjs "$1" "$2"' _ \
  "http://${control_plane_http}/dashboard/" "$cache_name" \
  || fail "the dashboard did not load offline from its service-worker cache (ADR-037 §10)"
log "§10: the dashboard shell loads offline from its service-worker cache"

# --- 2) build, sign, and publish a real manifest for that CID -----------
key_path="$work_dir/release-key"
(cd "$repo_root/control-plane" && go run ./cmd/frontendrelease keygen -out "$key_path") \
  || fail "keygen failed"

# `manifest` (not `build`): this suite already has a real CID from the
# ipfs container above, computed inside it (§1) -- `build`'s own CID
# computation step shells out to a *local* `ipfs` binary, which cannot
# reach the Compose ipfs container's daemon from here. `manifest` hashes
# -dir exactly as `build` does and takes the already-known CID directly.
unsigned_manifest="$work_dir/unsigned.json"
(cd "$repo_root/control-plane" && go run ./cmd/frontendrelease manifest \
  -dir "$release_tree" -cid "$cid" \
  -allowed-origins 'https://e2e-40-allowed.example.org' \
  -out "$unsigned_manifest") \
  || fail "manifest failed"

signed_manifest="$work_dir/signed.json"
(cd "$repo_root/control-plane" && go run ./cmd/frontendrelease sign -key "$key_path" -manifest "$unsigned_manifest" -out "$signed_manifest") \
  || fail "sign failed"
(cd "$repo_root/control-plane" && go run ./cmd/frontendrelease verify -pubkey "$key_path.pub.hex" -manifest "$signed_manifest") \
  || fail "the signed manifest does not verify against its own freshly generated key"
log "built and signed a real manifest for $cid"

database_url="postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:${POSTGRES_PORT:-$((5432 + ${OPENINFRA_PORT_OFFSET:-0}))}/${POSTGRES_DB}?sslmode=disable"
release_id="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['release_id'])" "$signed_manifest")"
register_cleanup "psql_exec \"DELETE FROM frontend_releases WHERE release_id='$release_id';\" >/dev/null 2>&1 || true"
DATABASE_URL="$database_url" bash -c \
  "cd '$repo_root/control-plane' && go run ./cmd/frontendrelease publish -pubkey '$key_path.pub.hex' -manifest '$signed_manifest'" \
  || fail "publish failed"
log "published release $release_id"

compose_fe() {
  docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml" "$@"
}
# Restore the Compose gateway at cleanup, whatever happened before.
compose_fe_restore_ipfs() {
  docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml" start ipfs >/dev/null 2>&1 || true
}
# Recreate only the Control Plane with the given FRONTEND_RELEASE_PUBLIC_KEY
# (empty = no trust root). Compose takes the shell's value over .env.
recreate_control_plane() {
  FRONTEND_RELEASE_PUBLIC_KEY="$1" compose_fe up -d --no-deps control-plane >/dev/null || return 1
  wait_service_healthy control-plane 120
}

# --- 3a) before any trusted key: /.well-known/openinfra-frontend fails closed
# The Compose default leaves FRONTEND_RELEASE_PUBLIC_KEY empty, so the Control
# Plane has no release trust root and must refuse to serve a release (503), not
# serve whatever Postgres holds. This proof is kept as its own step.
closed_status="$(curl -s -o "$work_dir/wellknown-closed.json" -w '%{http_code}' "http://${control_plane_http}/.well-known/openinfra-frontend")"
[[ "$closed_status" == "503" ]] || fail ".well-known without a trusted key = HTTP $closed_status, want 503 (fail closed)"
grep -q "no trusted release-signing public key" "$work_dir/wellknown-closed.json" || fail "the 503 does not name the missing trust root"
log ".well-known fails closed (503) while no release-signing key is configured"

# --- 3b) restart the Control Plane with the suite's own public key ----------
# Restored at the end, and on failure, by the cleanup below.
register_cleanup "FRONTEND_RELEASE_PUBLIC_KEY= docker compose --env-file '$repo_root/.env' -f '$repo_root/deployments/docker-compose.yml' up -d --no-deps control-plane >/dev/null 2>&1 || true"
trusted_key_hex="$(tr -d '[:space:]' < "$key_path.pub.hex")"
[[ "$trusted_key_hex" =~ ^[0-9a-f]{64}$ ]] || fail "the generated public key is not 32 hex bytes"
recreate_control_plane "$trusted_key_hex" || fail "control-plane did not come back healthy with the suite's release key"
log "control-plane restarted with the suite's release-signing key"

# --- 3) GET /.well-known/openinfra-frontend serves it, verbatim ---------
wellknown_body="$(curl -fsS "http://${control_plane_http}/.well-known/openinfra-frontend")"
served_cid="$(python3 -c "import json,sys; print(json.load(sys.stdin)['cid'])" <<<"$wellknown_body")"
[[ "$served_cid" == "$cid" ]] || fail ".well-known served cid=$served_cid, want the just-published $cid"
log ".well-known/openinfra-frontend serves the just-published release's signed manifest"

# --- 4) CORS: the just-published release's allowed_login_origins is live,
# and a disallowed origin is rejected -- ADR-037 §4/§7's actual
# phishing-resistance control, exercised against the live server, not a
# unit test double.
allowed_status="$(curl -s -o /dev/null -w '%{http_code}' \
  -H 'Origin: https://e2e-40-allowed.example.org' "http://${control_plane_http}/api/v1/me")"
[[ "$allowed_status" == "401" ]] || fail "an allowlisted origin's credentialed request = HTTP $allowed_status, want 401 (unauthenticated, but past the CORS gate -- 403 would mean CORS itself refused it)"
log "the just-published release's allowed_login_origins is live: allowed origin reached the real handler"

disallowed_status="$(curl -s -o /dev/null -w '%{http_code}' \
  -H 'Origin: https://evil-gateway.example' "http://${control_plane_http}/api/v1/me")"
[[ "$disallowed_status" == "403" ]] || fail "a disallowed origin's credentialed request = HTTP $disallowed_status, want 403"
log "a disallowed origin was rejected by the CORS allowlist before reaching the handler"

# --- 5) takedown (ADR-037 §7): revoking the release stops serving and trusting it
DATABASE_URL="$database_url" bash -c \
  "cd '$repo_root/control-plane' && go run ./cmd/frontendrelease revoke -release-id '$release_id' -reason 'e2e-40 takedown'" \
  || fail "revoke failed"
after_status="$(curl -s -o "$work_dir/wellknown-revoked.json" -w '%{http_code}' "http://${control_plane_http}/.well-known/openinfra-frontend")"
if [[ "$after_status" == "200" ]]; then
  after_cid="$(python3 -c "import json,sys; print(json.load(sys.stdin)['cid'])" < "$work_dir/wellknown-revoked.json")"
  [[ "$after_cid" != "$cid" ]] || fail "a revoked release is still served by .well-known"
elif [[ "$after_status" != "404" ]]; then
  fail ".well-known after the takedown = HTTP $after_status, want 404 (nothing left) or another release"
fi
# The dashboard caches the trusted origins for originAllowlistTTL (10 s,
# control-plane/internal/dashboard/cors.go), so the cutoff takes effect within
# that window, not in the same instant as the revoke. Poll for at most 15 s.
revoked_origin_status=""
revoke_deadline=$(( $(date +%s) + 15 ))
while (( $(date +%s) < revoke_deadline )); do
  revoked_origin_status="$(curl -s -o /dev/null -w '%{http_code}' \
    -H 'Origin: https://e2e-40-allowed.example.org' "http://${control_plane_http}/api/v1/me")"
  [[ "$revoked_origin_status" == "403" ]] && break
  sleep 2
done
[[ "$revoked_origin_status" == "403" ]] || fail "after the takedown the revoked release's origin = HTTP $revoked_origin_status after 15 s, want 403 (no longer trusted)"
log "takedown: the revoked release is no longer served, and its login origin stopped being trusted within the 10 s cache window"

# --- 6) §11(c): the first gateway stops; the second still serves the content --
register_cleanup "compose_fe_restore_ipfs"
compose_fe stop ipfs >/dev/null || fail "could not stop the first (Compose) gateway"
if curl -fsS -m 5 "http://127.0.0.1:${gateway_port}/ipfs/${cid}/index.html" >/dev/null 2>&1; then
  fail "the first gateway still answered after it was stopped"
fi
served_after_stop="$(curl -fsS -m 10 "http://127.0.0.1:${gateway_b_port}/ipfs/${cid}/index.html")" \
  || fail "the second gateway did not serve $cid after the first stopped"
[[ "$served_after_stop" == "$expected_index" ]] || fail "the second gateway's bytes changed after the first stopped"
log "with the first gateway stopped, the second still serves $cid byte for byte"

# --- not covered here, stated rather than skipped ---------------------------
# Stale-cache behaviour (ADR-037 §10: an old cached release after a revoke or a
# supersede) is not driven: the worker keeps serving its cached shell until the
# browser's own update cycle runs, which this suite does not wait for.
log "ADR-037 §11(a)/(b)/(c)/(d)/(e), §10 offline shell and the takedown passed against the real stack"
