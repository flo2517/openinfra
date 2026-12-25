#!/usr/bin/env bash
# Shell test for probe_from_public_registry in lib/common.sh (no Docker, no network).
# A fake docker refuses the pulls of the registries named in $refusing.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Only the function under test is loaded: common.sh itself needs a stack.
eval "$(sed -n '/^probe_from_public_registry()/,/^}/p' "$here/common.sh")"

unset E2E_AGENT_DOCKER_HOST
on_host="" refusing=""
docker() {
  local engine=""
  if [[ "$1" == -H ]]; then engine="$2"; shift 2; fi
  [[ "$engine" == "${E2E_AGENT_DOCKER_HOST:-}" ]] || { echo "asked another engine than the Agent's" >&2; return 9; }
  case "$1" in
    image) [[ -n "$on_host" && "$3" == "$on_host"/* ]] ;;
    pull)
      echo "$3" >>"$work/pulls"
      local registry
      for registry in $refusing; do
        [[ "$3" != "$registry"/* ]] || { echo "toomanyrequests: Data limit exceeded"; return 1; }
      done ;;
    *) echo "unexpected docker call: $*" >&2; return 9 ;;
  esac
}

digest="sha256:5cec3fc171c87218698e85a52af7087de727372aae264a787b8112901a5b0092"
failures=0
check() { # check <name> <expected-rc> <expected registry, or empty> <expected number of pulls>
  local name="$1" want_rc="$2" want="$3" want_pulls="$4" rc pulls image
  printf 'executor:\n  isolation_probe_image: another-image\n' >"$work/config.yaml"
  : >"$work/pulls"
  probe_from_public_registry "$work/config.yaml" 2>"$work/err"; rc=$?
  pulls="$(wc -l <"$work/pulls")"
  image="$(sed -n 's/^  isolation_probe_image: //p' "$work/config.yaml")"
  if [[ "$rc" != "$want_rc" || "$pulls" != "$want_pulls" ]] || { [[ -n "$want" ]] && [[ "$image" != "$want"/*@"$digest" ]]; }; then
    echo "FAIL $name: rc=$rc pulls=$pulls image=$image"; cat "$work/err"; failures=$((failures + 1))
  else
    echo "ok   $name"
  fi
}

check "the first registry serves it" 0 public.ecr.aws 1
refusing="public.ecr.aws"
check "the first registry's limit is reached" 0 mirror.gcr.io 2
refusing="public.ecr.aws mirror.gcr.io"
check "two limits are reached" 0 docker.io 3
refusing="public.ecr.aws mirror.gcr.io docker.io"
check "no registry gives it" 1 "" 3
on_host="mirror.gcr.io"
check "an image already on the host is not pulled" 0 mirror.gcr.io 0
# Suite 99: the Agent's engine holds the image under one name and reaches no registry.
on_host="docker.io"
E2E_AGENT_DOCKER_HOST="unix:///machine/docker.sock"
check "an Agent with its own engine uses the name that engine holds" 0 docker.io 0

exit "$((failures > 0))"
