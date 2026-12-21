#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
flag=OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED
unset "$flag"

check_value() {
  docker compose --env-file .env.example -f deployments/docker-compose.yml config --format json |
    python3 -c '
import json, sys
flag, expected = sys.argv[1:]
services = json.load(sys.stdin)["services"]
values = {name: service["environment"][flag] for name, service in services.items()
          if flag in service.get("environment", {})}
if values != {"control-plane": expected}:
    raise SystemExit(f"expected only control-plane to receive {flag}={expected}, got {values}")
' "$flag" "$1"
}

check_value false
for value in true false; do
  export "$flag=$value"
  check_value "$value"
done
