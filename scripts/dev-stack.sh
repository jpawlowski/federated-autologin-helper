#!/usr/bin/env bash
# Brings up everything an end-to-end run needs, and runs FALH on the host.
#
# The server does not run in the container here, and that is deliberate. In the container
# it reaches Keycloak as keycloak:8080 while the browser reaches it as localhost:8180 —
# and the issuer in a token can only be one of the two. Whichever is chosen, the other side
# rejects it. Running FALH on the host removes the disagreement instead of papering over it
# with host aliases that behave differently on each operating system.
#
# Used by `make dev-keycloak` and by the end-to-end harness, so the two cannot drift.
set -euo pipefail

cd "$(dirname "$0")/.."

COMPOSE=(docker compose -f deploy/docker-compose.yml)
SERVICES=(keycloak demo-classic demo-multistep demo-defensive)

case "${1:-run}" in
  up)
    "${COMPOSE[@]}" --profile keycloak up -d "${SERVICES[@]}"
    printf 'waiting for Keycloak'
    for _ in $(seq 1 90); do
      if curl -fsS http://localhost:8180/realms/falh/.well-known/openid-configuration >/dev/null 2>&1; then
        echo ' ready'
        exit 0
      fi
      printf '.'
      sleep 2
    done
    echo
    echo "Keycloak did not come up. Try: docker compose -f deploy/docker-compose.yml logs keycloak" >&2
    exit 1
    ;;
  down)
    "${COMPOSE[@]}" --profile keycloak down -v
    ;;
  run)
    "$0" up
    exec "$(dirname "$0")/dev-server.sh"
    ;;
  *)
    echo "usage: $0 [up|down|run]" >&2
    exit 2
    ;;
esac
