#!/usr/bin/env bash
# Load tests for a LOCAL Compose stack (V3 Phase 3). Never point this at production: `seed` inserts
# hundreds of thousands of fake rows.
#
#   scripts/load-test.sh seed                         # synthetic volume (infrastructure/load/seed-volume.sql)
#   scripts/load-test.sh run dashboard [RATE] [DURATION]
#   scripts/load-test.sh run paging [ITERATIONS]
#
# Environment: SIEM_COMPOSE (default "docker compose"; e.g. "docker compose -p siem-v3-verify" for an
# isolated stack), SIEM_KEYCLOAK_PORT (default 18088), LOAD_USER (default sam.analyst). The demo password
# is read from .env and never printed. Results: target/load/<timestamp>-<scenario>.{txt,json}.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
read -r -a COMPOSE <<< "${SIEM_COMPOSE:-docker compose}"
PROJECT="$("${COMPOSE[@]}" config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"

case "${1:-}" in
  seed)
    { echo "SET siem.load_seed = 'yes';"; cat infrastructure/load/seed-volume.sql; } \
      | "${COMPOSE[@]}" exec -T postgres sh -c 'psql -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
    ;;
  run)
    SCENARIO="${2:-dashboard}"
    PASSWORD="$(grep -E '^SIEM_DEMO_PASSWORD=' .env | cut -d= -f2-)"
    TOKEN="$(curl -sf "http://localhost:${SIEM_KEYCLOAK_PORT:-18088}/realms/enterprise-siem/protocol/openid-connect/token" \
      -d client_id=siem-demo -d grant_type=password -d "username=${LOAD_USER:-sam.analyst}" \
      --data-urlencode "password=${PASSWORD}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
    OUT="target/load/$(date +%Y%m%d-%H%M%S)-${SCENARIO}"
    mkdir -p "$(dirname "$OUT")" "$OUT.d"
    docker run --rm --network "${PROJECT}_default" -u "$(id -u):$(id -g)" \
      -v "$ROOT/infrastructure/load:/scripts:ro" -v "$ROOT/$OUT.d:/results" \
      -e TOKEN="$TOKEN" -e SCENARIO="$SCENARIO" -e RATE="${3:-5}" -e DURATION="${4:-60s}" -e ITERATIONS="${3:-20}" \
      grafana/k6:0.57.0 run --quiet /scripts/dashboard.js | tee "$OUT.txt"
    mv "$OUT.d/summary.json" "$OUT.json" && rmdir "$OUT.d"
    ;;
  *) sed -n '2,13p' "$0"; exit 1 ;;
esac
