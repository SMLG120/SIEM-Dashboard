#!/usr/bin/env bash
# Measures what the OTel prototype costs, on a LOCAL stack only. Run once without and once with the overlay:
#   SIEM_COMPOSE="docker compose -p <project> [-f docker-compose.yml -f infrastructure/otel/docker-compose.otel.yml]" \
#     infrastructure/otel/measure.sh <label>
# Per Spring service: JVM start time (Spring's "Started ... in N s"), memory after a 2-minute idle settle,
# memory and CPU-seconds used during a fixed load (scripts/load-test.sh dashboard 20/s for 120 s),
# whose latency table is printed too. Output also lands in target/otel/<label>.txt.
set -euo pipefail
LABEL="${1:?label}"
read -r -a COMPOSE <<< "${SIEM_COMPOSE:-docker compose}"
SERVICES="api-gateway auth-service ingestion-service detection-service alert-service incident-service threat-intelligence-service audit-service search-service"
mkdir -p target/otel; OUT="target/otel/$LABEL.txt"; : > "$OUT"
log() { echo "$*" | tee -a "$OUT"; }
cpu_usec() { "${COMPOSE[@]}" exec -T "$1" sh -c 'grep ^usage_usec /sys/fs/cgroup/cpu.stat' | awk '{print $2}'; }
mem_mib() { docker stats --no-stream --format '{{.MemUsage}}' "$("${COMPOSE[@]}" ps -q "$1")" | awk '{v=$1; if (v ~ /GiB/) {sub("GiB","",v); v*=1024} else sub("MiB","",v); printf "%.0f", v}'; }

log "== $LABEL  $(date -u +%FT%TZ)"
# Supporting services the overlay adds (collector, trace store) must run too, or spans are created
# and then fail to export: the first OTel run measured exactly that and was discarded.
EXTRA="$("${COMPOSE[@]}" config --services | grep -xE 'otel-collector|jaeger' | tr '\n' ' ' || true)"
[ -z "$EXTRA" ] || "${COMPOSE[@]}" up -d $EXTRA >/dev/null 2>&1
"${COMPOSE[@]}" up -d --force-recreate $SERVICES >/dev/null 2>&1
for _ in $(seq 1 90); do
  unhealthy=$("${COMPOSE[@]}" ps $SERVICES --format '{{.Health}}' | grep -cv '^healthy$' || true)
  [ "$unhealthy" = 0 ] && break; sleep 5
done
[ "$unhealthy" = 0 ] || { log "not all services became healthy"; "${COMPOSE[@]}" ps $SERVICES | tee -a "$OUT"; exit 1; }
sleep 120
declare_cpu=""
log "service | start s | idle MiB | load MiB | load CPU s | OOM-killed"
for s in $SERVICES; do eval "cpu0_${s//-/_}=$(cpu_usec "$s")"; done
for s in $SERVICES; do eval "idle_${s//-/_}=$(mem_mib "$s")"; done
LOADLOG="$(scripts/load-test.sh run dashboard 20 120s 2>&1 | tail -7)"
for s in $SERVICES; do
  v=${s//-/_}
  start=$("${COMPOSE[@]}" logs "$s" 2>&1 | grep -oE 'Started [A-Za-z]+ in [0-9.]+ seconds' | tail -1 | grep -oE '[0-9.]+ seconds' | cut -d' ' -f1)
  cpu1=$(cpu_usec "$s"); eval "cpu0=\$cpu0_$v"; eval "idle=\$idle_$v"
  oom=$(docker inspect -f '{{.State.OOMKilled}} restarts={{.RestartCount}}' "$("${COMPOSE[@]}" ps -q "$s")")
  log "$s | ${start:-?} | $idle | $(mem_mib "$s") | $(awk -v a="$cpu0" -v b="$cpu1" 'BEGIN{printf "%.1f", (b-a)/1e6}') | $oom"
done
for s in $EXTRA; do log "$s | - | - | $(mem_mib "$s") | - | -"; done
log ""; log "$LOADLOG"
