#!/usr/bin/env bash
# Pipeline throughput (V3 Phase 3): produce N synthetic events straight onto siem.events and time how long
# each consumer group takes to drain them (lag back to 0). LOCAL stacks only.
# Usage: SIEM_COMPOSE="docker compose -p <project>" infrastructure/load/drain.sh [N]
# Events are DNS_QUERY / INFO from 10.x addresses, category LOAD_PIPELINE: no rule or indicator should fire.
set -euo pipefail
S="$(mktemp -d)"; trap 'rm -rf "$S"' EXIT
read -r -a COMPOSE <<< "${SIEM_COMPOSE:-docker compose}"
V3C() { "${COMPOSE[@]}" "$@"; }
N=${1:-50000}
python3 - "$N" > $S/events.txt <<'PY'
import json, uuid, datetime, random, sys
now = datetime.datetime.now(datetime.timezone.utc)
for i in range(int(sys.argv[1])):
    eid = str(uuid.uuid4())
    ev = {"id": eid, "timestamp": (now - datetime.timedelta(seconds=i)).isoformat().replace("+00:00", "Z"),
          "eventType": "DNS_QUERY", "severity": "INFO", "category": "LOAD_PIPELINE",
          "sourceIp": f"10.{random.randrange(256)}.{random.randrange(256)}.{random.randrange(1,255)}",
          "sourceHost": f"host{random.randrange(200)}", "userName": f"user{random.randrange(500)}",
          "message": "Synthetic pipeline event", "schemaVersion": 2, "attributes": {}}
    print(f"__TypeId__:com.enterprise.siem.common.model.SecurityEvent\t{eid}\t{json.dumps(ev, separators=(',', ':'))}")
PY
K=$(V3C ps -q kafka); docker cp $S/events.txt $K:/tmp/events.txt >/dev/null
lag() { docker exec $K /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:9092 --describe --all-groups 2>/dev/null \
  | awk '$2=="siem.events" {l[$1]+=$6} END {for (g in l) printf "%s=%d ", g, l[g]}'; }
t0=$(python3 -c 'import time;print(time.time())')
now() { python3 -c "import time;print(round(time.time()-$t0,1))"; }
docker exec -i $K /opt/kafka/bin/kafka-console-producer.sh --bootstrap-server localhost:9092 --topic siem.events \
  --property parse.key=true --property parse.headers=true --property key.separator=$'\t' --property headers.delimiter=$'\t' \
  --producer-property linger.ms=20 --producer-property batch.size=262144 < $S/events.txt
echo "produced $N in $(now)s"
d_search=""; d_det=""; d_ti=""
val() { grep -o "$1=[0-9]*" <<<"$2" | cut -d= -f2 || true; }
for i in $(seq 1 400); do
  l=$(lag); t=$(now); echo "t=${t}s $l"
  [[ -z "$d_search" && "$(val search-service-events "$l")" == 0 ]] && d_search=$t
  [[ -z "$d_det" && "$(val detection-service "$l")" == 0 ]] && d_det=$t
  [[ -z "$d_ti" && "$(val threat-intelligence-service "$l")" == 0 ]] && d_ti=$t
  [[ -n "$d_search" && -n "$d_det" && -n "$d_ti" ]] && break
  sleep 2
done
for p in "search-service-events $d_search" "detection-service $d_det" "threat-intelligence-service $d_ti"; do
  set -- $p; echo "DRAINED $1 $2s => $(python3 -c "print(round($N/$2))") events/s"; done
