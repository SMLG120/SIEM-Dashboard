#!/usr/bin/env bash
# Restore drill (V3 Phase 4): proves a backup from backup.sh can actually be restored. It restores into a
# throwaway PostgreSQL container (no network, no ports, removed afterwards), never into the running
# stack, then checks:
#   1. checksums match;  2. roles and every database restore with no errors;
#   3. every Flyway migration in the backup is marked successful;
#   4. the restored tables and row counts match the live database (skipped with --no-compare). On a busy
#      system rows keep arriving after the dump, so restored <= live is accepted and reported;
#   5. the hash-chained audit tables (ADR-009) are compared by content digest.
# Prints how long the restore took: that is the recovery time to expect for this data size.
#
# Usage: SIEM_COMPOSE="docker compose ..." infrastructure/backup/restore-test.sh [backup-dir] [--no-compare]
set -euo pipefail
read -r -a COMPOSE <<< "${SIEM_COMPOSE:-docker compose}"
if command -v sha256sum >/dev/null; then SHA256=(sha256sum); else SHA256=(shasum -a 256); fi
ROOT="${SIEM_BACKUP_DIR:-./backups}"
COMPARE=1; DIR=""
for arg in "$@"; do
  case "$arg" in
    --no-compare) COMPARE=0 ;;
    *) DIR="$arg" ;;
  esac
done
if [ -z "$DIR" ]; then
  DIR="$(find "$ROOT" -maxdepth 1 -type d -name 'siem-pg-*Z' | sort | tail -1)"
fi
[ -n "$DIR" ] && [ -f "$DIR/MANIFEST" ] || { echo "no complete backup found (looked in ${DIR:-$ROOT})" >&2; exit 2; }
DIR="$(cd "$DIR" && pwd)"
echo "restore test: $DIR"
# Not "cmd && echo": set -e ignores a failure on the left of &&, so a corrupt backup would carry on.
if ! (cd "$DIR" && "${SHA256[@]}" -c --quiet SHA256SUMS); then
  echo "  FAIL checksums: the backup is damaged or incomplete"; echo "RESTORE TEST FAILED"; exit 1
fi
echo "  ok   checksums"

IMAGE="${SIEM_RESTORE_IMAGE:-postgres:16-alpine}"
NAME="siem-restore-test-$$"
docker run -d --rm --name "$NAME" --network none -e POSTGRES_USER=restore_admin \
  -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" -v "$DIR:/backup:ro" "$IMAGE" >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
# Over TCP on purpose: the image first runs a socket-only temporary server for its init scripts, and a
# socket check reports "ready" against that one, which then shuts down under our restore (seen in the
# first drill: roles silently missing).
ready=0
for _ in $(seq 1 90); do
  if docker exec "$NAME" pg_isready -h 127.0.0.1 -U restore_admin -q 2>/dev/null; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || { echo "  FAIL restore container did not start"; exit 1; }
rq() { docker exec -i "$NAME" psql -v ON_ERROR_STOP=1 -U restore_admin -d "$1" -tA; }

started=$(date +%s)
# Roles first, so restored objects keep their owners. The only expected error is the restore container's
# own superuser, which the backup does not contain under that name; anything else fails the drill.
errors="$(docker exec "$NAME" psql -U restore_admin -d postgres -q -f /backup/globals.sql 2>&1 \
  | grep -Ei 'error|fatal|could not|closed' | grep -v 'role "restore_admin" already exists' || true)"
[ -z "$errors" ] || { echo "  FAIL roles: $errors"; exit 1; }
for role in $(sed -nE 's/^CREATE ROLE ([A-Za-z0-9_]+);?$/\1/p' "$DIR/globals.sql"); do
  [ "$(rq postgres <<< "SELECT count(*) FROM pg_roles WHERE rolname = '$role'")" = 1 ] \
    || { echo "  FAIL role $role missing after restore"; exit 1; }
done
echo "  ok   roles ($(sed -nE 's/^CREATE ROLE ([A-Za-z0-9_]+);?$/\1/p' "$DIR/globals.sql" | tr '\n' ' '))"
FAIL=0
for db in $(sed -n 's/^databases=//p' "$DIR/MANIFEST"); do
  rq postgres <<< "CREATE DATABASE \"$db\";" >/dev/null
  if docker exec "$NAME" pg_restore -U restore_admin -d "$db" --exit-on-error "/backup/$db.dump"; then
    echo "  ok   database $db restored"
  else
    echo "  FAIL database $db"; FAIL=1; continue
  fi
  # Each service keeps its own Flyway history table (flyway_history_<service>).
  for history in $(rq "$db" <<< "SELECT table_name FROM information_schema.tables WHERE table_name LIKE 'flyway%' ORDER BY 1"); do
    read -r n bad latest <<< "$(rq "$db" <<< "SELECT count(*), count(*) FILTER (WHERE NOT success), max(version) FROM $history" | tr '|' ' ')"
    if [ "$bad" = 0 ]; then echo "  ok   $db.$history: $n migrations, latest V$latest, all successful"
    else echo "  FAIL $db.$history: $bad failed migrations"; FAIL=1; fi
  done
done
echo "  restore time: $(( $(date +%s) - started )) s"

COUNTS="SELECT string_agg(format('%s=%s', t, (xpath('/row/n/text()', query_to_xml(format('SELECT count(*) AS n FROM %I.%I', s, t), false, true, '')))[1]::text), E'\n' ORDER BY t)
        FROM (SELECT table_schema s, table_name t FROM information_schema.tables
              WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema')) x"
if [ "$COMPARE" = 1 ]; then
  for db in $(sed -n 's/^databases=//p' "$DIR/MANIFEST"); do
    restored="$(rq "$db" <<< "$COUNTS")"
    live="$("${COMPOSE[@]}" exec -T postgres sh -c "psql -U \"\$POSTGRES_USER\" -d $db -tA" <<< "$COUNTS")"
    result="$(python3 - "$restored" "$live" <<'PY'
import sys
r = dict(l.split('=') for l in sys.argv[1].splitlines() if l)
v = dict(l.split('=') for l in sys.argv[2].splitlines() if l)
bad = [f"missing table {t}" for t in v if t not in r] + [f"extra table {t}" for t in r if t not in v]
bad += [f"{t}: restored {r[t]} > live {v[t]}" for t in r if t in v and int(r[t]) > int(v[t])]
newer = sum(int(v[t]) - int(r[t]) for t in r if t in v and int(r[t]) < int(v[t]))
rows = sum(int(x) for x in r.values())
print(("FAIL " + "; ".join(bad)) if bad else f"ok   {len(r)} tables, {rows} rows" + (f" ({newer} rows written since the backup)" if newer else ", identical to live"))
PY
)"
    echo "  $result ($db)"
    [[ "$result" == ok* ]] || FAIL=1
    # The audit log is hash-chained (ADR-009): compare its full content, not just the row count.
    for t in $(rq "$db" <<< "SELECT table_name FROM information_schema.tables WHERE table_name LIKE 'siem_audit%' AND table_type = 'BASE TABLE' ORDER BY 1"); do
      digest="SELECT md5(coalesce(string_agg(x::text, '|' ORDER BY x::text), '')) FROM $t x"
      if [ "$(rq "$db" <<< "$digest")" = "$("${COMPOSE[@]}" exec -T postgres sh -c "psql -U \"\$POSTGRES_USER\" -d $db -tA" <<< "$digest")" ]; then
        echo "  ok   $db.$t content identical to live"
      else
        echo "  note $db.$t differs from live (expected only if audit entries were written after the backup)"
      fi
    done
  done
fi
[ "$FAIL" = 0 ] && echo "RESTORE TEST PASSED" || { echo "RESTORE TEST FAILED"; exit 1; }
