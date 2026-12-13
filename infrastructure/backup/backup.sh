#!/usr/bin/env bash
# PostgreSQL backup (V3 Phase 4): every application database (siem, and keycloak in production) plus
# roles, as pg_dump custom-format files with checksums. PostgreSQL is the system of record: alerts,
# incidents, the audit chain, events and (in production) Keycloak users all live there. Kafka and
# OpenSearch are not backed up; see docs/operations.md "Backups" for why and what that means.
#
# Usage (from the repository root, on the host running the stack):
#   SIEM_COMPOSE="docker compose -f docker-compose.yml -f docker-compose.prod.yml" infrastructure/backup/backup.sh
# Settings:
#   SIEM_BACKUP_DIR        where backups go (default ./backups; keep it OFF the Docker volume)
#   SIEM_BACKUP_KEEP_DAYS  delete this script's own backups older than this (default 14)
#
# Each run writes <dir>/siem-pg-<UTC time>/ atomically (a .partial directory renamed at the end), so a
# directory without .partial is always a complete backup. The files contain password hashes: the
# directory is created private (umask 077).
set -euo pipefail
umask 077
read -r -a COMPOSE <<< "${SIEM_COMPOSE:-docker compose}"
if command -v sha256sum >/dev/null; then SHA256=(sha256sum); else SHA256=(shasum -a 256); fi
ROOT="${SIEM_BACKUP_DIR:-./backups}"
KEEP_DAYS="${SIEM_BACKUP_KEEP_DAYS:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="$ROOT/siem-pg-$STAMP"
TMP="$DEST.partial"
[[ "$KEEP_DAYS" =~ ^[0-9]+$ ]] || { echo "SIEM_BACKUP_KEEP_DAYS must be a number" >&2; exit 2; }

pg() { "${COMPOSE[@]}" exec -T postgres sh -c "$1"; }
started=$(date +%s)
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' ERR

DBS="$(pg 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> '"'"'postgres'"'"' ORDER BY 1"')"
pg 'pg_dumpall -U "$POSTGRES_USER" --globals-only' > "$TMP/globals.sql"
for db in $DBS; do
  [[ "$db" =~ ^[A-Za-z0-9_]+$ ]] || { echo "unexpected database name: $db" >&2; exit 1; }
  pg "pg_dump -U \"\$POSTGRES_USER\" -d $db --format=custom --compress=6" > "$TMP/$db.dump"
  # pg_restore --list fails on a truncated or corrupt archive: catch that now, not on restore day.
  pg "pg_restore --list > /dev/null" < "$TMP/$db.dump"
done
{
  echo "created_utc=$STAMP"
  echo "server_version=$(pg 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SHOW server_version"')"
  echo "databases=$(echo $DBS)"
} > "$TMP/MANIFEST"
(cd "$TMP" && "${SHA256[@]}" globals.sql ./*.dump MANIFEST > SHA256SUMS)
mv "$TMP" "$DEST"
trap - ERR

# Retention: only this script's own, complete backups, and never the one just written.
find "$ROOT" -maxdepth 1 -type d -name 'siem-pg-*Z' -mtime +"$KEEP_DAYS" ! -path "$DEST" -print -exec rm -rf {} + | sed 's/^/expired: /'
find "$ROOT" -maxdepth 1 -type d -name 'siem-pg-*.partial' -mtime +1 -exec rm -rf {} +

echo "backup: $DEST ($(du -sh "$DEST" | cut -f1), $(( $(date +%s) - started )) s, databases: $(echo $DBS))"
