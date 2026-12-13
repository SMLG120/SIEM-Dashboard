#!/usr/bin/env bash
# Downloads (or refreshes) MaxMind GeoLite2 City for the geo map.
#
#   MAXMIND_ACCOUNT_ID=... MAXMIND_LICENSE_KEY=... infrastructure/geoip/fetch-geolite2.sh
#
# Both values may instead be in the repository's .env. They are never printed or put on a command
# line. The archive's SHA-256 is checked before anything is replaced, and the database is swapped in
# atomically, so threat-intelligence-service picks it up within a minute without a restart.
#
# GeoLite2 licence (EULA): show the attribution (the console does), and keep the data current:
# MaxMind updates it twice a week and requires outdated copies to be replaced within 30 days.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="${SIEM_GEOIP_DIR:-$ROOT/infrastructure/geoip/data}"
EDITION="GeoLite2-City"

if [ -z "${MAXMIND_ACCOUNT_ID:-}" ] || [ -z "${MAXMIND_LICENSE_KEY:-}" ]; then
  if [ -f "$ROOT/.env" ]; then
    # Read only these two keys; don't source the whole file.
    MAXMIND_ACCOUNT_ID="${MAXMIND_ACCOUNT_ID:-$(sed -n 's/^MAXMIND_ACCOUNT_ID=//p' "$ROOT/.env" | tail -1)}"
    MAXMIND_LICENSE_KEY="${MAXMIND_LICENSE_KEY:-$(sed -n 's/^MAXMIND_LICENSE_KEY=//p' "$ROOT/.env" | tail -1)}"
  fi
fi
if [ -z "${MAXMIND_ACCOUNT_ID:-}" ] || [ -z "${MAXMIND_LICENSE_KEY:-}" ]; then
  echo "MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY are not set (environment or .env)." >&2
  echo "Create a free account at https://www.maxmind.com/en/geolite2/signup and a licence key under" >&2
  echo "'Manage License Keys'. Without the database the geo map shows locations as unknown." >&2
  exit 2
fi

mkdir -p "$DEST"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
URL="https://download.maxmind.com/geoip/databases/${EDITION}/download"

# Credentials go through a config file on a private temp dir, not argv (visible in `ps`).
umask 077
printf 'user = "%s:%s"\n' "$MAXMIND_ACCOUNT_ID" "$MAXMIND_LICENSE_KEY" > "$WORK/curl.cfg"
fetch() { curl --fail --silent --show-error --location --config "$WORK/curl.cfg" -o "$2" "${URL}?suffix=$1"; }

echo ">>> Downloading ${EDITION}"
fetch "tar.gz" "$WORK/db.tar.gz"
fetch "tar.gz.sha256" "$WORK/db.tar.gz.sha256"

expected="$(awk '{print $1}' "$WORK/db.tar.gz.sha256")"
if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum "$WORK/db.tar.gz" | awk '{print $1}')"
else actual="$(shasum -a 256 "$WORK/db.tar.gz" | awk '{print $1}')"; fi
if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
  echo "Checksum mismatch: refusing to install the download." >&2
  exit 1
fi

tar -xzf "$WORK/db.tar.gz" -C "$WORK"
mmdb="$(find "$WORK" -name "${EDITION}.mmdb" -type f | head -1)"
if [ -z "$mmdb" ]; then
  echo "The archive has no ${EDITION}.mmdb." >&2
  exit 1
fi
umask 022
cp "$mmdb" "$DEST/.${EDITION}.mmdb.partial"
chmod 644 "$DEST/.${EDITION}.mmdb.partial"
mv -f "$DEST/.${EDITION}.mmdb.partial" "$DEST/${EDITION}.mmdb"
echo ">>> Installed $DEST/${EDITION}.mmdb ($(du -h "$DEST/${EDITION}.mmdb" | awk '{print $1}')); the service reloads it within a minute."
