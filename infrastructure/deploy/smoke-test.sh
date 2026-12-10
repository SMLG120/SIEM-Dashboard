#!/usr/bin/env bash
# End-to-end smoke test of a deployed SIEM, through its public HTTPS URL only.
#
# Usage:
#   infrastructure/deploy/script-client.sh <ip> enable        # password grant is off in production
#   SIEM_DEMO_PASSWORD=... [SIEM_PUBLIC_DEMO_PASSWORD=...] infrastructure/deploy/smoke-test.sh https://siem.<ip-dashed>.sslip.io
#   infrastructure/deploy/script-client.sh <ip> disable
#
# Checks the edge (HTTPS, headers, hidden admin endpoints), authentication and RBAC, then ingests ONE
# synthetic, clearly labelled event (TEST-NET source address, user "smoke-test") and follows it through
# PostgreSQL, Kafka, detection, the alert and incident services, OpenSearch and the audit log.
# Exits non-zero if any check fails. Set CURL_CA_BUNDLE to test a deployment that uses a private CA.
set -uo pipefail
BASE="${1:?usage: smoke-test.sh <https-base-url>}"; BASE="${BASE%/}"
PASS="${SIEM_DEMO_PASSWORD:?SIEM_DEMO_PASSWORD (analyst/manager password) is required}"
VIEWER_PASS="${SIEM_PUBLIC_DEMO_PASSWORD:-}"
REALM="$BASE/auth/realms/enterprise-siem"
failures=0

pass() { printf '  PASS  %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
expect() { if [[ "$3" == "$2" ]]; then pass "$1 ($3)"; else fail "$1 (expected $2, got $3)"; fi; }
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$@"; }
token() {
  curl -s --max-time 20 "$REALM/protocol/openid-connect/token" -d client_id=siem-demo -d grant_type=password \
    --data-urlencode "username=$1" --data-urlencode "password=$2" | jq -r '.access_token // empty'
}
api() { local t="$1"; shift; curl -s --max-time 20 -H "Authorization: Bearer $t" "$@"; }
# Polls a jq predicate against a GET until it holds or the timeout passes.
wait_for() { # <description> <seconds> <token> <path> <jq predicate>
  local deadline=$((SECONDS + $2))
  while (( SECONDS < deadline )); do
    if api "$3" "$BASE$4" | jq -e "$5" >/dev/null 2>&1; then pass "$1 (after ~$(( $2 - (deadline - SECONDS) ))s)"; return 0; fi
    sleep 3
  done
  fail "$1 (not seen within $2s)"; return 1
}

echo "Edge"
expect "dashboard over HTTPS" 200 "$(status "$BASE/")"
# SMOKE_HTTP_URL overrides the plain-HTTP address when port 80 is remapped (local rehearsals).
expect "HTTP redirects to HTTPS" 308 "$(status "${SMOKE_HTTP_URL:-http://${BASE#https://}}/")"
hdrs="$(curl -sI --max-time 20 "$BASE/")"
grep -qi '^strict-transport-security:' <<<"$hdrs" && pass "HSTS header" || fail "HSTS header missing"
grep -qi '^server:' <<<"$hdrs" && fail "Server header is exposed" || pass "Server header removed"
expect "API rejects anonymous calls" 401 "$(status "$BASE/api/alerts")"
expect "Keycloak admin console hidden" 404 "$(status "$BASE/auth/admin/")"
expect "Keycloak master realm hidden" 404 "$(status "$BASE/auth/realms/master/.well-known/openid-configuration")"
issuer="$(curl -s --max-time 20 "$REALM/.well-known/openid-configuration" | jq -r '.issuer // empty')"
expect "OIDC issuer is the public URL" "$REALM" "$issuer"

echo "Authentication and RBAC"
AN="$(token sam.analyst "$PASS")"; MG="$(token sam.manager "$PASS")"
[[ -n "$AN" ]] && pass "analyst signs in through Keycloak" || fail "analyst sign-in (is the siem-demo client enabled?)"
[[ -n "$MG" ]] && pass "manager signs in through Keycloak" || fail "manager sign-in"
[[ -n "$AN" && -n "$MG" ]] || { echo "Cannot continue without tokens."; exit 1; }
expect "analyst reads alerts" 200 "$(status -H "Authorization: Bearer $AN" "$BASE/api/alerts")"
expect "analyst denied the audit log" 403 "$(status -H "Authorization: Bearer $AN" "$BASE/api/audit/events")"
if [[ -n "$VIEWER_PASS" ]]; then
  VW="$(token demo "$VIEWER_PASS")"
  [[ -n "$VW" ]] && pass "public demo viewer signs in" || fail "public demo viewer sign-in"
  expect "viewer cannot ingest events" 403 "$(status -X POST -H "Authorization: Bearer $VW" -H 'Content-Type: application/json' -d '{"eventType":"X","severity":"LOW"}' "$BASE/api/events")"
fi

echo "Pipeline (one synthetic event)"
run="smoke-$(date -u +%Y%m%dT%H%M%S)-$RANDOM"
ip="192.0.2.$(( RANDOM % 250 + 1 ))"   # TEST-NET-1: never a real host
body="$(jq -nc --arg ip "$ip" --arg run "$run" '{eventType:"MALWARE_DETECTED", severity:"CRITICAL", category:"SMOKE_TEST",
  sourceIp:$ip, sourceHost:"smoke-test-host", userName:"smoke-test", message:("Synthetic smoke-test event " + $run)}')"
created="$(api "$AN" -X POST -H 'Content-Type: application/json' -d "$body" "$BASE/api/events")"
event_id="$(jq -r '.id // empty' <<<"$created")"
[[ -n "$event_id" ]] && pass "event ingested ($event_id, source $ip)" || { fail "ingest: $created"; exit 1; }
expect "event persisted in PostgreSQL" 200 "$(status -H "Authorization: Bearer $AN" "$BASE/api/events/$event_id")"
wait_for "Kafka -> detection -> alert service (SIEM-1001)" 120 "$AN" "/api/alerts/search?sourceIp=$ip" \
  '.items | map(select(.ruleId == "SIEM-1001")) | length > 0'
alert_id="$(api "$AN" "$BASE/api/alerts/search?sourceIp=$ip" | jq -r '[.items[] | select(.ruleId=="SIEM-1001")][0].id // empty')"
if [[ -n "$alert_id" ]]; then
  api "$AN" "$BASE/api/alerts/$alert_id" | jq -e --arg e "$event_id" '.evidence.eventIds | index($e)' >/dev/null \
    && pass "alert carries the event as evidence" || fail "alert evidence does not reference the event"
  wait_for "incident correlated for the source" 90 "$AN" "/api/incidents?limit=200" \
    "map(select(tostring | contains(\"$alert_id\"))) | length > 0"
  expect "analyst acknowledges the alert" 200 "$(status -X POST -H "Authorization: Bearer $AN" "$BASE/api/alerts/$alert_id/acknowledge")"
  wait_for "audit log records the acknowledgement" 60 "$MG" "/api/audit/events?resourceType=ALERT&resourceId=$alert_id" \
    'map(select(.actor == "sam.analyst")) | length > 0'
fi
wait_for "event indexed in OpenSearch" 90 "$AN" "/api/search/events?q=%22$run%22" 'length > 0'

echo
if (( failures == 0 )); then echo "All checks passed for $BASE"; else echo "$failures check(s) failed for $BASE"; fi
exit $(( failures > 0 ))
