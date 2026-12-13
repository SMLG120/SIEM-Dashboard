#!/bin/sh
# Renders alertmanager.yml from the template and starts Alertmanager. Without SIEM_ALERT_EMAIL_TO,
# alerts are still grouped and visible in Alertmanager, but sent nowhere (receiver "none").
set -eu
mkdir -p /tmp/alertmanager
OUT=/tmp/alertmanager/alertmanager.yml
for v in "${SIEM_ALERT_EMAIL_TO:-}" "${SIEM_ALERT_EMAIL_FROM:-}" "${SIEM_SMTP_SMARTHOST:-}" "${SIEM_SMTP_USERNAME:-}"; do
  case "$v" in *"'"*|*"|"*) echo "render.sh: SIEM_ALERT_*/SIEM_SMTP_* values must not contain ' or |" >&2; exit 1 ;; esac
done
if [ -z "${SIEM_ALERT_EMAIL_TO:-}" ]; then
  echo "render.sh: SIEM_ALERT_EMAIL_TO is not set; alert e-mail is OFF" >&2
  receiver=none
else
  : "${SIEM_SMTP_SMARTHOST:?SIEM_SMTP_SMARTHOST (host:port) is required when SIEM_ALERT_EMAIL_TO is set}"
  receiver=email
fi
umask 077
printf '%s' "${SIEM_SMTP_PASSWORD:-}" > /tmp/alertmanager/smtp_password
sed -e "s|__RECEIVER__|$receiver|g" \
    -e "s|__TO__|${SIEM_ALERT_EMAIL_TO:-}|" \
    -e "s|__FROM__|${SIEM_ALERT_EMAIL_FROM:-siem-alerts@localhost}|" \
    -e "s|__SMARTHOST__|${SIEM_SMTP_SMARTHOST:-}|" \
    -e "s|__USERNAME__|${SIEM_SMTP_USERNAME:-}|" \
    -e "s|__REQUIRE_TLS__|${SIEM_SMTP_REQUIRE_TLS:-true}|" \
    /etc/alertmanager/alertmanager.yml.template > "$OUT"
# No username: drop the auth lines (a mail relay without authentication, e.g. a local catcher).
[ -n "${SIEM_SMTP_USERNAME:-}" ] || sed -i '/# EMAIL AUTH$/d' "$OUT"
# Delivery off: no e-mail receiver at all (Alertmanager rejects one without an address).
[ "$receiver" = email ] || sed -i '/# EMAIL\( AUTH\)\{0,1\}$/d' "$OUT"
exec /bin/alertmanager --config.file="$OUT" --storage.path=/alertmanager "$@"
