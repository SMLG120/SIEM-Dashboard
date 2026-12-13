#!/usr/bin/env bash
# Validates the Prometheus config and rules, and runs the alert-rule unit tests, with the same
# Prometheus version Compose runs. Used locally and in CI.
set -euo pipefail
cd "$(dirname "$0")"
IMAGE=prom/prometheus:v2.53.1
run() { docker run --rm -v "$PWD:/etc/prometheus:ro" -w /etc/prometheus --entrypoint promtool "$IMAGE" "$@"; }
run check config prometheus.yml
run test rules rules/tests/*.test.yml
# Alertmanager: render the template with sample values and validate it with amtool (same version as Compose).
AM_IMAGE=prom/alertmanager:v0.27.0
for to in "" "soc@example.test"; do
  docker run --rm -e SIEM_ALERT_EMAIL_TO="$to" -e SIEM_SMTP_SMARTHOST=smtp.example.test:587 -e SIEM_SMTP_USERNAME=user \
    -e SIEM_SMTP_PASSWORD=secret -v "$PWD/../alertmanager:/etc/alertmanager:ro" --entrypoint /bin/sh "$AM_IMAGE" -c \
    'sed "s|exec /bin/alertmanager.*|amtool check-config /tmp/alertmanager/alertmanager.yml|" /etc/alertmanager/render.sh > /tmp/r.sh && sh /tmp/r.sh'
done
