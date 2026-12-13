#!/usr/bin/env bash
# Validates the Prometheus config and rules, and runs the alert-rule unit tests, with the same
# Prometheus version Compose runs. Used locally and in CI.
set -euo pipefail
cd "$(dirname "$0")"
IMAGE=prom/prometheus:v2.53.1
run() { docker run --rm -v "$PWD:/etc/prometheus:ro" -w /etc/prometheus --entrypoint promtool "$IMAGE" "$@"; }
run check config prometheus.yml
run test rules rules/tests/*.test.yml
