#!/usr/bin/env python3
"""Generates the V3 Grafana dashboards (Phase 4) into dashboards/. Run after editing; commit both.

Kept as code so every panel uses the same datasource, units and layout, and so a query lives in one
place. Grafana loads the JSON files through provisioning (provisioning/dashboards/dashboards.yml).
"""
import json
import pathlib

DS = {"type": "prometheus", "uid": "Prometheus"}
OUT = pathlib.Path(__file__).parent / "dashboards"
API = 'application="api-gateway",uri!~"/actuator.*"'
NOT_ACTUATOR = 'uri!~"/actuator.*"'


class Board:
    def __init__(self, uid, title, description):
        self.uid, self.title, self.description = uid, title, description
        self.panels, self.x, self.y, self.row_h = [], 0, 0, 0

    def row(self, title):
        if self.x:
            self.x, self.y = 0, self.y + self.row_h
        self.panels.append({"type": "row", "title": title, "collapsed": False, "panels": [],
                            "gridPos": {"h": 1, "w": 24, "x": 0, "y": self.y}, "id": len(self.panels) + 1})
        self.y += 1
        self.row_h = 0

    def add(self, panel, w, h):
        if self.x + w > 24:
            self.x, self.y = 0, self.y + self.row_h
            self.row_h = 0
        panel["gridPos"] = {"h": h, "w": w, "x": self.x, "y": self.y}
        panel["id"] = len(self.panels) + 1
        panel.setdefault("datasource", DS)
        self.panels.append(panel)
        self.x += w
        self.row_h = max(self.row_h, h)

    def timeseries(self, title, targets, unit, w=12, h=8, description="", thresholds=None, stack=False):
        defaults = {"unit": unit, "color": {"mode": "palette-classic"},
                    "custom": {"lineWidth": 2, "fillOpacity": 10, "showPoints": "never",
                               "stacking": {"mode": "normal" if stack else "none"}}}
        if thresholds:
            defaults["thresholds"] = {"mode": "absolute", "steps": [{"color": "green", "value": None}] +
                                      [{"color": c, "value": v} for v, c in thresholds]}
            defaults["custom"]["thresholdsStyle"] = {"mode": "line"}
        self.add({"type": "timeseries", "title": title, "description": description,
                  "fieldConfig": {"defaults": defaults, "overrides": []},
                  "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                              "tooltip": {"mode": "multi", "sort": "desc"}},
                  "targets": targets_of(targets)}, w, h)

    def stat(self, title, expr, unit, w=6, h=5, description="", steps=None, decimals=None):
        defaults = {"unit": unit, "color": {"mode": "thresholds"},
                    "thresholds": {"mode": "absolute", "steps": steps or [{"color": "green", "value": None}]}}
        if decimals is not None:
            defaults["decimals"] = decimals
        self.add({"type": "stat", "title": title, "description": description,
                  "fieldConfig": {"defaults": defaults, "overrides": []},
                  "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "background",
                              "graphMode": "none", "textMode": "value"},
                  "targets": targets_of([(expr, "")])}, w, h)

    def alerts(self, title, w=24, h=8):
        """Prometheus's own ALERTS series: works without Alertmanager or Grafana-managed alerting."""
        self.add({"type": "table", "title": title,
                  "description": "Rules in infrastructure/prometheus/rules. Empty = nothing firing or pending.",
                  "fieldConfig": {"defaults": {}, "overrides": []},
                  "options": {"showHeader": True, "sortBy": [{"displayName": "severity"}]},
                  "transformations": [{"id": "labelsToFields", "options": {}},
                                      {"id": "organize", "options": {"excludeByName": {"Time": True, "Value": True, "__name__": True}}}],
                  "targets": [{"expr": 'ALERTS{alertstate=~"firing|pending"}', "format": "table", "instant": True,
                               "refId": "A", "datasource": DS}]}, w, h)

    def write(self):
        board = {"uid": self.uid, "title": self.title, "description": self.description,
                 "tags": ["siem", "v3"], "timezone": "browser", "schemaVersion": 39, "version": 1,
                 "refresh": "30s", "time": {"from": "now-6h", "to": "now"}, "editable": True,
                 "panels": self.panels, "templating": {"list": []}, "annotations": {"list": []},
                 "links": [{"title": "SIEM dashboards", "type": "dashboards", "tags": ["siem"], "asDropdown": True}]}
        (OUT / f"{self.uid}.json").write_text(json.dumps(board, indent=2) + "\n")


def targets_of(targets):
    return [{"expr": e, "legendFormat": l, "refId": chr(65 + i), "datasource": DS} for i, (e, l) in enumerate(targets)]


def pct_steps(target, warn):
    return [{"color": "red", "value": None}, {"color": "orange", "value": warn}, {"color": "green", "value": target}]


# --- SLOs ------------------------------------------------------------------------------------------
slo = Board("siem-slo", "SIEM · Service levels", "30-day SLOs from docs/v3/SLO.md and the alerts currently firing.")
slo.row("Objectives (30 days)")
slo.stat("API availability (target 99.5%)",
         f'1 - sum(increase(http_server_requests_seconds_count{{{API},status=~"5.."}}[30d])) / sum(increase(http_server_requests_seconds_count{{{API}}}[30d]))',
         "percentunit", w=8, decimals=3, steps=pct_steps(0.995, 0.99),
         description="Gateway requests that were not a 5xx. Health checks excluded.")
slo.stat("API latency ≤ 500 ms (target 95%)",
         f'sum(increase(http_server_requests_seconds_bucket{{{API},le="0.5"}}[30d])) / sum(increase(http_server_requests_seconds_count{{{API}}}[30d]))',
         "percentunit", w=8, decimals=2, steps=pct_steps(0.95, 0.9))
slo.stat("Alerts within 30 s of their event (target 99%)",
         'sum(increase(siem_detection_freshness_seconds_bucket{le="30.0"}[30d])) / sum(increase(siem_detection_freshness_seconds_count[30d]))',
         "percentunit", w=8, decimals=2, steps=pct_steps(0.99, 0.95),
         description="Event timestamp to alert publication, as an analyst experiences it.")
slo.row("Error budget burn (1 = spending exactly the 30-day budget)")
slo.timeseries("API availability burn rate", [("siem:api_error_ratio:rate1h / 0.005", "1 h"), ("siem:api_error_ratio:rate6h / 0.005", "6 h")],
               "none", w=8, thresholds=[(6, "orange"), (14.4, "red")],
               description="Pages at 14.4 (1 h), tickets at 6 (6 h): alerts.rules.yml")
slo.timeseries("API latency burn rate", [("siem:api_slow_ratio:rate1h / 0.05", "1 h")], "none", w=8, thresholds=[(6, "orange")])
slo.timeseries("Detection freshness burn rate", [("siem:detection_late_ratio:rate1h / 0.01", "1 h"), ("siem:detection_late_ratio:rate6h / 0.01", "6 h")],
               "none", w=8, thresholds=[(6, "red")])
slo.row("Alerts")
slo.alerts("Firing and pending alerts (Prometheus rules)")
slo.write()

# --- Pipeline -------------------------------------------------------------------------------------
pipe = Board("siem-pipeline", "SIEM · Event pipeline", "Ingestion → Kafka → detection, search, threat intel; outboxes and dead letters.")
pipe.row("Throughput")
pipe.timeseries("Events accepted by ingestion", [("sum(rate(siem_ingestion_events_accepted_total[5m]))", "accepted"),
                                                  ("sum(rate(siem_ingestion_events_duplicate_total[5m]))", "duplicates")], "ops", w=8)
pipe.timeseries("Detection", [("sum(rate(siem_detection_events_evaluated_total[5m]))", "events evaluated"),
                              ("sum(rate(siem_detection_alerts_generated_total[5m]))", "alerts raised")], "ops", w=8)
pipe.timeseries("Alerts by rule (1 h)", [("sum by (rule) (increase(siem_detection_rule_alerts_total[1h])) > 0", "{{rule}}")], "short", w=8)
pipe.row("Delay")
pipe.timeseries("Consumer lag by group", [("siem:consumer_lag:sum_by_group", "{{group}}")], "short", w=12,
                thresholds=[(5000, "red")], description="Records not yet processed. Alert: > 5000 for 10 m.")
pipe.timeseries("Detection latency (event → alert)",
                [(f"histogram_quantile({q}, sum by (le) (rate(siem_detection_freshness_seconds_bucket[15m])))", n)
                 for q, n in (("0.5", "p50"), ("0.95", "p95"), ("0.99", "p99"))],
                "s", w=12, thresholds=[(30, "red")],
                description="From buckets 0.25/0.5/1/2.5/5/10/30/60/300 s, so values are interpolated within a bucket. "
                            "Empty when no alert was raised in the window.")
pipe.row("Delivery")
pipe.timeseries("Outbox backlog", [("siem_outbox_pending", "{{application}}")], "short", w=8,
                description="Rows committed in PostgreSQL and waiting for Kafka.")
pipe.timeseries("Oldest outbox message", [("siem_outbox_oldest_pending_seconds", "{{application}}")], "s", w=8,
                thresholds=[(300, "red")])
pipe.timeseries("Dead-lettered records (per 15 m)", [("sum by (application, topic) (increase(siem_kafka_dead_lettered_total[15m]))", "{{application}} ← {{topic}}")],
                "short", w=8, description="Records sent to <topic>.DLT. Any is worth a look: docs/operations.md")
pipe.write()

# --- API ------------------------------------------------------------------------------------------
api = Board("siem-api", "SIEM · API", "HTTP traffic per service, health checks excluded.")
api.row("Gateway")
api.stat("Requests/s", f"sum(rate(http_server_requests_seconds_count{{{API}}}[5m]))", "reqps", w=6)
api.stat("5xx ratio (5 m)", "siem:api_error_ratio:rate5m", "percentunit", w=6, decimals=2,
         steps=[{"color": "green", "value": None}, {"color": "orange", "value": 0.005}, {"color": "red", "value": 0.05}])
api.stat("Within 500 ms (5 m)", "1 - siem:api_slow_ratio:rate5m", "percentunit", w=6, decimals=1, steps=pct_steps(0.95, 0.9))
api.stat("Rate-limited (429/s)", f'sum(rate(http_server_requests_seconds_count{{{API},status="429"}}[5m]))', "reqps", w=6)
api.row("Per service")
api.timeseries("Request rate", [(f"sum by (application) (rate(http_server_requests_seconds_count{{{NOT_ACTUATOR}}}[5m]))", "{{application}}")], "reqps")
api.timeseries("Error ratio (5xx)", [(f'sum by (application) (rate(http_server_requests_seconds_count{{{NOT_ACTUATOR},status=~"5.."}}[5m])) / sum by (application) (rate(http_server_requests_seconds_count{{{NOT_ACTUATOR}}}[5m]))', "{{application}}")],
              "percentunit")
api.timeseries("Latency p95 (from SLO buckets: resolution 50/100/250/500 ms, 1/2.5/5 s)",
               [(f"histogram_quantile(0.95, sum by (application, le) (rate(http_server_requests_seconds_bucket{{{NOT_ACTUATOR}}}[5m])))", "{{application}}")], "s")
api.timeseries("Slowest endpoints (mean, 5 m)",
               [(f"topk(8, sum by (application, uri) (rate(http_server_requests_seconds_sum{{{NOT_ACTUATOR}}}[5m])) / sum by (application, uri) (rate(http_server_requests_seconds_count{{{NOT_ACTUATOR}}}[5m])))", "{{application}} {{uri}}")], "s")
api.write()

# --- Data & runtime -------------------------------------------------------------------------------
data = Board("siem-data", "SIEM · Database, cache and JVM", "Connection pools, the alert-summary cache (ADR-016) and memory.")
data.row("PostgreSQL connection pools")
data.timeseries("Connections in use", [("hikaricp_connections_active", "{{application}} active"), ("hikaricp_connections_max", "{{application}} max")], "short", w=8)
data.timeseries("Requests waiting for a connection", [("hikaricp_connections_pending", "{{application}}")], "short", w=8, thresholds=[(1, "orange")])
data.timeseries("Connection acquire time (mean)", [("rate(hikaricp_connections_acquire_seconds_sum[5m]) / rate(hikaricp_connections_acquire_seconds_count[5m])", "{{application}}")], "s", w=8)
data.row("Alert-summary cache")
data.stat("Hit ratio (1 h)", 'sum(increase(siem_cache_requests_total{result=~"hit|stale"}[1h])) / sum(increase(siem_cache_requests_total[1h]))',
          "percentunit", w=6, decimals=1)
data.stat("Fallbacks (1 h)", 'sum(increase(siem_cache_requests_total{result="fallback"}[1h]))', "short", w=6,
          steps=[{"color": "green", "value": None}, {"color": "red", "value": 1}], description="Recomputation failed; stale value served.")
data.timeseries("Lookups by result", [("sum by (result) (rate(siem_cache_requests_total[5m]))", "{{result}}")], "ops", w=6, stack=True)
data.timeseries("Summary compute time (mean)", [("rate(siem_cache_compute_seconds_sum[5m]) / rate(siem_cache_compute_seconds_count[5m])", "compute")], "s", w=6)
data.row("JVM")
data.timeseries("Heap used / max", [('sum by (application) (jvm_memory_used_bytes{area="heap"}) / sum by (application) (jvm_memory_max_bytes{area="heap"} > 0)', "{{application}}")],
                "percentunit", thresholds=[(0.9, "red")])
data.timeseries("CPU", [("process_cpu_usage", "{{application}}")], "percentunit")
data.write()
print("wrote", [b.uid for b in (slo, pipe, api, data)])
