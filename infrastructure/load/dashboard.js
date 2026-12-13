// k6 load test for the SIEM's read paths (V3 Phase 3). Run through scripts/load-test.sh, which joins the
// Compose network and calls the services directly: going through the gateway would mostly measure its
// per-user rate limiter (20 req/s). Requests carry a real Keycloak JWT, so authentication is included.
//
// SCENARIO=dashboard  RATE refreshes/s of one dashboard tab (5 parallel GETs, as hooks.ts every 10 s;
//                     RATE 5 ≈ 50 open tabs) for DURATION.
// SCENARIO=paging     alert-search pages 0, 100, 1000 and 3000 (size 50), ITERATIONS times each in turn, two
//                     ways: by page number (OFFSET) and by cursor (keyset, F9). setup() fetches each depth's
//                     cursor once, outside the timed requests.
import http from 'k6/http';
import { check } from 'k6';

const token = __ENV.TOKEN;
const params = (endpoint) => ({ headers: { Authorization: `Bearer ${token}` }, tags: { endpoint } });
const scenario = __ENV.SCENARIO || 'dashboard';

const ALERT = 'http://alert-service:8084';
const INCIDENT = 'http://incident-service:8085';
const INGESTION = 'http://ingestion-service:8082';
const DETECTION = 'http://detection-service:8083';

const DASHBOARD = ['alerts', 'alerts_summary', 'events', 'detection_summary', 'incidents'];
const PAGES = [0, 100, 1000, 3000];

// A threshold per tag makes k6 report each endpoint separately; the limits are deliberately loose,
// the point is the numbers, not a pass/fail gate.
const thresholds = { http_req_failed: ['rate<0.01'] };
(scenario === 'dashboard' ? DASHBOARD : PAGES.map((p) => `search_page_${p}`))
  .concat(scenario === 'dashboard' ? [] : PAGES.map((p) => `cursor_page_${p}`))
  .forEach((e) => { thresholds[`http_req_duration{endpoint:${e}}`] = ['p(95)<60000']; });

export function setup() {
  if (scenario === 'dashboard') return {};
  const cursors = {};
  for (const page of PAGES.filter((p) => p > 0)) {
    const r = http.get(`${ALERT}/api/alerts/search?page=${page - 1}&size=50`, params('setup'));
    cursors[page] = r.json('nextCursor');
  }
  return { cursors };
}

export const options = {
  summaryTrendStats: ['avg', 'p(50)', 'p(95)', 'p(99)', 'max', 'count'],
  thresholds,
  scenarios: scenario === 'dashboard'
    ? { dashboard: { executor: 'constant-arrival-rate', rate: Number(__ENV.RATE || 5), timeUnit: '1s',
        duration: __ENV.DURATION || '60s', preAllocatedVUs: 50, maxVUs: 400 } }
    : { paging: { executor: 'per-vu-iterations', vus: 1, iterations: Number(__ENV.ITERATIONS || 20) } },
};

export default function (data) {
  if (scenario === 'dashboard') {
    const responses = http.batch([
      ['GET', `${ALERT}/api/alerts`, null, params('alerts')],
      ['GET', `${ALERT}/api/alerts/summary`, null, params('alerts_summary')],
      ['GET', `${INGESTION}/api/events`, null, params('events')],
      ['GET', `${DETECTION}/api/detection/summary`, null, params('detection_summary')],
      ['GET', `${INCIDENT}/api/incidents`, null, params('incidents')],
    ]);
    responses.forEach((r) => check(r, { 'status 200': (x) => x.status === 200 }));
  } else {
    for (const page of PAGES) {
      const r = http.get(`${ALERT}/api/alerts/search?page=${page}&size=50`, params(`search_page_${page}`));
      check(r, { 'status 200': (x) => x.status === 200 });
      const c = data.cursors[page];
      const k = http.get(`${ALERT}/api/alerts/search?size=50${c ? `&cursor=${encodeURIComponent(c)}` : ''}`,
        params(`cursor_page_${page}`));
      check(k, { 'status 200': (x) => x.status === 200 });
    }
  }
}

export function handleSummary(data) {
  const rows = Object.entries(data.metrics)
    .filter(([name]) => name.startsWith('http_req_duration{endpoint:'))
    .map(([name, m]) => {
      const v = m.values;
      const f = (x) => x.toFixed(1).padStart(8);
      return `${name.slice(27, -1).padEnd(20)} n=${String(v.count).padStart(6)}  avg${f(v.avg)}  p50${f(v['p(50)'])}`
        + `  p95${f(v['p(95)'])}  p99${f(v['p(99)'])}  max${f(v.max)}  (ms)`;
    });
  const failed = data.metrics.http_req_failed.values.rate;
  const reqs = data.metrics.http_reqs.values;
  const dropped = data.metrics.dropped_iterations ? data.metrics.dropped_iterations.values.count : 0;
  const text = [scenario === 'dashboard'
      ? `scenario=dashboard rate=${__ENV.RATE}/s duration=${__ENV.DURATION}`
      : `scenario=paging iterations=${__ENV.ITERATIONS}`,
    `requests=${reqs.count} (${reqs.rate.toFixed(1)}/s) failed=${(failed * 100).toFixed(2)}% dropped_iterations=${dropped}`,
    ...rows].join('\n') + '\n';
  return { stdout: text, '/results/summary.json': JSON.stringify(data, null, 1) };
}
