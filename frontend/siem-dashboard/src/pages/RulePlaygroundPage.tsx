import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { apiGet, type DetectionRule, type ReplayFired, type SecurityEvent } from "../api";
import type { AuthState } from "../auth";
import { formatTime, hasAnyRole, SeverityBadge, WRITE_ROLES } from "../components";
import { useRuleReplay, useRules } from "../hooks";

/** Server limit, and a byte budget under the gateway's 2 MB request limit. */
const MAX_EVENTS = 5000;
const MAX_BYTES = 1_900_000;
const PAGE = 500;
const WINDOWS = { "1h": 3_600_000, "24h": 86_400_000, "7d": 7 * 86_400_000, "30d": 30 * 86_400_000 } as const;
type WindowKey = keyof typeof WINDOWS;

type Loaded = { events: SecurityEvent[]; complete: boolean; types: string[] };

/** The event types a rule can match, so history is fetched for those only (none = all events). */
export function ruleEventTypes(rule: DetectionRule): string[] {
  const types = new Set(rule.condition?.eventTypes ?? []);
  rule.sequence?.steps.forEach((s) => s.condition?.eventTypes?.forEach((t) => types.add(t)));
  return [...types];
}

/** Pages GET /api/events newest-first per event type until the window or the budget runs out. */
async function loadHistory(rule: DetectionRule, windowKey: WindowKey, onProgress: (n: number) => void): Promise<Loaded> {
  const to = new Date();
  const from = new Date(to.getTime() - WINDOWS[windowKey]);
  const types = ruleEventTypes(rule);
  const events: SecurityEvent[] = [];
  let bytes = 0;
  for (const type of types.length ? types : [undefined]) {
    let before: SecurityEvent | undefined;
    for (;;) {
      const q = new URLSearchParams({ from: from.toISOString(), to: to.toISOString(), limit: String(PAGE) });
      if (type) q.set("eventType", type);
      if (before) {
        q.set("beforeTimestamp", before.timestamp);
        q.set("beforeId", before.id);
      }
      const page = await apiGet<SecurityEvent[]>(`/api/events?${q}`);
      for (const e of page) {
        const size = JSON.stringify(e).length + 1;
        if (events.length >= MAX_EVENTS || bytes + size > MAX_BYTES) return { events, complete: false, types };
        events.push(e);
        bytes += size;
      }
      onProgress(events.length);
      if (page.length < PAGE) break;
      before = page[page.length - 1];
    }
  }
  return { events, complete: true, types };
}

export function RulePlaygroundPage({ auth }: { auth: AuthState }) {
  const rules = useRules();
  const [params, setParams] = useSearchParams();
  const ruleId = params.get("rule") ?? rules.data?.[0]?.id;
  const live = rules.data?.find((r) => r.id === ruleId);
  if (!hasAnyRole(auth.roles, WRITE_ROLES)) {
    return <div className="empty-state">The rule playground is for analysts and managers.</div>;
  }
  if (rules.isError) return <div className="empty-state error">{rules.error.message}</div>;
  if (!rules.data || !live) return <div className="empty-state">Loading rules…</div>;
  return (
    <div className="page-stack">
      <section className="panel">
        <div className="toolbar-row">
          <label className="inline-field">
            Rule
            <select value={live.id} onChange={(e) => setParams({ rule: e.target.value })}>
              {rules.data.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.id} · {r.name}
                </option>
              ))}
            </select>
          </label>
          <Link to="/rules" className="inline-link">
            Back to the catalogue
          </Link>
        </div>
      </section>
      {/* Keyed by rule and version, so switching rules (or a live change) resets the draft. */}
      <Playground key={`${live.id}@${live.version}`} live={live} />
    </div>
  );
}

function Playground({ live }: { live: DetectionRule }) {
  const pristine = useMemo(() => JSON.stringify(live, null, 2), [live]);
  const [draftText, setDraftText] = useState(pristine);
  const [windowKey, setWindowKey] = useState<WindowKey>("24h");
  const [loading, setLoading] = useState<number>();
  const [loaded, setLoaded] = useState<Loaded>();
  const [loadError, setLoadError] = useState<string>();
  const replay = useRuleReplay();

  let draft: DetectionRule | undefined;
  let parseError: string | undefined;
  try {
    draft = JSON.parse(draftText) as DetectionRule;
    if (draft.id !== live.id) parseError = `Keep the id ${live.id}: the comparison is against that live rule.`;
  } catch (e) {
    parseError = (e as Error).message;
  }
  const changed = draft !== undefined && JSON.stringify(draft) !== JSON.stringify(live);

  const run = async () => {
    if (!draft || parseError) return;
    setLoadError(undefined);
    replay.reset();
    setLoading(0);
    try {
      const history = await loadHistory(draft, windowKey, setLoading);
      setLoaded(history);
      if (history.events.length === 0) return;
      replay.mutate(
        changed
          ? { rule: draft, events: history.events, compareWithLive: true }
          : { ruleId: live.id, events: history.events, compareWithLive: false }
      );
    } catch (e) {
      setLoadError((e as Error).message);
    } finally {
      setLoading(undefined);
    }
  };

  const result = replay.data;
  const newIds = new Set(result?.comparison?.onlyDraftAlertIds ?? []);

  return (
    <>
      <section className="split-grid">
        <article className="panel">
          <div className="panel-heading">
            <h2>Draft {changed ? <span className="muted">(edited)</span> : null}</h2>
            <button type="button" className="ghost-action" disabled={!changed} onClick={() => setDraftText(pristine)}>
              Reset to live v{live.version}
            </button>
          </div>
          <textarea
            className="rule-editor mono"
            aria-label="Rule definition"
            spellCheck={false}
            value={draftText}
            onChange={(e) => setDraftText(e.target.value)}
          />
          {parseError ? <p className="form-error">{parseError}</p> : null}
        </article>
        <article className="panel">
          <div className="panel-heading">
            <h2>Replay history</h2>
          </div>
          <p className="muted">
            Runs the {changed ? "draft and the live rule" : "live rule"} over stored events in an isolated engine, in event-time
            order. Nothing is published, stored or changed. Up to {MAX_EVENTS.toLocaleString()} events.
          </p>
          <div className="toolbar-row">
            <label className="inline-field">
              Window
              <select value={windowKey} onChange={(e) => setWindowKey(e.target.value as WindowKey)}>
                {(Object.keys(WINDOWS) as WindowKey[]).map((w) => (
                  <option key={w} value={w}>
                    last {w}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="primary-action"
              disabled={Boolean(parseError) || loading !== undefined || replay.isPending}
              onClick={() => void run()}
            >
              {loading !== undefined ? `Loading events… ${loading}` : replay.isPending ? "Replaying…" : "Replay"}
            </button>
          </div>
          {draft && !parseError ? (
            <p className="muted">
              Fetching {ruleEventTypes(draft).length ? ruleEventTypes(draft).join(", ") : "all"} events.
            </p>
          ) : null}
          {loadError ? <p className="form-error">Loading events: {loadError}</p> : null}
          {replay.isError ? <p className="form-error">{replay.error.message}</p> : null}
          {loaded && !loaded.complete ? (
            <p className="form-error">
              Budget reached at {loaded.events.length.toLocaleString()} events: only the newest part of the window was replayed. Narrow
              the window for full coverage.
            </p>
          ) : null}
          {loaded && loaded.events.length === 0 ? <p className="muted">No matching events in this window.</p> : null}
        </article>
      </section>

      {result ? (
        <section className="panel" aria-label="Replay result">
          <div className="metric-grid compact">
            <article className="metric-card low">
              <span>Events replayed</span>
              <strong>{result.eventsReplayed.toLocaleString()}</strong>
              <small>
                {formatTime(result.from)} → {formatTime(result.to)}
              </small>
            </article>
            <article className="metric-card medium">
              <span>Passed the filter</span>
              <strong>{result.eventsMatchingCondition.toLocaleString()}</strong>
              <small>events matching the condition</small>
            </article>
            <article className="metric-card high">
              <span>{changed ? "Draft alerts" : "Alerts"}</span>
              <strong>{result.alertCount}</strong>
              <small>{result.comparison ? `live v${result.comparison.liveVersion}: ${result.comparison.liveAlertCount}` : `v${result.ruleVersion}`}</small>
            </article>
            {result.comparison ? (
              <article className={`metric-card ${result.comparison.onlyLiveAlerts.length ? "critical" : "low"}`}>
                <span>Change</span>
                <strong>
                  +{result.comparison.onlyDraftAlertIds.length} / −{result.comparison.onlyLiveAlerts.length}
                </strong>
                <small>{result.comparison.both} unchanged</small>
              </article>
            ) : null}
          </div>

          {result.comparison && result.comparison.onlyLiveAlerts.length > 0 ? (
            <>
              <h3 className="danger-text">Alerts the live rule raises that the draft would miss</h3>
              <FiredTable fired={result.comparison.onlyLiveAlerts} label="Lost alerts" />
            </>
          ) : null}

          {result.topGroups.length > 0 ? (
            <>
              <h3>Noisiest groups</h3>
              <ul className="plain-list" aria-label="Noisiest groups">
                {result.topGroups.map((g) => (
                  <li key={g.group}>
                    <span className="mono">{g.group}</span> · {g.alerts} alert{g.alerts > 1 ? "s" : ""}
                  </li>
                ))}
              </ul>
            </>
          ) : null}

          <h3>
            {changed ? "Draft alerts" : "Alerts"} {result.alertsTruncated ? <span className="muted">(first {result.alerts.length})</span> : null}
          </h3>
          {result.alerts.length === 0 ? <p className="muted">The rule would not have fired.</p> : <FiredTable fired={result.alerts} label="Replay alerts" newIds={newIds} />}
        </section>
      ) : null}
    </>
  );
}

function FiredTable({ fired, label, newIds }: { fired: ReplayFired[]; label: string; newIds?: Set<string> }) {
  return (
    <div className="data-table" role="table" aria-label={label}>
      <div className="data-row data-head replay-grid" role="row">
        <span>Would fire at</span>
        <span>Group</span>
        <span>Severity</span>
        <span>Trigger event</span>
      </div>
      {fired.map((f) => (
        <div className="data-row replay-grid" role="row" key={f.alert.id}>
          <span>
            {formatTime(f.firedAt)} {newIds?.has(f.alert.id) ? <span className="timeline-tag workflow">new</span> : null}
          </span>
          <span className="mono">{f.alert.evidence?.groupKey ?? f.alert.sourceIp ?? "-"}</span>
          <span>
            <SeverityBadge severity={f.alert.severity} />
          </span>
          <span className="mono">{f.triggerEventId}</span>
        </div>
      ))}
    </div>
  );
}
