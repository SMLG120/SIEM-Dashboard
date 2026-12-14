import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import type { AlertHistoryEntry, SecurityEvent, SiemAlert } from "../api";
import { formatTime, graphHref, MitreChips, SeverityBadge, timelineHref } from "../components";
import { useTimeline, type TimelineSubject } from "../hooks";

const KINDS = { ip: "IP address", user: "User", host: "Host" } as const;
type Kind = keyof typeof KINDS;
const WINDOWS = { "1h": 3_600_000, "24h": 86_400_000, "7d": 7 * 86_400_000, "30d": 30 * 86_400_000, "90d": 90 * 86_400_000 } as const;
type WindowKey = keyof typeof WINDOWS;

type Entry =
  | { kind: "event"; at: string; key: string; event: SecurityEvent }
  | { kind: "alert"; at: string; key: string; alert: SiemAlert }
  | { kind: "workflow"; at: string; key: string; entry: AlertHistoryEntry; ruleName?: string };

export function TimelinePage() {
  const [params, setParams] = useSearchParams();
  const kind = (Object.keys(KINDS) as Kind[]).find((k) => params.get(k)) ?? "ip";
  const value = params.get(kind) ?? "";
  const windowKey = (params.get("window") as WindowKey) in WINDOWS ? (params.get("window") as WindowKey) : "24h";
  const [show, setShow] = useState({ event: true, alert: true, workflow: true });

  // The window ends at the moment the search was submitted (kept in the URL), so a link reproduces it.
  const to = params.get("to") ?? undefined;
  const subject: TimelineSubject | undefined = useMemo(() => {
    if (!value) return undefined;
    const end = to ? new Date(to) : new Date();
    return { kind, value, from: new Date(end.getTime() - WINDOWS[windowKey]).toISOString(), to: end.toISOString() };
  }, [kind, value, windowKey, to]);
  const { events, alerts } = useTimeline(subject);

  const entries = useMemo(() => {
    const ruleNames = new Map((alerts.data?.alerts ?? []).map((a) => [a.alert.id, a.alert.ruleName]));
    const all: Entry[] = [
      ...(events.data ?? []).map((e) => ({ kind: "event" as const, at: e.timestamp, key: `e-${e.id}`, event: e })),
      ...(alerts.data?.alerts ?? []).map((a) => ({ kind: "alert" as const, at: a.alert.createdAt, key: `a-${a.alert.id}`, alert: a.alert })),
      ...(alerts.data?.history ?? []).map((h, i) => ({
        kind: "workflow" as const,
        at: h.occurredAt,
        key: `h-${h.alertId}-${i}`,
        entry: h,
        ruleName: ruleNames.get(h.alertId)
      }))
    ];
    return all.sort((a, b) => b.at.localeCompare(a.at) || a.key.localeCompare(b.key));
  }, [events.data, alerts.data]);
  const visible = entries.filter((e) => show[e.kind]);
  const days = useMemo(() => {
    const byDay = new Map<string, Entry[]>();
    for (const e of visible) {
      const day = e.at.slice(0, 10);
      byDay.set(day, [...(byDay.get(day) ?? []), e]);
    }
    return [...byDay.entries()];
  }, [visible]);

  const counts = { event: 0, alert: 0, workflow: 0 };
  entries.forEach((e) => counts[e.kind]++);
  const eventsTruncated = (events.data?.length ?? 0) >= 500;
  const loading = events.isFetching || alerts.isFetching;

  return (
    <div className="page-stack">
      <section className="panel">
        {/* Keyed by the subject, so the form resets when a pivot link changes the URL. */}
        <SubjectForm
          key={`${kind}|${value}`}
          kind={kind}
          value={value}
          windowKey={windowKey}
          onSubmit={(k, v, w) => setParams({ [k]: v, window: w, to: new Date().toISOString() })}
        />
      </section>

      {!subject ? (
        <div className="empty-state">Pick an IP address, user or host to reconstruct what happened around it.</div>
      ) : (
        <section className="panel" aria-label="Timeline">
          <div className="panel-heading">
            <h2>
              {KINDS[kind]} <span className="mono">{value}</span>
            </h2>
            <span>
              {formatTime(subject.from)} → {formatTime(subject.to)} ·{" "}
              <Link className="inline-link" to={graphHref([{ kind, value }], windowKey === "90d" ? "30d" : windowKey)}>
                Attack graph
              </Link>
            </span>
          </div>
          <div className="toolbar-row">
            {(["event", "alert", "workflow"] as const).map((k) => (
              <label key={k} className="inline-field">
                <input type="checkbox" checked={show[k]} onChange={(e) => setShow({ ...show, [k]: e.target.checked })} />
                {k === "event" ? "Events" : k === "alert" ? "Alerts" : "Analyst actions"} ({counts[k]})
              </label>
            ))}
            {loading ? <span className="muted">Loading…</span> : null}
          </div>
          {kind === "host" ? <p className="muted">Alerts are not keyed by host, so a host timeline shows events only.</p> : null}
          {eventsTruncated ? (
            <p className="form-error">Showing the newest 500 events only; narrow the window to see older ones.</p>
          ) : null}
          {alerts.data?.truncated ? <p className="form-error">Showing the newest 500 alerts only; narrow the window.</p> : null}
          {events.isError ? <div className="empty-state error">Events: {events.error.message}</div> : null}
          {alerts.isError ? <div className="empty-state error">Alerts: {alerts.error.message}</div> : null}
          {!loading && visible.length === 0 ? <div className="empty-state">Nothing in this window.</div> : null}
          {days.map(([day, items]) => (
            <div key={day} className="timeline-day">
              <h3>{day}</h3>
              <ol className="timeline" aria-label={`Timeline ${day}`}>
                {items.map((e) => (
                  <li key={e.key} className={`timeline-entry ${e.kind}`}>
                    <time dateTime={e.at}>{new Date(e.at).toISOString().slice(11, 19)}Z</time>
                    <TimelineBody entry={e} subjectKind={kind} subjectValue={value} />
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}

function SubjectForm(props: {
  kind: Kind;
  value: string;
  windowKey: WindowKey;
  onSubmit: (kind: Kind, value: string, window: WindowKey) => void;
}) {
  const [kind, setKind] = useState<Kind>(props.kind);
  const [value, setValue] = useState(props.value);
  return (
    <form
      className="toolbar-row"
      aria-label="Timeline subject"
      onSubmit={(e) => {
        e.preventDefault();
        if (value.trim()) props.onSubmit(kind, value.trim(), props.windowKey);
      }}
    >
      <label className="inline-field">
        Subject
        <select value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
          {(Object.keys(KINDS) as Kind[]).map((k) => (
            <option key={k} value={k}>
              {KINDS[k]}
            </option>
          ))}
        </select>
      </label>
      <label className="inline-field">
        Value
        <input
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={kind === "ip" ? "203.0.113.50" : kind === "user" ? "jdoe" : "ws-17"}
          maxLength={128}
        />
      </label>
      <label className="inline-field">
        Window
        <select
          value={props.windowKey}
          onChange={(e) => props.value && props.onSubmit(props.kind, props.value, e.target.value as WindowKey)}
        >
          {(Object.keys(WINDOWS) as WindowKey[]).map((w) => (
            <option key={w} value={w}>
              last {w}
            </option>
          ))}
        </select>
      </label>
      <button type="submit" className="primary-action">
        Build timeline
      </button>
    </form>
  );
}

function Pivot({ kind, value, current }: { kind: Kind; value?: string; current: { kind: Kind; value: string } }) {
  if (!value) return null;
  if (kind === current.kind && value === current.value) return <span className="mono">{value}</span>;
  return (
    <Link className="mono pivot" to={timelineHref(kind, value)} title={`Timeline for ${KINDS[kind].toLowerCase()} ${value}`}>
      {value}
    </Link>
  );
}

function TimelineBody({ entry, subjectKind, subjectValue }: { entry: Entry; subjectKind: Kind; subjectValue: string }) {
  const current = { kind: subjectKind, value: subjectValue };
  if (entry.kind === "event") {
    const e = entry.event;
    return (
      <div className="timeline-body">
        <span className="timeline-tag">event</span> <strong>{e.eventType}</strong> <SeverityBadge severity={e.severity} />
        <div className="muted">
          <Pivot kind="ip" value={e.sourceIp} current={current} />
          {e.destinationIp ? (
            <>
              {" → "}
              <Pivot kind="ip" value={e.destinationIp} current={current} />
              {e.destinationPort ? `:${e.destinationPort}` : ""}
            </>
          ) : null}
          {e.userName ? <> · user <Pivot kind="user" value={e.userName} current={current} /></> : null}
          {e.sourceHost ? <> · host <Pivot kind="host" value={e.sourceHost} current={current} /></> : null}
          {e.message ? <> · {e.message}</> : null}
        </div>
      </div>
    );
  }
  if (entry.kind === "alert") {
    const a = entry.alert;
    return (
      <div className="timeline-body">
        <span className="timeline-tag alert">alert</span>{" "}
        <Link to={`/alerts?alert=${encodeURIComponent(a.id)}`}>
          <strong>{a.ruleName}</strong>
        </Link>{" "}
        <SeverityBadge severity={a.severity} /> <span className="mono muted">{a.ruleId}</span>
        <div className="muted">
          {a.description} {a.userName ? <> · user <Pivot kind="user" value={a.userName} current={current} /></> : null}
          {a.sourceIp ? <> · ip <Pivot kind="ip" value={a.sourceIp} current={current} /></> : null}
        </div>
        <MitreChips mitre={a.mitre} />
      </div>
    );
  }
  const h = entry.entry;
  return (
    <div className="timeline-body">
      <span className="timeline-tag workflow">analyst</span> <strong>{h.actor}</strong> {h.action.toLowerCase().replaceAll("_", " ")}
      {h.toStatus ? <> → {h.toStatus}</> : null} on {entry.ruleName ?? "alert"}
      {h.detail ? <div className="muted">{h.detail}</div> : null}
    </div>
  );
}
