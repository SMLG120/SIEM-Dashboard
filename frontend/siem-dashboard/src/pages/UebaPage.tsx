import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { UebaCheck, UebaUserRisk } from "../api";
import { formatTime, graphHref, timelineHref } from "../components";
import { useUebaProfile, useUebaRanking } from "../hooks";

const WINDOWS = { 24: "last 24 h", 72: "last 3 days", 168: "last 7 days" } as const;
type WindowHours = keyof typeof WINDOWS;

const CHECK_LABEL: Record<UebaCheck, string> = {
  NEW_SOURCE_IP: "New source IP",
  NEW_HOST: "New host",
  NEW_EVENT_TYPE: "New kind of activity",
  RARE_HOURS: "Unusual hours",
  VOLUME_SPIKE: "Volume spike",
  FAILURE_SPIKE: "Failure spike",
  NO_BASELINE: "No baseline yet"
};

function scoreClass(score: number) {
  return score >= 60 ? "critical" : score >= 35 ? "high" : score > 0 ? "medium" : "low";
}

export function UebaPage() {
  const [params, setParams] = useSearchParams();
  const hours = (Number(params.get("hours")) in WINDOWS ? Number(params.get("hours")) : 24) as WindowHours;
  const selectedUser = params.get("user") ?? undefined;
  const ranking = useUebaRanking(hours);
  const [showQuiet, setShowQuiet] = useState(false);
  const set = (next: { hours?: number; user?: string }) => {
    const q = new URLSearchParams({ hours: String(next.hours ?? hours) });
    const user = "user" in next ? next.user : selectedUser;
    if (user) q.set("user", user);
    setParams(q);
  };

  const users = ranking.data?.users ?? [];
  const flagged = users.filter((u) => u.score > 0);
  const visible = showQuiet ? users : flagged;
  return (
    <div className="page-stack">
      <section className="metric-grid compact" aria-label="UEBA summary">
        <article className="metric-card low">
          <span>Active users</span>
          <strong>{ranking.data?.usersActive ?? "–"}</strong>
          <small>{WINDOWS[hours]}{ranking.data?.usersTruncated ? " (busiest 500)" : ""}</small>
        </article>
        <article className="metric-card critical">
          <span>Flagged</span>
          <strong>{flagged.length}</strong>
          <small>score above 0</small>
        </article>
        <article className="metric-card medium">
          <span>Without a baseline</span>
          <strong>{users.filter((u) => u.findings.some((f) => f.check === "NO_BASELINE")).length}</strong>
          <small>too little history to judge</small>
        </article>
        <article className="metric-card high">
          <span>Compared with</span>
          <strong>30 days</strong>
          <small>each user's own history</small>
        </article>
      </section>

      <section className="split-grid graph-split">
        <article className="panel">
          <div className="panel-heading">
            <h2>Users by risk</h2>
            <div className="toolbar-row">
              <label className="inline-field">
                Window
                <select value={hours} onChange={(e) => set({ hours: Number(e.target.value) })}>
                  {Object.entries(WINDOWS).map(([h, label]) => (
                    <option key={h} value={h}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>
              <label className="inline-field">
                <input type="checkbox" checked={showQuiet} onChange={(e) => setShowQuiet(e.target.checked)} />
                Show unflagged
              </label>
            </div>
          </div>
          <p className="muted">
            Each user is compared with their own previous 30 days using fixed checks. Every point of a score comes from a named finding you
            can verify on the timeline. Scores rank what to look at first; they are not verdicts.
          </p>
          {ranking.isError ? <div className="empty-state error">{ranking.error.message}</div> : null}
          {ranking.isLoading ? <div className="empty-state" aria-busy="true">Scoring users…</div> : null}
          {ranking.data && visible.length === 0 ? <div className="empty-state">Nothing unusual in this window.</div> : null}
          <ul className="ueba-list" aria-label="Users by risk">
            {visible.map((u) => (
              <li key={u.user}>
                <button type="button" className={`ueba-row ${selectedUser === u.user ? "selected" : ""}`} onClick={() => set({ user: u.user })}>
                  <span className={`ueba-score ${scoreClass(u.score)}`}>{u.score}</span>
                  <span className="ueba-who">
                    <strong className="mono">{u.user}</strong>
                    <small className="muted">
                      {u.findings.length ? u.findings.map((f) => CHECK_LABEL[f.check]).join(" · ") : "nothing unusual"} · {u.windowEvents} events
                    </small>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </article>
        <article className="panel" aria-label="User details">
          {selectedUser ? <UserDetail user={selectedUser} hours={hours} /> : <p className="muted">Select a user to see why they scored.</p>}
        </article>
      </section>
    </div>
  );
}

function UserDetail({ user, hours }: { user: string; hours: WindowHours }) {
  const profile = useUebaProfile(user, hours);
  if (profile.isError) return <div className="empty-state error">{profile.error.message}</div>;
  if (!profile.data) return <div className="empty-state" aria-busy="true">Loading {user}…</div>;
  const { risk, baselineByHour, windowByHour } = profile.data;
  const baseTotal = Math.max(1, baselineByHour.reduce((a, b) => a + b, 0));
  const winTotal = Math.max(1, windowByHour.reduce((a, b) => a + b, 0));
  const hourData = baselineByHour.map((b, h) => ({
    hour: String(h).padStart(2, "0"),
    usual: Math.round((1000 * b) / baseTotal) / 10,
    window: Math.round((1000 * windowByHour[h]) / winTotal) / 10
  }));
  const dayData = profile.data.baselineDays.map((d) => ({ day: d.day.slice(5, 10), events: d.events, failures: d.failures }));
  const window = hours <= 24 ? "24h" : "7d";
  return (
    <>
      <div className="panel-heading">
        <h2 className="mono">{risk.user}</h2>
        <span className={`ueba-score ${scoreClass(risk.score)}`}>{risk.score}</span>
      </div>
      <p className="muted">
        {risk.windowEvents} events in the window · {risk.baselineEvents} in the 30 days before, on {risk.baselineActiveDays} days ·{" "}
        {formatTime(profile.data.windowStart)} → {formatTime(profile.data.windowEnd)}
      </p>
      <div className="chip-row">
        <Link className="inline-link" to={timelineHref("user", risk.user, window)}>
          Timeline
        </Link>
        <Link className="inline-link" to={graphHref([{ kind: "user", value: risk.user }], window)}>
          Attack graph
        </Link>
      </div>
      <h3>Why</h3>
      <Findings risk={risk} />
      <h3>Hour of day (UTC), share of activity</h3>
      <div className="chart-box" aria-label="Hour of day chart">
        <ResponsiveContainer width="100%" height={180}>
          <BarChart data={hourData} margin={{ left: -20, right: 4 }}>
            <CartesianGrid stroke="#1e2b40" vertical={false} />
            <XAxis dataKey="hour" tick={{ fill: "#7d8da8", fontSize: 10 }} interval={2} />
            <YAxis tick={{ fill: "#7d8da8", fontSize: 10 }} unit="%" />
            <Tooltip contentStyle={{ background: "#0e1624", border: "1px solid #1e2b40" }} formatter={(v) => `${v}%`} />
            <Legend wrapperStyle={{ fontSize: 11 }} />
            <Bar dataKey="usual" name="previous 30 days" fill="#3a4a66" />
            <Bar dataKey="window" name="this window" fill="#ff6b7a" />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <h3>Events per day, previous 30 days</h3>
      <div className="chart-box" aria-label="Daily history chart">
        <ResponsiveContainer width="100%" height={150}>
          <BarChart data={dayData} margin={{ left: -20, right: 4 }}>
            <CartesianGrid stroke="#1e2b40" vertical={false} />
            <XAxis dataKey="day" tick={{ fill: "#7d8da8", fontSize: 10 }} interval={4} />
            <YAxis tick={{ fill: "#7d8da8", fontSize: 10 }} allowDecimals={false} />
            <Tooltip contentStyle={{ background: "#0e1624", border: "1px solid #1e2b40" }} />
            <Bar dataKey="events" name="events" fill="#4dd4ac" />
            <Bar dataKey="failures" name="of which failures" fill="#ff6b7a" />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </>
  );
}

function Findings({ risk }: { risk: UebaUserRisk }) {
  if (risk.findings.length === 0) return <p className="muted">Nothing unusual compared with this user's history.</p>;
  return (
    <ul className="plain-list" aria-label="Findings">
      {risk.findings.map((f) => (
        <li key={f.check}>
          <strong>{CHECK_LABEL[f.check]}</strong> <span className="muted">+{f.weight}</span>
          <div>{f.summary}</div>
        </li>
      ))}
    </ul>
  );
}
