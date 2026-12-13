import { useMemo, useState } from "react";
import { ExternalLink } from "lucide-react";
import type { MitreAlertCount, MitreTacticCoverage, MitreTechniqueCoverage } from "../api";
import { formatTime, SeverityBadge } from "../components";
import { useMitreAlertCounts, useMitreCoverage } from "../hooks";

const WINDOWS = [7, 30, 90] as const;

type Selection = { tactic: MitreTacticCoverage; technique: MitreTechniqueCoverage };

/** Alerts for a technique in one tactic, including its sub-techniques (T1110 counts T1110.001). */
function alertsFor(counts: MitreAlertCount[], tactic: string, techniqueId: string) {
  return counts.filter(
    (c) => c.tactic === tactic && (c.techniqueId === techniqueId || c.techniqueId.startsWith(`${techniqueId}.`))
  );
}

export function MitrePage() {
  const coverage = useMitreCoverage();
  const [days, setDays] = useState<(typeof WINDOWS)[number]>(30);
  const alertCounts = useMitreAlertCounts(days);
  const [showGaps, setShowGaps] = useState(true);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<Selection>();

  const data = coverage.data;
  const counts = useMemo(() => alertCounts.data ?? [], [alertCounts.data]);
  const known = useMemo(
    () => new Set((data?.tactics ?? []).flatMap((t) => t.items.map((i) => `${t.name}|${i.id}`))),
    [data]
  );
  // Alerts that carry an ID this ATT&CK version no longer has (e.g. raised before a rule's mapping was updated).
  const orphanAlerts = counts.filter((c) => !known.has(`${c.tactic}|${c.techniqueId.split(".")[0]}`));
  const firedTechniques = new Set(counts.map((c) => `${c.tactic}|${c.techniqueId.split(".")[0]}`));
  const maxAlerts = Math.max(1, ...counts.map((c) => c.alerts));
  const needle = filter.trim().toLowerCase();

  if (coverage.isError) return <div className="empty-state error">{coverage.error.message}</div>;
  if (!data) return <div className="empty-state" aria-busy="true">Loading ATT&CK coverage…</div>;

  const visible = (t: MitreTechniqueCoverage) =>
    (showGaps || t.rules.length > 0) &&
    (!needle || t.id.toLowerCase().includes(needle) || t.name.toLowerCase().includes(needle));
  const pct = (n: number) => `${Math.round((100 * n) / Math.max(1, data.totals.cells))}%`;

  return (
    <div className="page-stack">
      <section className="metric-grid compact" aria-label="ATT&CK coverage summary">
        <article className="metric-card low">
          <span>Techniques with an enabled rule</span>
          <strong>{data.totals.active}</strong>
          <small>
            of {data.totals.cells} tactic-technique cells ({pct(data.totals.active)})
          </small>
        </article>
        <article className="metric-card medium">
          <span>Tactics touched</span>
          <strong>{data.tactics.filter((t) => t.covered > 0).length}</strong>
          <small>of {data.tactics.length}</small>
        </article>
        <article className="metric-card high">
          <span>Techniques that fired</span>
          <strong>{firedTechniques.size}</strong>
          <small>last {days} days</small>
        </article>
        <article className={`metric-card ${data.problems.length ? "critical" : "low"}`}>
          <span>Mapping problems</span>
          <strong>{data.problems.length}</strong>
          <small>against ATT&CK {data.attackVersion}</small>
        </article>
      </section>

      {data.problems.length > 0 ? (
        <section className="panel" aria-label="Mapping problems">
          <div className="panel-heading">
            <h2>Rule mappings that don't match ATT&CK {data.attackVersion}</h2>
          </div>
          <ul className="plain-list">
            {data.problems.map((p) => (
              <li key={`${p.ruleId}-${p.techniqueId}-${p.tactic}`}>
                <span className="mono">{p.ruleId}</span> · {p.problem}
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <section className="panel">
        <div className="panel-heading">
          <h2>ATT&CK Enterprise {data.attackVersion}</h2>
          <div className="toolbar-row">
            <label className="inline-field">
              Find
              <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="T1110 or brute" />
            </label>
            <label className="inline-field">
              Alerts from
              <select value={days} onChange={(e) => setDays(Number(e.target.value) as (typeof WINDOWS)[number])}>
                {WINDOWS.map((d) => (
                  <option key={d} value={d}>
                    last {d} days
                  </option>
                ))}
              </select>
            </label>
            <label className="inline-field">
              <input type="checkbox" checked={showGaps} onChange={(e) => setShowGaps(e.target.checked)} />
              Show uncovered
            </label>
          </div>
        </div>
        <div className="mitre-legend" aria-hidden="true">
          <span className="mitre-cell-key active">enabled rule</span>
          <span className="mitre-cell-key disabled">only disabled rules</span>
          <span className="mitre-cell-key gap">no rule</span>
          <span className="mitre-cell-key fired">fired in window</span>
        </div>
        {alertCounts.isError ? <div className="empty-state error">Alert counts: {alertCounts.error.message}</div> : null}
        <div className="mitre-matrix" role="grid" aria-label="ATT&CK coverage matrix">
          {data.tactics.map((tactic) => (
            <div className="mitre-column" role="row" key={tactic.id}>
              <div className="mitre-tactic" role="columnheader">
                <strong>{tactic.name}</strong>
                <small>
                  {tactic.active}/{tactic.techniques}
                </small>
              </div>
              {tactic.items.filter(visible).map((technique) => {
                const fired = alertsFor(counts, tactic.name, technique.id).reduce((n, c) => n + c.alerts, 0);
                const state = technique.active ? "active" : technique.rules.length ? "disabled" : "gap";
                const isSelected = selected?.tactic.id === tactic.id && selected.technique.id === technique.id;
                return (
                  <button
                    type="button"
                    role="gridcell"
                    key={technique.id}
                    className={`mitre-cell ${state} ${isSelected ? "selected" : ""}`}
                    aria-pressed={isSelected}
                    title={`${technique.id} ${technique.name}`}
                    onClick={() => setSelected({ tactic, technique })}
                    style={fired ? { boxShadow: `inset 3px 0 0 rgba(255, 107, 122, ${0.35 + (0.65 * fired) / maxAlerts})` } : undefined}
                  >
                    <span className="mitre-name">{technique.name}</span>
                    <span className="mitre-meta">
                      <span className="mono">{technique.id}</span>
                      {technique.rules.length ? <span>{technique.rules.length} rule{technique.rules.length > 1 ? "s" : ""}</span> : null}
                      {fired ? <span className="mitre-fired">{fired} alert{fired > 1 ? "s" : ""}</span> : null}
                    </span>
                  </button>
                );
              })}
            </div>
          ))}
        </div>
        <p className="muted small-print">{data.copyright}</p>
      </section>

      {selected ? (
        <TechniqueDetail selection={selected} counts={alertsFor(counts, selected.tactic.name, selected.technique.id)} days={days} />
      ) : null}

      {orphanAlerts.length > 0 ? (
        <section className="panel" aria-label="Alerts on retired techniques">
          <div className="panel-heading">
            <h2>Alerts on techniques not in ATT&CK {data.attackVersion}</h2>
            <span>raised under an older mapping</span>
          </div>
          <ul className="plain-list">
            {orphanAlerts.map((c) => (
              <li key={`${c.tactic}-${c.techniqueId}`}>
                <span className="mono">{c.techniqueId}</span> · {c.tactic} · {c.alerts} alert{c.alerts > 1 ? "s" : ""}, last {formatTime(c.lastSeen)}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}

function TechniqueDetail({ selection, counts, days }: { selection: Selection; counts: MitreAlertCount[]; days: number }) {
  const { tactic, technique } = selection;
  return (
    <section className="panel" aria-label={`${technique.id} details`}>
      <div className="panel-heading">
        <h2>
          {technique.id} · {technique.name}
        </h2>
        <a href={technique.url} target="_blank" rel="noreferrer" className="inline-link">
          attack.mitre.org <ExternalLink size={14} />
        </a>
      </div>
      <p className="muted">
        Tactic {tactic.name} · {technique.subtechniques} sub-technique{technique.subtechniques === 1 ? "" : "s"} in ATT&CK
      </p>
      <h3>Rules</h3>
      {technique.rules.length === 0 ? (
        <p className="muted">No rule detects this technique: a coverage gap.</p>
      ) : (
        <ul className="plain-list">
          {technique.rules.map((r) => (
            <li key={`${r.id}-${r.techniqueId}`}>
              <span className="mono">{r.id}</span> {r.name} <SeverityBadge severity={r.severity} />{" "}
              {r.techniqueId !== technique.id ? <span className="mono muted">via {r.techniqueId}</span> : null}{" "}
              {r.enabled ? null : <span className="muted">(disabled)</span>}
            </li>
          ))}
        </ul>
      )}
      <h3>Alerts, last {days} days</h3>
      {counts.length === 0 ? (
        <p className="muted">None.</p>
      ) : (
        <ul className="plain-list">
          {counts.map((c) => (
            <li key={c.techniqueId}>
              <span className="mono">{c.techniqueId}</span> · {c.alerts} alert{c.alerts > 1 ? "s" : ""}, last {formatTime(c.lastSeen)}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
