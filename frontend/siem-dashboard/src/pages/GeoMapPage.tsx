import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { EntityAlerts, EventSeverity, GeoLocation } from "../api";
import { formatTime, graphHref, SeverityBadge, timelineHref } from "../components";
import { useAlertGeo } from "../hooks";
import { WORLD_LAND_PATH } from "../worldOutline";

const WINDOWS = [1, 7, 30] as const;
const RANK: Record<EventSeverity, number> = { INFO: 1, LOW: 2, MEDIUM: 3, HIGH: 4, CRITICAL: 5 };

type Source = EntityAlerts & { geo?: GeoLocation };
/** IPs that geolocate to the same point (often a country or city centroid) share one marker. */
type Cluster = { key: string; x: number; y: number; alerts: number; maxSeverity: EventSeverity; sources: Source[] };

export function GeoMapPage() {
  const [days, setDays] = useState<(typeof WINDOWS)[number]>(7);
  const { sources, geo } = useAlertGeo(days);
  const [selectedKey, setSelectedKey] = useState<string>();

  const joined: Source[] = useMemo(() => {
    const byIp = new Map((geo.data?.results ?? []).map((g) => [g.ip, g]));
    return (sources.data ?? []).map((s) => ({ ...s, geo: byIp.get(s.value) }));
  }, [sources.data, geo.data]);

  const clusters = useMemo(() => {
    const map = new Map<string, Cluster>();
    for (const s of joined) {
      if (s.geo?.status !== "LOCATED" || s.geo.latitude == null || s.geo.longitude == null) continue;
      const x = s.geo.longitude + 180;
      const y = 90 - s.geo.latitude;
      const key = `${x.toFixed(2)},${y.toFixed(2)}`;
      const c = map.get(key) ?? { key, x, y, alerts: 0, maxSeverity: "INFO" as EventSeverity, sources: [] };
      c.alerts += s.alerts;
      if (RANK[s.maxSeverity] > RANK[c.maxSeverity]) c.maxSeverity = s.maxSeverity;
      c.sources.push(s);
      map.set(key, c);
    }
    return [...map.values()].sort((a, b) => b.alerts - a.alerts);
  }, [joined]);

  const count = (status: string) => joined.filter((s) => (s.geo?.status ?? "PENDING") === status).length;
  const countries = useMemo(() => {
    const m = new Map<string, { name: string; ips: number; alerts: number }>();
    for (const s of joined) {
      if (s.geo?.status !== "LOCATED") continue;
      const code = s.geo.countryCode ?? "??";
      const row = m.get(code) ?? { name: s.geo.country ?? code, ips: 0, alerts: 0 };
      row.ips++;
      row.alerts += s.alerts;
      m.set(code, row);
    }
    return [...m.entries()].sort((a, b) => b[1].alerts - a[1].alerts);
  }, [joined]);
  const maxAlerts = Math.max(1, ...clusters.map((c) => c.alerts));
  const selected = clusters.find((c) => c.key === selectedKey);
  const unlocated = joined.filter((s) => s.geo && s.geo.status !== "LOCATED");
  const database = geo.data?.database;

  return (
    <div className="page-stack">
      <section className="metric-grid compact" aria-label="Geo summary">
        <article className="metric-card high">
          <span>Alert source IPs</span>
          <strong>{joined.length}</strong>
          <small>top 200, last {days} day{days > 1 ? "s" : ""}</small>
        </article>
        <article className="metric-card low">
          <span>Located</span>
          <strong>{count("LOCATED")}</strong>
          <small>{countries.length} countries</small>
        </article>
        <article className="metric-card medium">
          <span>Internal</span>
          <strong>{count("INTERNAL")}</strong>
          <small>private addresses, no location</small>
        </article>
        <article className="metric-card critical">
          <span>Location unknown</span>
          <strong>{count("NOT_FOUND") + count("UNAVAILABLE")}</strong>
          <small>{database && !database.available ? "no geo database installed" : "not in the database"}</small>
        </article>
      </section>

      {database && !database.available ? (
        <div className="empty-state" role="status">
          No GeoIP database is installed, so public IPs show as "location unknown". An operator can add the free MaxMind GeoLite2 City
          database with <code>infrastructure/geoip/fetch-geolite2.sh</code> (see the operations guide, "Geo map").
        </div>
      ) : null}

      <section className="split-grid graph-split">
        <article className="panel">
          <div className="panel-heading">
            <h2>Where alerts come from</h2>
            <label className="inline-field">
              Window
              <select value={days} onChange={(e) => setDays(Number(e.target.value) as (typeof WINDOWS)[number])}>
                {WINDOWS.map((d) => (
                  <option key={d} value={d}>
                    last {d} day{d > 1 ? "s" : ""}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {sources.isError ? <div className="empty-state error">{sources.error.message}</div> : null}
          {geo.isError ? <div className="empty-state error">Geo lookup: {geo.error.message}</div> : null}
          <svg className="geo-map" viewBox="0 0 360 180" role="img" aria-label="World map of alert sources">
            <rect width="360" height="180" className="geo-sea" />
            <path d={WORLD_LAND_PATH} className="geo-land" />
            {clusters.map((c) => (
              <circle
                key={c.key}
                cx={c.x}
                cy={c.y}
                r={1 + 4 * Math.sqrt(c.alerts / maxAlerts)}
                className={`geo-point ${c.maxSeverity.toLowerCase()} ${selectedKey === c.key ? "selected" : ""}`}
                role="button"
                tabIndex={0}
                aria-label={`${c.sources[0].geo?.city ?? c.sources[0].geo?.country ?? "Unknown"}: ${c.sources.length} IP${c.sources.length > 1 ? "s" : ""}, ${c.alerts} alerts`}
                onClick={() => setSelectedKey(c.key)}
                onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && setSelectedKey(c.key)}
              >
                <title>{`${place(c.sources[0].geo)} · ${c.sources.length} IP(s) · ${c.alerts} alerts`}</title>
              </circle>
            ))}
          </svg>
          <p className="muted small-print">
            Marker size: alerts; colour: highest severity. Locations are approximate (see each IP's accuracy radius) and show where an
            address is registered or routed, which proxies and VPNs hide.{" "}
            {database?.available ? `${database.attribution} ` : ""}Land outlines: Natural Earth.
          </p>
        </article>
        <article className="panel" aria-label="Location details">
          {selected ? (
            <>
              <div className="panel-heading">
                <h2>{place(selected.sources[0].geo)}</h2>
                <SeverityBadge severity={selected.maxSeverity} />
              </div>
              <ul className="plain-list" aria-label="IPs at this location">
                {selected.sources.map((s) => (
                  <SourceItem key={s.value} source={s} days={days} />
                ))}
              </ul>
            </>
          ) : (
            <p className="muted">Select a marker to see its IPs.</p>
          )}
        </article>
      </section>

      <section className="split-grid">
        <article className="panel" aria-label="By country">
          <div className="panel-heading">
            <h2>By country</h2>
          </div>
          {countries.length === 0 ? (
            <p className="muted">No located sources.</p>
          ) : (
            <ul className="plain-list">
              {countries.map(([code, row]) => (
                <li key={code}>
                  <span className="mono">{code}</span> {row.name} · {row.ips} IP{row.ips > 1 ? "s" : ""} · {row.alerts} alerts
                </li>
              ))}
            </ul>
          )}
        </article>
        <article className="panel" aria-label="Not on the map">
          <div className="panel-heading">
            <h2>Not on the map</h2>
            <span>{unlocated.length}</span>
          </div>
          <ul className="plain-list">
            {unlocated.slice(0, 50).map((s) => (
              <SourceItem key={s.value} source={s} days={days} />
            ))}
          </ul>
          {unlocated.length > 50 ? <p className="muted">and {unlocated.length - 50} more</p> : null}
        </article>
      </section>
    </div>
  );
}

function place(g?: GeoLocation) {
  if (!g || g.status !== "LOCATED") return "Location unknown";
  return [g.city, g.country].filter(Boolean).join(", ") || "Unknown place";
}

const STATUS_TEXT: Record<string, string> = {
  INTERNAL: "internal address",
  NOT_FOUND: "location unknown",
  UNAVAILABLE: "location unknown (no database)",
  INVALID: "not an IP address"
};

function SourceItem({ source, days }: { source: Source; days: number }) {
  const g = source.geo;
  const window = days <= 1 ? "24h" : days <= 7 ? "7d" : "30d";
  return (
    <li>
      <span className="mono">{source.value}</span> <SeverityBadge severity={source.maxSeverity} /> {source.alerts} alert
      {source.alerts > 1 ? "s" : ""}
      <div className="muted">
        {g?.status === "LOCATED"
          ? `${place(g)}${g.accuracyRadiusKm ? ` (±${g.accuracyRadiusKm} km)` : ""}`
          : STATUS_TEXT[g?.status ?? ""] ?? "looking up…"}{" "}
        · last {formatTime(source.lastAlert)} · <Link to={timelineHref("ip", source.value, window)}>timeline</Link> ·{" "}
        <Link to={graphHref([{ kind: "ip", value: source.value }], window)}>graph</Link>
      </div>
    </li>
  );
}
