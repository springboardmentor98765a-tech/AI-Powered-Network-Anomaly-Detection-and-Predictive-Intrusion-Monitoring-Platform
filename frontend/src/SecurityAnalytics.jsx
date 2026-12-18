import { useCallback, useEffect, useMemo, useState } from "react";
import "./SecurityAnalytics.css";

const API = "http://127.0.0.1:8000";
const fmt = (value, suffix = "") => value === null || value === undefined ? "—" : `${value}${suffix}`;
const number = (value) => Number(value || 0).toLocaleString();
const duration = (value) => value === null || value === undefined ? "Not enough timestamp data" : value < 60 ? `${value} min` : `${(value / 60).toFixed(1)} hrs`;

function MiniBars({ items, labelKey, valueKey, empty }) {
  const max = Math.max(1, ...items.map((item) => Number(item[valueKey] || 0)));
  if (!items.length) return <p className="sa-empty">{empty}</p>;
  return <div className="sa-bars">{items.map((item) => <div className="sa-bar-row" key={item[labelKey]}>
    <span className="sa-bar-label" title={item[labelKey]}>{item[labelKey]}</span>
    <div className="sa-bar-track"><div className="sa-bar-fill" style={{ width: `${Math.max(2, Number(item[valueKey] || 0) / max * 100)}%` }} /></div>
    <strong>{number(item[valueKey])}</strong>
  </div>)}</div>;
}

function TrendChart({ items }) {
  const max = Math.max(1, ...items.map((item) => item.alerts));
  if (!items.some((item) => item.alerts > 0)) return <p className="sa-empty">No persisted detections in this period.</p>;
  const width = 720, height = 210, pad = 24;
  const points = items.map((item, index) => ({
    x: pad + (items.length <= 1 ? 0 : index * (width - pad * 2) / (items.length - 1)),
    y: height - pad - (item.alerts / max) * (height - pad * 2),
  }));
  const line = points.map((point) => `${point.x},${point.y}`).join(" ");
  return <div className="sa-trend-wrap"><svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Persisted alert detections by day" className="sa-trend-svg">
    {[0, 1, 2, 3].map((tick) => <line key={tick} x1={pad} x2={width-pad} y1={pad + tick * (height-pad*2)/3} y2={pad + tick * (height-pad*2)/3} className="sa-grid-line" />)}
    <polyline points={line} className="sa-trend-line" />
    {points.map((point, index) => <circle key={items[index].date} cx={point.x} cy={point.y} r="4" className="sa-trend-point"><title>{items[index].date}: {items[index].alerts} detections</title></circle>)}
  </svg><div className="sa-trend-labels"><span>{items[0]?.date || ""}</span><span>{items[Math.floor(items.length/2)]?.date || ""}</span><span>{items.at(-1)?.date || ""}</span></div></div>;
}

export default function SecurityAnalytics({ token, roleId }) {
  const [days, setDays] = useState("7");
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [updatedAt, setUpdatedAt] = useState(null);

  const load = useCallback(async () => {
    if (!token) return;
    setBusy(true); setError("");
    try {
      const response = await fetch(`${API}/analytics/intelligence?days=${days}`, { headers: { Authorization: `Bearer ${token}` } });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || "Unable to load security intelligence.");
      setData(result); setUpdatedAt(new Date());
    } catch (err) { setError(err.message || "Analytics service is unavailable."); }
    finally { setBusy(false); }
  }, [token, days]);

  useEffect(() => { load(); }, [load]);

  const exportCsv = () => {
    if (!data) return;
    const rows = [
      ["Section", "Metric", "Value"],
      ["Summary", "Detections", data.summary.detections],
      ["Summary", "Previous period detections", data.summary.previous_period_detections],
      ["Summary", "Period change percent", data.summary.period_change_percent ?? "Unavailable"],
      ["Summary", "Average alert risk score", data.summary.average_risk_score ?? "Unavailable"],
      ...data.category_distribution.map((item) => ["Attack category", item.category, item.count]),
      ...data.top_sources.map((item) => ["Top source", item.source_ip, item.detections]),
      ...data.attack_trend.map((item) => ["Daily trend", item.date, item.alerts]),
      ["SOC", "Mean time to acknowledge (minutes)", data.soc_performance.mean_time_to_acknowledge_minutes ?? "Unavailable"],
      ["SOC", "Mean time to resolve (minutes)", data.soc_performance.mean_time_to_resolve_minutes ?? "Unavailable"],
    ];
    const csv = rows.map((row) => row.map((cell) => `"${String(cell ?? "").replaceAll('"', '""')}"`).join(",")).join("\r\n");
    const blob = new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob); const link = document.createElement("a");
    link.href = url; link.download = `netshield-security-analytics-${days}d.csv`; link.click(); URL.revokeObjectURL(url);
  };

  const summary = data?.summary;
  const comparison = useMemo(() => {
    if (summary?.period_change_percent === null || summary?.period_change_percent === undefined) return "No previous-period baseline";
    if (summary.period_change_percent > 0) return `${summary.period_change_percent}% more detections than previous period`;
    if (summary.period_change_percent < 0) return `${Math.abs(summary.period_change_percent)}% fewer detections than previous period`;
    return "Same detection volume as previous period";
  }, [summary]);

  return <section className="security-analytics-page">
    <div className="sa-heading-row"><div><span className="sa-eyebrow">MODULE 6 · SECURITY INTELLIGENCE</span><h2>Security Intelligence Centre</h2><p>Historical attack patterns, threat-source analysis and incident-response effectiveness.</p></div>
      <div className="sa-actions"><label>Analysis period<select value={days} onChange={(event) => setDays(event.target.value)}><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option></select></label><button type="button" onClick={load} disabled={busy}>{busy ? "Analysing…" : "Refresh analysis"}</button><button type="button" className="sa-export" onClick={exportCsv} disabled={!data}>Export report</button></div>
    </div>
    <div className="sa-data-note"><span className="sa-live-dot" /> Analysis uses persistent alert and incident records · {roleId === 2 ? "Analyst-visible records" : "Organization-wide read-only view"}{updatedAt ? ` · Updated ${updatedAt.toLocaleTimeString()}` : ""}</div>
    {error && <div className="sa-error">{error}</div>}
    {!data && busy && <div className="sa-loading">Building security intelligence from stored records…</div>}
    {data && <>
      <div className="sa-kpi-grid">
        <article className="sa-kpi"><span>Security detections</span><strong>{number(summary.detections)}</strong><small>{comparison}</small></article>
        <article className="sa-kpi"><span>Critical detections</span><strong className="sa-critical">{number(summary.critical)}</strong><small>Highest severity in selected period</small></article>
        <article className="sa-kpi"><span>Average alert risk</span><strong>{fmt(summary.average_risk_score, "/100")}</strong><small>Mean recorded risk score, not a posture grade</small></article>
        <article className="sa-kpi"><span>Incident resolution rate</span><strong>{fmt(summary.resolution_rate_percent, "%")}</strong><small>{number(summary.resolved)} resolved · {number(summary.open)} open</small></article>
      </div>
      <div className="sa-main-grid">
        <section className="sa-panel sa-wide"><div className="sa-panel-heading"><div><span className="sa-section-index">01 / HISTORICAL INTELLIGENCE</span><h3>Attack detection trend</h3><p>Daily count of persisted, correlated NetShield alerts.</p></div><span className="sa-chip">{days} DAY WINDOW</span></div><TrendChart items={data.attack_trend} /></section>
        <section className="sa-panel"><div className="sa-panel-heading"><div><span className="sa-section-index">02 / CLASSIFICATION</span><h3>Threat category analysis</h3><p>Detection categories recorded by the alert engine.</p></div></div><MiniBars items={data.category_distribution} labelKey="category" valueKey="count" empty="No category records for this period." /></section>
        <section className="sa-panel"><div className="sa-panel-heading"><div><span className="sa-section-index">03 / SOURCE INTELLIGENCE</span><h3>Most reported source IPs</h3><p>Ranked by alert frequency, not geolocation or attribution.</p></div></div><MiniBars items={data.top_sources} labelKey="source_ip" valueKey="detections" empty="No source IPs recorded for this period." /></section>
        <section className="sa-panel"><div className="sa-panel-heading"><div><span className="sa-section-index">04 / SEVERITY PROFILE</span><h3>Severity distribution</h3><p>Recorded alert severity for the selected period.</p></div></div><MiniBars items={data.severity_distribution} labelKey="severity" valueKey="count" empty="No severity records for this period." /></section>
        <section className="sa-panel"><div className="sa-panel-heading"><div><span className="sa-section-index">05 / INCIDENT OPERATIONS</span><h3>SOC response performance</h3><p>Calculated only where workflow timestamps are available.</p></div></div>
          <div className="sa-response-grid"><div><span>Mean time to acknowledge</span><strong>{duration(data.soc_performance.mean_time_to_acknowledge_minutes)}</strong><small>{data.soc_performance.acknowledged_records} timestamped records</small></div><div><span>Mean time to resolve</span><strong>{duration(data.soc_performance.mean_time_to_resolve_minutes)}</strong><small>{data.soc_performance.resolved_records_with_timestamps} timestamped records</small></div><div><span>Assigned alerts</span><strong>{number(data.soc_performance.assigned_alerts)}</strong><small>{number(data.soc_performance.unassigned_alerts)} unassigned</small></div></div>
          {data.soc_performance.analyst_workload.length > 0 && <div className="sa-workload"><h4>Analyst workload</h4><MiniBars items={data.soc_performance.analyst_workload} labelKey="analyst" valueKey="alerts" empty="No assigned workload." /></div>}
        </section>
      </div>
      <details className="sa-methodology"><summary>Data scope and methodology</summary><ul>{Object.entries(data.methodology).map(([key, value]) => <li key={key}><strong>{key.replaceAll("_", " ")}: </strong>{value}</li>)}</ul><p>Generated: {new Date(data.generated_at).toLocaleString()} · {data.data_scope}</p></details>
    </>}
  </section>;
}
