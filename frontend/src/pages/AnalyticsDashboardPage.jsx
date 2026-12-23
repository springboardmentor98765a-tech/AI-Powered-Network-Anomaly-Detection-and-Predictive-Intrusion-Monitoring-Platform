import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, BarChart3, Clock3, Database, Download, FileSpreadsheet, Radar, RefreshCw, ShieldAlert, ShieldCheck, TrendingUp } from "lucide-react";
import { Link } from "react-router-dom";
import api, { getApiError } from "../services/api";
import "./AnalyticsDashboardPage.css";

const WINDOWS = [15, 30, 60, 120];
const number = (value) => new Intl.NumberFormat("en-IN").format(Number(value || 0));
const dateTime = (value) => value ? new Date(value).toLocaleString() : "—";

function MetricCard({ icon: Icon, label, value, detail, tone = "teal" }) {
  return <article className={`m6-metric-card ${tone}`}><span className="m6-metric-icon"><Icon size={17} /></span><small>{label}</small><strong>{value}</strong><p>{detail}</p></article>;
}

function TrafficTimeline({ points = [] }) {
  const path = useMemo(() => {
    if (!points.length) return [];
    const values = points.map((point) => Number(point.packet_count || 0));
    const max = Math.max(1, ...values);
    return values.map((value, index) => ({
      x: points.length === 1 ? 400 : 20 + index / (points.length - 1) * 760,
      y: 170 - value / max * 140,
    }));
  }, [points]);
  const line = path.map((point) => `${point.x},${point.y}`).join(" ");
  return <div className="m6-timeline">
    {path.length ? <><svg viewBox="0 0 800 190" role="img" aria-label="Packet count by minute"><defs><linearGradient id="m6-fill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#50d7ad" stopOpacity=".3" /><stop offset="100%" stopColor="#50d7ad" stopOpacity="0" /></linearGradient></defs><path d="M20 170H780M20 100H780M20 30H780" stroke="#243449" strokeWidth="1" />{path.length > 1 && <polygon points={`20,180 ${line} 780,180`} fill="url(#m6-fill)" />}<polyline points={line} fill="none" stroke="#50d7ad" strokeWidth="3" strokeLinejoin="round" strokeLinecap="round" />{path.map((point, index) => <circle key={index} cx={point.x} cy={point.y} r="2.5" fill="#8be4c5" />)}</svg><div className="m6-chart-caption"><span>{dateTime(points[0].timestamp)}</span><span>{dateTime(points.at(-1).timestamp)}</span></div></> : <div className="m6-empty"><Activity size={22} />No capture timeline data for this window.</div>}
  </div>;
}

function ScoreMeter({ score, status, tone = "teal" }) {
  const value = score == null ? null : Math.max(0, Math.min(100, Number(score)));
  return <div className={`m6-score-meter ${tone}`}><strong>{value == null ? "N/A" : `${value}`}<small>{value == null ? "" : "/100"}</small></strong>{value != null && <div className="m6-meter-track"><span style={{ width: `${value}%` }} /></div>}<small>{status}</small></div>;
}

export default function AnalyticsDashboardPage() {
  const [tab, setTab] = useState("traffic");
  const [windowMinutes, setWindowMinutes] = useState(60);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState("");
  const [downloadMessage, setDownloadMessage] = useState("");

  const load = useCallback(async () => {
    try {
      const response = await api.get("/analytics-dashboard", { params: { window_minutes: windowMinutes } });
      setData(response.data);
      setError("");
    } catch (err) { setError(getApiError(err)); }
    finally { setLoading(false); }
  }, [windowMinutes]);

  useEffect(() => { load(); const timer = window.setInterval(load, 60000); return () => window.clearInterval(timer); }, [load]);

  const downloadReport = async () => {
    setDownloading(true); setDownloadMessage("");
    try {
      const response = await api.get("/analytics-dashboard/threat-report.xlsx", { params: { window_minutes: windowMinutes }, responseType: "blob" });
      const url = URL.createObjectURL(response.data);
      const link = document.createElement("a");
      link.href = url; link.download = "netshield-threat-intelligence-report.xlsx"; link.click();
      URL.revokeObjectURL(url);
      setDownloadMessage("Combined threat report downloaded.");
    } catch (err) { setError(getApiError(err)); }
    finally { setDownloading(false); }
  };

  const tabs = [
    ["traffic", "Traffic Analytics"],
    ["reports", "Threat Intelligence Reports"],
    ["metrics", "Security Metrics"],
    ["trends", "Attack Trend Monitoring"],
  ];
  const traffic = data?.traffic || {};
  const metrics = data?.metrics || {};
  const prediction = data?.prediction || {};
  const alerts = data?.alerts || [];
  const trends = data?.attack_trends || {};
  const statusClass = (value = "") => String(value).toLowerCase().replaceAll("_", "-");

  return <main className="m6-page">
    <header className="m6-heading"><div><p className="m6-eyebrow">SECURITY OPERATIONS / MODULE 6</p><h1>Analytics Dashboard</h1><p>Traffic interpretation, combined threat reporting, service metrics, and recurring attack windows.</p></div><div className="m6-heading-actions"><label>Traffic window<select value={windowMinutes} onChange={(event) => setWindowMinutes(Number(event.target.value))}>{WINDOWS.map((value) => <option key={value} value={value}>{value} minutes</option>)}</select></label><button className="m6-refresh" onClick={load} disabled={loading}><RefreshCw size={15} /> Refresh</button></div></header>
    {error && <div className="m6-error"><AlertTriangle size={16} />{error}</div>}
    <nav className="m6-tabs" aria-label="Analytics Dashboard sections">{tabs.map(([id, label]) => <button key={id} className={tab === id ? "active" : ""} onClick={() => setTab(id)}>{label}</button>)}</nav>
    {downloadMessage && tab === "reports" && <div className="m6-success">{downloadMessage}</div>}
    {loading && !data ? <div className="m6-loading"><span className="loader" />Loading analytics from existing monitoring data…</div> : data && <>
      {tab === "traffic" && <>
        <section className="m6-traffic-hero"><div className="m6-section-heading"><div><p className="m6-eyebrow">TRAFFIC ANALYTICS</p><h2>Analysis of this traffic</h2><p>Heuristic comparison of the latest five minutes against earlier minutes in the selected capture window.</p></div><Link to="/network-monitoring" className="m6-action-link"><BarChart3 size={15} /> Open full traffic monitoring</Link></div>
          <div className={`m6-traffic-state ${statusClass(data.traffic_analysis.status)}`}><div className="m6-state-mark">{data.traffic_analysis.status === "SPIKE" || data.traffic_analysis.status === "ABNORMAL" ? <AlertTriangle size={21} /> : <ShieldCheck size={21} />}</div><div><small>TRAFFIC ASSESSMENT</small><strong>{String(data.traffic_analysis.status || "INSUFFICIENT_DATA").replaceAll("_", " ")}</strong><p>{data.traffic_analysis.explanation}</p></div></div>
          <div className="m6-inline-stats"><div><small>PACKETS IN WINDOW</small><strong>{number(traffic.packet_count)}</strong></div><div><small>TRAFFIC VOLUME</small><strong>{number(traffic.total_bytes)} bytes</strong></div><div><small>SOURCE / DESTINATION IPS</small><strong>{number(traffic.unique_sources)} / {number(traffic.unique_destinations)}</strong></div><div><small>LATEST RATE</small><strong>{data.traffic_analysis.recent_packets_per_minute ?? 0} packets/min</strong></div></div>
        </section>
        <section className="m6-panel"><div className="m6-panel-heading"><div><h2>Traffic timeline</h2><p>{traffic.interface_name ? `${traffic.interface_name} · capture #${traffic.capture_id}` : "No capture session selected"}</p></div><Activity size={17} /></div><TrafficTimeline points={traffic.timeline} /><p className="m6-method-note">{data.traffic_analysis.formula} This is a traffic-volume heuristic, not proof of an attack. Full protocol charts, endpoints, and packet filters remain in Network Monitoring.</p></section>
        <section className="m6-panel"><div className="m6-panel-heading"><div><h2>Protocol mix</h2><p>Summary from the latest capture session</p></div></div>{traffic.protocols?.length ? <div className="m6-protocol-grid">{traffic.protocols.slice(0, 6).map((item) => <div key={item.protocol}><span>{item.protocol}</span><strong>{number(item.packet_count)} packets</strong><small>{number(item.total_bytes)} bytes</small></div>)}</div> : <div className="m6-empty">Capture traffic to populate protocol analytics.</div>}</section>
      </>}

      {tab === "reports" && <>
        <section className="m6-panel m6-report-banner"><div className="m6-report-icon"><FileSpreadsheet size={22} /></div><div><h2>Combined threat intelligence report</h2><p>Downloads existing Module 4 predictions, Module 5 incidents, Module 3 findings, and attack-time patterns. No new threat data is fabricated.</p></div><button onClick={downloadReport} disabled={downloading}><Download size={16} />{downloading ? "Preparing…" : "Download Excel report"}</button></section>
        <div className="m6-report-cards"><MetricCard icon={Radar} label="PREDICTED FLOWS" value={number(prediction.flow_count)} detail={`Model: ${prediction.status || "unavailable"}`} /><MetricCard icon={ShieldAlert} label="PERSISTED ALERTS" value={number(alerts.length)} detail="Existing incidents across the current database" tone="orange" /><MetricCard icon={Activity} label="ANOMALY FINDINGS" value={number(data.anomaly?.summary?.classified_findings)} detail="Rule-based findings in selected window" tone="purple" /></div>
        <section className="m6-panel"><div className="m6-panel-heading"><div><h2>Latest predicted flows</h2><p>Risk scores and recurrence estimates from Module 4</p></div><Radar size={17} /></div>{prediction.predictions?.length ? <div className="m6-table-wrap"><table className="m6-table"><thead><tr><th>Source</th><th>Destination</th><th>Protocol</th><th>Probability</th><th>Risk</th><th>Repeat estimate</th></tr></thead><tbody>{prediction.predictions.slice(0, 12).map((item, index) => <tr key={`${item.source_ip}-${item.destination_ip}-${index}`}><td>{item.source_ip}:{item.source_port}</td><td>{item.destination_ip}:{item.destination_port}</td><td>{item.protocol}</td><td>{item.attack_probability ?? "—"}%</td><td><span className={`m6-risk ${statusClass(item.likelihood)}`}>{item.risk_score ?? "—"}/100</span></td><td>{item.repeat_probability == null ? "Not enough history" : `${item.repeat_probability}%`}</td></tr>)}</tbody></table></div> : <div className="m6-empty">No scored flows in this prediction window. The report will still include persisted alert and anomaly data.</div>}</section>
        <section className="m6-panel"><div className="m6-panel-heading"><div><h2>Recent real-time incidents</h2><p>Module 5 stored alerts</p></div><Link to="/alert-management" className="m6-action-link">Open Alert Management</Link></div>{alerts.length ? <div className="m6-table-wrap"><table className="m6-table"><thead><tr><th>Incident</th><th>Priority</th><th>Risk</th><th>Status</th><th>Source → Destination</th><th>First seen</th></tr></thead><tbody>{alerts.slice(0, 12).map((item) => <tr key={item.id}><td>#{item.id} · {item.title}</td><td><span className={`m6-risk ${statusClass(item.priority)}`}>{item.priority}</span></td><td>{item.risk_score}/100</td><td>{item.status}</td><td>{item.source_ip || "—"} → {item.destination_ip || "—"}</td><td>{dateTime(item.first_seen)}</td></tr>)}</tbody></table></div> : <div className="m6-empty">No persisted incidents yet.</div>}</section>
      </>}

      {tab === "metrics" && <>
        <div className="m6-score-grid">
          <section className="m6-score-panel"><div className="m6-panel-heading"><div><h2>Threat prediction model accuracy</h2><p>Module 4 stratified holdout result</p></div><Radar size={17} /></div><ScoreMeter score={metrics.model_accuracy?.score} status={metrics.model_accuracy?.status === "MEASURED" ? "Measured from the saved model's evaluation split" : "Train the Module 4 model to measure"} />{prediction.metrics_note && <p className="m6-method-note">{prediction.metrics_note}</p>}</section>
          <section className="m6-score-panel"><div className="m6-panel-heading"><div><h2>Intrusion forecasting accuracy</h2><p>Estimated proxy</p></div><TrendingUp size={17} /></div><ScoreMeter score={metrics.forecast_accuracy?.score} status={metrics.forecast_accuracy?.status === "ESTIMATED_PROXY" ? "Estimated from Module 4 holdout accuracy" : "Train Module 4 to calculate the estimate"} tone="gold" /><p className="m6-method-note">{metrics.forecast_accuracy?.source} Forecast evidence coverage is {metrics.forecast_evidence?.score ?? 0}/100 based on {metrics.forecast_evidence?.observed_days ?? 0} of 30 target observation days.</p></section>
          <section className="m6-score-panel"><div className="m6-panel-heading"><div><h2>Suspicious activity level</h2><p>Selected window · highest finding score</p></div><ShieldAlert size={17} /></div><ScoreMeter score={metrics.suspicious_activity?.score} status={`${number(metrics.suspicious_activity?.finding_count)} rule-based findings`} tone="orange" /><p className="m6-method-note">This is activity severity, not model accuracy. Open Anomaly Detection for explanations.</p></section>
          <section className="m6-score-panel"><div className="m6-panel-heading"><div><h2>Database health</h2><p>Current analytics data source</p></div><Database size={17} /></div><ScoreMeter score={metrics.database_health?.score} status={metrics.database_health?.status || "Unavailable"} /></section>
          <section className="m6-score-panel"><div className="m6-panel-heading"><div><h2>Analytics API health</h2><p>Current dashboard endpoint</p></div><Activity size={17} /></div><ScoreMeter score={metrics.api_health?.score} status={metrics.api_health?.status || "Unavailable"} /></section>
        </div>
        <section className="m6-panel"><div className="m6-panel-heading"><div><h2>API and data-source availability</h2><p>Availability in this analytics snapshot</p></div></div><div className="m6-source-grid">{Object.entries(metrics.api_components || {}).map(([name, status]) => <div key={name}><span className={`m6-source-dot ${statusClass(status)}`} /><span>{name}</span><strong>{status.replaceAll("_", " ")}</strong></div>)}{Object.entries(metrics.data_sources || {}).map(([name, status]) => <div key={`data-${name}`}><span className={`m6-source-dot ${statusClass(status)}`} /><span>{name.replaceAll("_", " ")} data</span><strong>{status.replaceAll("_", " ")}</strong></div>)}</div></section>
      </>}

      {tab === "trends" && <>
        <section className="m6-panel m6-trend-intro"><div><p className="m6-eyebrow">ATTACK TREND MONITORING · LAST {trends.lookback_days || 90} DAYS</p><h2>Recurring threat windows</h2><p>Groups stored alert and analyst-report timestamps by weekday and hour. A pattern is marked recurring after activity on at least two separate dates.</p></div><div className="m6-trend-total"><strong>{trends.recurring_pattern_count || 0}</strong><small>recurring windows</small></div></section>
        {trends.patterns?.length ? <section className="m6-panel"><div className="m6-panel-heading"><div><h2>Time windows with observed activity</h2><p>Bars show incident and suspicious-report records in each weekday/hour bucket.</p></div><Clock3 size={17} /></div><div className="m6-trend-list">{trends.patterns.map((item) => { const total = item.alert_count + item.analyst_report_count; const max = Math.max(1, ...trends.patterns.map((pattern) => pattern.alert_count + pattern.analyst_report_count)); return <article key={`${item.weekday}-${item.hour}`}><div className="m6-trend-label"><strong>{item.day}</strong><span>{item.window}</span><small>{item.active_days} active date(s) · {item.high_priority_count} high alerts · {item.analyst_report_count} analyst reports</small></div><div className="m6-trend-track"><span className={item.recurring ? "recurring" : ""} style={{ width: `${Math.max(5, total / max * 100)}%` }} /></div><b>{total}{item.recurring && <em>REPEATS</em>}</b></article>; })}</div></section> : <section className="m6-panel m6-empty-state"><Clock3 size={26} /><h2>No attack-time pattern yet</h2><p>Trend analysis needs persisted alerts or suspicious-activity reports on at least two separate dates in the same weekday/hour window. Keep capture and reporting active to build history.</p></section>}
        <p className="m6-method-note">{trends.method} Times use the timezone stored by the application/database. This is historical clustering, not a prediction that an attack will occur.</p>
      </>}
    </>}
    <footer className="m6-footer">Snapshot generated {dateTime(data?.generated_at)} · API refreshes every minute. Prediction and anomaly accuracy are not inferred from risk scores.</footer>
  </main>;
}
