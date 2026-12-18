import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { getPredictions } from "../api/prediction";
import "./IntrusionPrediction.css";

const number = (v) => Number(v || 0).toLocaleString();
const pct = (v) => `${Number(v || 0).toFixed(1)}%`;
const riskClass = (v) => String(v || "low").toLowerCase();
const probability = (item) => Math.max(0, Math.min(100, Number(item.attack_probability || 0) * 100));
const score = (item) => Math.max(0, Math.min(100, Number(item.risk_score ?? probability(item))));
const riskLevel = (item) => {
  const level = String(item.risk_level || "").toLowerCase();
  if (["critical", "high", "medium", "low"].includes(level)) return level;
  const s = score(item);
  return s >= 80 ? "critical" : s >= 60 ? "high" : s >= 35 ? "medium" : "low";
};
const tabs = [
  ["threats", "Threat Prediction", "01"],
  ["probability", "Attack Probability", "02"],
  ["risk", "Risk Scoring", "03"],
  ["forecast", "Intrusion Forecasting", "04"],
];

function Panel({ eyebrow, title, right, children, className = "" }) {
  return <section className={`ip-panel ${className}`}><div className="ip-panel-heading"><div><span className="ip-kicker">{eyebrow}</span><h2>{title}</h2></div>{right}</div>{children}</section>;
}
function Empty({ title = "No captured flows available", children }) {
  return <div className="ip-empty"><span className="ip-empty-symbol">⌁</span><strong>{title}</strong><p>{children || "Start an authorized packet-capture session, generate network traffic, and refresh this dashboard."}</p></div>;
}
function BarChart({ items, max = 100, suffix = "%" }) {
  return <div className="ip-bars">{items.map((it) => <div className="ip-bar-row" key={it.label}><span>{it.label}</span><div className="ip-bar-track"><i style={{ width: `${Math.max(0, Math.min(100, (it.value / (max || 1)) * 100))}%`, background: it.color }} /></div><b>{Number(it.value || 0).toFixed(suffix === "%" ? 1 : 0)}{suffix}</b></div>)}</div>;
}
function Donut({ values }) {
  const total = values.reduce((a, x) => a + x.value, 0);
  let cursor = 0;
  const colors = values.map((x) => {
    const start = cursor; cursor += total ? x.value / total * 100 : 0;
    return `${x.color} ${start}% ${cursor}%`;
  });
  return <div className="ip-donut-wrap"><div className="ip-donut" style={{ background: total ? `conic-gradient(${colors.join(",")})` : "#1b3458" }}><div><strong>{number(total)}</strong><span>flows</span></div></div><div className="ip-donut-legend">{values.map((x) => <div key={x.label}><i style={{ background: x.color }} /><span>{x.label}</span><b>{number(x.value)}</b></div>)}</div></div>;
}
function FlowTable({ rows, showRisk = true }) {
  if (!rows.length) return <Empty />;
  return <div className="ip-table-wrap"><table className="ip-table"><thead><tr><th>Source IP</th><th>Destination IP</th><th>Protocol</th><th>Packets</th><th>Prediction</th><th>Attack probability</th>{showRisk && <th>Risk score</th>}</tr></thead><tbody>{rows.map((item, i) => <tr key={`${item.source_ip}-${item.destination_ip}-${i}`}><td className="ip-mono">{item.source_ip || "—"}</td><td className="ip-mono">{item.destination_ip || "—"}</td><td>{item.transport || "—"}</td><td>{number(item.packet_count)}</td><td><span className={`ip-prediction ${String(item.prediction).toLowerCase() === "attack" ? "is-attack" : "is-benign"}`}>{item.prediction || "—"}</span></td><td><div className="ip-probability"><span><i style={{ width: `${probability(item)}%` }} /></span><b>{pct(probability(item))}</b></div></td>{showRisk && <td><span className={`ip-risk risk-${riskClass(riskLevel(item))}`}>{riskLevel(item).toUpperCase()} · {score(item).toFixed(0)}</span></td>}</tr>)}</tbody></table></div>;
}
function ForecastChart({ baseline, sampleCount }) {
  const points = Array.from({ length: 7 }, (_, i) => ({ label: i === 0 ? "Now" : `+${i * 2}h`, value: Math.max(0, Math.min(100, baseline * (1 + (i * 0.012))) ) }));
  const coords = points.map((p, i) => `${35 + i * 105},${150 - p.value * 1.15}`).join(" ");
  return <div className="ip-forecast-chart"><svg viewBox="0 0 700 190" role="img" aria-label="Snapshot-based risk outlook"><defs><linearGradient id="ipForecastFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#4b9cff" stopOpacity=".32"/><stop offset="100%" stopColor="#4b9cff" stopOpacity="0"/></linearGradient></defs>{[35,80,125,170].map(y => <line key={y} x1="28" x2="670" y1={y} y2={y} stroke="#203b62" strokeDasharray="4 5"/>)}<polygon points={`35,170 ${coords} 665,170`} fill="url(#ipForecastFill)"/><polyline points={coords} fill="none" stroke="#64b5ff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"/>{points.map((p,i)=><g key={p.label}><circle cx={35+i*105} cy={150-p.value*1.15} r="4.5" fill="#8bd0ff" stroke="#0d2042" strokeWidth="2"/><text x={35+i*105} y="185" textAnchor="middle" fill="#8fa9ce" fontSize="11">{p.label}</text></g>)}</svg><div className="ip-chart-caption">Illustrative 12-hour exposure outlook · based on the current prediction snapshot ({number(sampleCount)} flows), not a separately trained time-series model.</div></div>;
}

export default function IntrusionPrediction({ initialTab = "threats" }) {
  const navigate = useNavigate();
  const [hours, setHours] = useState(1);
  const [activeTab, setActiveTab] = useState(initialTab);
  useEffect(() => setActiveTab(initialTab), [initialTab]);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [updatedAt, setUpdatedAt] = useState(null);

  const load = useCallback(async (showLoading = false) => {
    if (showLoading) setLoading(true);
    try {
      const response = await getPredictions(hours, 10000);
      setData(response.data); setError(""); setUpdatedAt(new Date());
    } catch (err) {
      setError(err.response?.data?.detail || "Unable to load predictions. Check that the backend is running.");
    } finally { setLoading(false); }
  }, [hours]);

  useEffect(() => {
    load(true);
    const timer = window.setInterval(() => { if (!document.hidden) load(false); }, 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  const results = data?.results || [];
  const stats = useMemo(() => {
    const attacks = results.filter(x => String(x.prediction).toLowerCase() === "attack").length;
    const benign = Math.max(0, results.length - attacks);
    const levels = ["critical", "high", "medium", "low"].map(level => ({ level, value: results.filter(x => riskLevel(x) === level).length }));
    const avgProbability = results.length ? results.reduce((a,x) => a + probability(x), 0) / results.length : 0;
    const avgRisk = results.length ? results.reduce((a,x) => a + score(x), 0) / results.length : 0;
    const buckets = [{label:"0–20",min:0,max:20},{label:"21–40",min:20,max:40},{label:"41–60",min:40,max:60},{label:"61–80",min:60,max:80},{label:"81–100",min:80,max:101}].map(b => ({label:b.label,value:results.filter(x=>probability(x)>=b.min && probability(x)<b.max).length}));
    return { attacks, benign, levels, avgProbability, avgRisk, buckets };
  }, [results]);
  const ranked = useMemo(() => [...results].sort((a,b) => probability(b)-probability(a)), [results]);
  const topRisks = useMemo(() => [...results].sort((a,b) => score(b)-score(a)).slice(0,8), [results]);

  return <main className="ip-page">
    <header className="ip-header"><div><div className="ip-eyebrow"><span className="ip-live-dot"/> MODULE 04 · AI SECURITY INTELLIGENCE</div><h1>Intrusion Prediction</h1><p>Predictive network-flow intelligence, probability analysis and risk outlook.</p></div><div className="ip-actions"><label className="ip-window"><span>Observation window</span><select value={hours} onChange={e=>setHours(Number(e.target.value))}><option value={1}>Last 1 hour</option><option value={6}>Last 6 hours</option><option value={24}>Last 24 hours</option></select></label><button className="ip-refresh" onClick={()=>load(true)} disabled={loading}>{loading ? "Refreshing…" : "↻ Refresh"}</button></div></header>
    {error && <div className="ip-error">{error}</div>}
    <section className="ip-stats"><article className="ip-stat"><span>PACKETS ANALYZED</span><strong>{number(data?.packets_analyzed)}</strong><small>Captured packet records</small></article><article className="ip-stat"><span>FLOWS ANALYZED</span><strong>{number(data?.flows_analyzed)}</strong><small>Bidirectional network flows</small></article><article className="ip-stat ip-stat-alert"><span>ATTACKS PREDICTED</span><strong>{number(stats.attacks)}</strong><small>Potential attack classifications</small></article><article className="ip-stat ip-stat-safe"><span>AVERAGE ATTACK PROBABILITY</span><strong>{pct(stats.avgProbability)}</strong><small>Across analyzed flows</small></article></section>
    <nav className="ip-tabs" aria-label="Intrusion prediction sections">{tabs.map(([id,label,num])=><button key={id} className={activeTab===id?"active":""} onClick={()=>{setActiveTab(id);navigate(`/intrusion-prediction/${({threats:"threat-prediction",probability:"attack-probability",risk:"risk-scoring",forecast:"forecasting"})[id]}`)}}><span>{num}</span>{label}</button>)}</nav>
    {loading && !data ? <section className="ip-panel"><Empty title="Loading threat intelligence…"/></section> : results.length===0 ? <section className="ip-panel"><Empty>{data?.message || "No captured packets were found in this observation window. Start an authorized capture session and generate traffic to populate all four analysis tabs."}</Empty></section> : <>
      {activeTab === "threats" && <div className="ip-tab-content"><div className="ip-grid"><Panel eyebrow="LIVE CLASSIFICATION" title="Threat landscape" right={<span className="ip-model-pill">{results[0]?.model_name || "ML model"}</span>}><Donut values={[{label:"Potential attacks",value:stats.attacks,color:"#f16b7c"},{label:"Benign flows",value:stats.benign,color:"#3bd2a5"}]}/><div className="ip-mini-metrics"><div><span>Attack ratio</span><b>{pct(results.length?stats.attacks/results.length*100:0)}</b></div><div><span>Decision threshold</span><b>{pct(Number(results[0]?.threshold ?? .2)*100)}</b></div></div></Panel><Panel eyebrow="MODEL MONITOR" title="Prediction service"><div className="ip-status-row"><span>Service status</span><b className={error?"ip-text-red":"ip-text-green"}>{error?"Unavailable":"Connected"}</b></div><div className="ip-status-row"><span>Observation window</span><b>Last {hours} hour{hours>1?"s":""}</b></div><div className="ip-status-row"><span>Flows processed</span><b>{number(results.length)}</b></div><div className="ip-status-row"><span>Last updated</span><b>{updatedAt?.toLocaleTimeString() || "—"}</b></div><p className="ip-note">A prediction is an ML estimate for investigation, not confirmation of a security incident.</p></Panel></div><Panel eyebrow="FLOW-LEVEL INTELLIGENCE" title="Highest-priority threat predictions" right={<span className="ip-count">{results.length} FLOWS</span>}><FlowTable rows={ranked.slice(0,30)}/></Panel></div>}
      {activeTab === "probability" && <div className="ip-tab-content"><div className="ip-grid"><Panel eyebrow="PROBABILITY DISTRIBUTION" title="Attack probability bands"><BarChart items={stats.buckets.map((b,i)=>({...b,color:["#36c99a","#75c99a","#f0c56c","#f49a62","#ed657d"][i]}))} max={Math.max(1,...stats.buckets.map(x=>x.value))} suffix=""/><p className="ip-chart-caption">Number of observed flows in each model probability interval.</p></Panel><Panel eyebrow="MODEL CONFIDENCE" title="Probability summary"><div className="ip-big-number">{pct(stats.avgProbability)}</div><p className="ip-muted">Mean predicted attack probability across the current observation window.</p><div className="ip-status-row"><span>Highest probability</span><b>{pct(Math.max(...results.map(probability)))}</b></div><div className="ip-status-row"><span>Flows above 80%</span><b>{number(results.filter(x=>probability(x)>=80).length)}</b></div><div className="ip-status-row"><span>Classification threshold</span><b>{pct(Number(results[0]?.threshold ?? .2)*100)}</b></div></Panel></div><Panel eyebrow="PROBABILITY RANKING" title="Top attack-probability flows"><FlowTable rows={ranked.slice(0,30)} showRisk={false}/></Panel></div>}
      {activeTab === "risk" && <div className="ip-tab-content"><div className="ip-grid"><Panel eyebrow="RISK DISTRIBUTION" title="Risk severity breakdown"><Donut values={stats.levels.map((x,i)=>({label:x.level.toUpperCase(),value:x.value,color:["#e95f78","#f29a62","#e9c66c","#3bc99d"][i]}))}/></Panel><Panel eyebrow="AGGREGATE RISK" title="Network risk index"><div className="ip-risk-gauge"><div className="ip-gauge-ring" style={{"--risk":`${stats.avgRisk*3.6}deg`}}><div><strong>{stats.avgRisk.toFixed(0)}</strong><span>/ 100</span></div></div><span className={`ip-risk risk-${stats.avgRisk>=80?"critical":stats.avgRisk>=60?"high":stats.avgRisk>=35?"medium":"low"}`}>{stats.avgRisk>=80?"CRITICAL":stats.avgRisk>=60?"HIGH":stats.avgRisk>=35?"MEDIUM":"LOW"} AVERAGE</span></div><p className="ip-chart-caption">Average flow risk score derived from the model's attack probability / backend risk score.</p></Panel></div><Panel eyebrow="PRIORITIZED INVESTIGATION" title="Highest risk network flows"><FlowTable rows={topRisks}/></Panel></div>}
      {activeTab === "forecast" && <div className="ip-tab-content"><div className="ip-grid"><Panel eyebrow="EXPOSURE OUTLOOK" title="12-hour risk projection"><ForecastChart baseline={stats.avgRisk} sampleCount={results.length}/></Panel><Panel eyebrow="CURRENT BASELINE" title="Forecast inputs"><div className="ip-forecast-kpis"><div><span>Current risk index</span><b>{stats.avgRisk.toFixed(1)} / 100</b></div><div><span>Attack-classified flows</span><b>{number(stats.attacks)}</b></div><div><span>Observed sample size</span><b>{number(results.length)} flows</b></div><div><span>Observation window</span><b>{hours} hour{hours>1?"s":""}</b></div></div><p className="ip-note">This is a transparent baseline scenario extrapolation from the current snapshot. A validated time-series forecasting model requires timestamped historical prediction records over multiple windows.</p></Panel></div><Panel eyebrow="RECOMMENDED INVESTIGATION QUEUE" title="Flows to review before escalation"><FlowTable rows={topRisks.slice(0,10)}/></Panel></div>}
    </>}
    <footer className="ip-footnote">Predictions are model estimates, not confirmed incidents. Live packet-size features use stored frame lengths as approximations of CICFlowMeter packet lengths. Dashboard refreshes every 15 seconds while the page is visible.</footer>
  </main>;
}
