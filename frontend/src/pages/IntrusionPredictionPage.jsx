import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  Database,
  Gauge,
  Radar,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Target,
  TrendingUp,
} from "lucide-react";

import { useAuth } from "../context/AuthContext";
import api, { getApiError } from "../services/api";
import "./IntrusionPredictionPage.css";

const SECTIONS = [
  { id: "prediction", label: "Threat Prediction", icon: BrainCircuit },
  { id: "probability", label: "Attack Probability", icon: Target },
  { id: "risk", label: "Risk Scoring", icon: Gauge },
  { id: "forecast", label: "Intrusion Forecast", icon: TrendingUp },
];

const WINDOWS = [15, 30, 60, 120];

function formatNumber(value) {
  return Number(value || 0).toLocaleString();
}

function formatPercent(value) {
  if (value === null || value === undefined) return "—";
  return `${(Number(value) * 100).toFixed(3)}%`;
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function modelStatusLabel(status) {
  return ({
    TRAINED: "Model trained",
    READY_TO_TRAIN: "Dataset ready",
    DATASET_UNAVAILABLE: "Dataset unavailable",
    DEPENDENCIES_MISSING: "Install ML dependencies",
    MODEL_ARTIFACT_ERROR: "Model needs attention",
  })[status] || status || "Checking model";
}

function Metric({ label, value, hint }) {
  return (
    <div className="ip-metric">
      <span>{label}</span>
      <strong>{value}</strong>
      {hint && <small>{hint}</small>}
    </div>
  );
}

function PredictionRank({ item, index }) {
  const score = item.risk_score ?? 0;
  return (
    <article className="ip-prediction-rank">
      <span className="ip-rank-number">{String(index + 1).padStart(2, "0")}</span>
      <div className="ip-rank-main">
        <strong>{item.source_ip} <span>→</span> {item.destination_ip}</strong>
        <small>Port {item.destination_port || "unknown"} · {formatNumber(item.packet_count)} packets · protocol {item.protocol_code}</small>
        <div className="ip-rank-track"><span style={{ width: `${score}%` }} /></div>
      </div>
      <div className="ip-rank-score"><strong>{item.attack_probability?.toFixed(1) ?? "—"}%</strong><span>ATTACK ESTIMATE</span></div>
    </article>
  );
}

function ProbabilityDistribution({ items }) {
  const bins = items || [];
  const maximum = Math.max(1, ...bins.map((bin) => bin.count));
  return (
    <div className="ip-probability-chart" role="img" aria-label="Flow counts by estimated attack probability range">
      {bins.map((bin) => (
        <div className="ip-probability-bin" key={bin.range}>
          <span>{bin.range}</span>
          <div><i style={{ width: `${Math.max(bin.count ? 2 : 0, (bin.count / maximum) * 100)}%` }} /></div>
          <strong>{formatNumber(bin.count)}</strong>
        </div>
      ))}
    </div>
  );
}

function RiskScoreTable({ predictions }) {
  const rows = predictions.filter((item) => item.risk_score !== null);
  if (!rows.length) return <div className="ip-empty"><Gauge size={25} /><strong>No scored flows yet</strong><span>Record packets in Network Monitoring, then refresh this section.</span></div>;
  return (
    <div className="ip-risk-table-wrap">
      <div className="ip-risk-table ip-risk-table-head"><span>FLOW</span><span>PACKETS</span><span>ATTACK ESTIMATE</span><span>RISK SCORE</span></div>
      {rows.slice(0, 100).map((item, index) => (
        <div className="ip-risk-table ip-risk-table-row" key={`${item.source_ip}-${item.destination_ip}-${item.destination_port}-${index}`}>
          <div><strong>{item.source_ip} → {item.destination_ip}</strong><small>Port {item.destination_port || "unknown"} · protocol {item.protocol_code}</small></div>
          <span>{formatNumber(item.packet_count)}</span>
          <span>{item.attack_probability?.toFixed(1) ?? "—"}%</span>
          <div className="ip-score-cell"><strong>{item.risk_score}/100</strong><i><span style={{ width: `${item.risk_score}%` }} /></i><small>{item.risk_band || item.likelihood}</small></div>
        </div>
      ))}
    </div>
  );
}

function ActivityTrend({ history }) {
  const points = history?.points || [];
  if (!points.length) return <div className="ip-empty"><TrendingUp size={25} /><strong>No daily history yet</strong><span>Captured traffic will populate this trend over time.</span></div>;
  const plot = { left: 44, right: 760, top: 24, bottom: 205 };
  const maxValue = Math.max(1, ...points.map((point) => point.packet_count), history?.next_active_day_packet_estimate || 0);
  const xFor = (index) => points.length === 1 ? (plot.left + plot.right) / 2 : plot.left + (index / (points.length - 1)) * (plot.right - plot.left - (history?.next_active_day_packet_estimate === null ? 0 : 44));
  const yFor = (value) => plot.bottom - (Number(value) / maxValue) * (plot.bottom - plot.top);
  const coords = points.map((point, index) => `${xFor(index)},${yFor(point.packet_count)}`).join(" ");
  const last = points.at(-1);
  const forecastX = Math.min(plot.right, xFor(points.length - 1) + 44);
  const forecastY = history?.next_active_day_packet_estimate === null ? null : yFor(history.next_active_day_packet_estimate);
  return (
    <div className="ip-trend-card">
      <div className="ip-trend-heading"><div><strong>Daily captured packet volume</strong><span>Observed network days in the last {history.lookback_days} days</span></div><span className="ip-trend-legend"><i />Observed <i className="forecast" />Estimate</span></div>
      <svg className="ip-trend-svg" viewBox="0 0 800 250" role="img" aria-label="Daily packet volume and next active day estimate">
        {[0, 1, 2, 3].map((line) => {
          const y = plot.top + line * ((plot.bottom - plot.top) / 3);
          return <g key={line}><line x1={plot.left} y1={y} x2={plot.right} y2={y} className="ip-grid-line" /><text x="4" y={y + 4} className="ip-axis-label">{formatNumber(Math.round(maxValue * (1 - line / 3)))}</text></g>;
        })}
        {points.length > 1 && <polyline points={coords} className="ip-trend-line" />}
        {points.map((point, index) => <circle key={point.day} cx={xFor(index)} cy={yFor(point.packet_count)} r="4" className="ip-trend-point"><title>{point.day}: {formatNumber(point.packet_count)} packets</title></circle>)}
        {forecastY !== null && points.length >= 3 && <><line x1={xFor(points.length - 1)} y1={yFor(last.packet_count)} x2={forecastX} y2={forecastY} className="ip-forecast-line" /><circle cx={forecastX} cy={forecastY} r="5" className="ip-forecast-point"><title>Next active day estimate: {formatNumber(history.next_active_day_packet_estimate)} packets</title></circle></>}
        <text x={plot.left} y="232" className="ip-axis-label">{points[0].day.slice(5, 10)}</text>
        <text x={plot.right - 10} y="232" className="ip-axis-label" textAnchor="end">{last.day.slice(5, 10)}</text>
        {forecastY !== null && points.length >= 3 && <text x={forecastX} y="232" className="ip-axis-label" textAnchor="middle">NEXT</text>}
      </svg>
      <div className="ip-forecast-caption"><span>{history.estimate_method}</span><strong>{history.next_active_day_packet_estimate === null ? "Three observed days are needed for an estimate" : `Next active day baseline: about ${formatNumber(history.next_active_day_packet_estimate)} packets`}</strong></div>
    </div>
  );
}

function ModelMetrics({ model }) {
  const metrics = model?.metrics;
  if (!metrics) return null;
  const matrix = metrics.confusion_matrix || {};
  return (
    <div className="ip-model-results">
      <div className="ip-metric-grid">
        <Metric label="ACCURACY" value={formatPercent(metrics.accuracy)} />
        <Metric label="PRECISION · ATTACK" value={formatPercent(metrics.precision_attack)} />
        <Metric label="RECALL · ATTACK" value={formatPercent(metrics.recall_attack)} />
        <Metric label="F1 · ATTACK" value={formatPercent(metrics.f1_attack)} />
        <Metric label="FALSE POSITIVE RATE" value={formatPercent(metrics.false_positive_rate)} />
      </div>
      <div className="ip-confusion">
        <strong>Confusion matrix</strong>
        <span>Actual benign · correctly identified: {formatNumber(matrix.true_benign)}</span>
        <span>Actual benign · flagged as attack: {formatNumber(matrix.false_attack_alarm)}</span>
        <span>Actual attack · missed: {formatNumber(matrix.missed_attack)}</span>
        <span>Actual attack · detected: {formatNumber(matrix.detected_attack)}</span>
      </div>
      <p className="ip-footnote">{model.evaluation_note}</p>
    </div>
  );
}

export default function IntrusionPredictionPage() {
  const { user } = useAuth();
  const isAdministrator = user?.roles?.includes("Administrator");
  const [windowMinutes, setWindowMinutes] = useState(60);
  const [activeSection, setActiveSection] = useState("prediction");
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadAnalysis = useCallback(async (refresh = false) => {
    if (refresh) setRefreshing(true);
    else setLoading(true);
    try {
      const response = await api.get("/intrusion-prediction/analysis", {
        params: { window_minutes: windowMinutes },
      });
      setAnalysis(response.data);
      setError("");
    } catch (requestError) {
      setError(getApiError(requestError));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [windowMinutes]);

  useEffect(() => {
    loadAnalysis();
  }, [loadAnalysis]);

  const predictions = analysis?.predictions || [];
  const scored = useMemo(() => predictions.filter((item) => item.risk_score !== null), [predictions]);
  const highRiskCount = Number(analysis?.risk_distribution?.HIGH || 0) + Number(analysis?.risk_distribution?.CRITICAL_REVIEW || 0);
  const criticalItems = scored.filter((item) => item.risk_score >= 95);
  const topPredictions = scored.slice(0, 5);
  const model = analysis?.model_status;
  const dataset = analysis?.dataset_status;

  const train = async () => {
    setTraining(true);
    setNotice("");
    setError("");
    try {
      const result = await api.post("/intrusion-prediction/model/train", {}, { timeout: 0 });
      setNotice(`Training completed on ${formatNumber(result.data.sample_rows_used)} sampled rows. Evaluation metrics are ready.`);
      await loadAnalysis(true);
    } catch (requestError) {
      setError(getApiError(requestError));
    } finally {
      setTraining(false);
    }
  };

  return (
    <div className="ip-page">
      <header className="ip-header">
        <div>
          <p className="page-eyebrow">PREDICTIVE SECURITY</p>
          <h1>Intrusion Prediction</h1>
          <p className="page-description">Estimate attack likelihood from captured network-flow metadata and review how often similar activity has returned.</p>
        </div>
        <div className="ip-header-actions">
          <label className="ip-window-select">
            <Clock3 size={17} />
            <select value={windowMinutes} onChange={(event) => setWindowMinutes(Number(event.target.value))} aria-label="Prediction observation window">
              {WINDOWS.map((value) => <option key={value} value={value}>{value < 60 ? `${value} minutes` : `${value / 60} hour${value > 60 ? "s" : ""}`}</option>)}
            </select>
          </label>
          <button className="ip-refresh-button" onClick={() => loadAnalysis(true)} disabled={refreshing || loading}>
            <RefreshCw size={16} className={refreshing ? "ip-spin" : ""} /> Refresh
          </button>
        </div>
      </header>

      {error && <div className="ip-message error"><AlertTriangle size={17} />{error}</div>}
      {notice && <div className="ip-message success"><CheckCircle2 size={17} />{notice}</div>}
      {analysis?.packet_limit_reached && <div className="ip-message info"><Activity size={17} />This view reached its {formatNumber(250000)}-packet analysis limit. Narrow the time window for a more complete view.</div>}

      {criticalItems.length > 0 && (
        <section className="ip-critical-banner" aria-live="polite">
          <ShieldAlert size={21} />
          <div><strong>{criticalItems.length} flow{criticalItems.length === 1 ? "" : "s"} scored 95/100 or higher</strong><span>Review the evidence, check affected account passwords, and inspect relevant access point configuration.</span></div>
        </section>
      )}

      <section className="ip-overview-grid">
        <Metric label="FLOWS ANALYZED" value={loading ? "…" : formatNumber(analysis?.flows_analyzed)} hint={`${formatNumber(analysis?.packets_analyzed)} packets · ${windowMinutes} minute window`} />
        <Metric label="SCORED FLOWS" value={loading ? "…" : formatNumber(analysis?.scored_flows)} hint={model?.status === "TRAINED" ? "Model output available" : "Train a model to score live flows"} />
        <Metric label="HIGH LIKELIHOOD" value={loading ? "…" : formatNumber(highRiskCount)} hint="70/100 and above" />
        <Metric label="MODEL STATUS" value={loading ? "…" : modelStatusLabel(model?.status)} hint={model?.trained_at ? `Trained ${formatTime(model.trained_at)}` : "Dataset and training status"} />
      </section>

      <nav className="ip-section-nav" aria-label="Intrusion prediction sections">
        {SECTIONS.map(({ id, label, icon: Icon }, index) => (
          <button className={activeSection === id ? "active" : ""} key={id} onClick={() => setActiveSection(id)} aria-pressed={activeSection === id}>
            <span className="ip-tab-number">0{index + 1}</span><Icon size={18} /><span>{label}</span>
          </button>
        ))}
      </nav>

      {loading && !analysis ? (
        <div className="ip-loading"><span className="loader" />Loading prediction data…</div>
      ) : (
        <>
          {activeSection === "prediction" && <section className="ip-section" id="ip-section-prediction">
            <div className="ip-section-heading"><div><span>01 · LIVE MODEL OUTPUT</span><h2>Threat Prediction</h2><p>Current model-ranked flows appear first. Dataset and evaluation details support the predictions rather than replace them.</p></div><BrainCircuit size={24} /></div>
            <div className="ip-prediction-overview"><div><span>MODEL</span><strong>{modelStatusLabel(model?.status)}</strong></div><div><span>FLOWS SCORED</span><strong>{formatNumber(analysis?.scored_flows)}</strong></div><div><span>HIGH / CRITICAL</span><strong>{formatNumber(highRiskCount)}</strong></div><div><span>TRAINED</span><strong>{model?.trained_at ? formatTime(model.trained_at) : "—"}</strong></div></div>
            <div className="ip-subheading"><div><h3>Highest estimated attack probability</h3><p>Live flow predictions from the selected observation window</p></div><span>TOP {topPredictions.length}</span></div>
            {topPredictions.length ? <div className="ip-prediction-ranks">{topPredictions.map((item, index) => <PredictionRank key={`${item.source_ip}-${item.destination_ip}-${item.destination_port}-${index}`} item={item} index={index} />)}</div> : <div className="ip-empty"><BrainCircuit size={25} /><strong>{model?.status === "TRAINED" ? "No flows to rank" : "Prediction model is not ready"}</strong><span>{model?.status === "TRAINED" ? "Capture network traffic, then refresh to rank its flows." : "Check the local dataset and train the model as an Administrator."}</span></div>}
            <div className="ip-status-grid">
              <article className="ip-status-card">
                <div className="ip-card-title"><Database size={18} /><strong>Dataset preprocessing</strong></div>
                <span className={`ip-status-pill ${dataset?.ready_for_training ? "ready" : "missing"}`}>{dataset?.ready_for_training ? "FEATURES VALIDATED" : "DATASET CHECK NEEDED"}</span>
                <p>{dataset?.message || "Checking the configured CSV dataset."}</p>
                <div className="ip-status-detail"><span>File</span><strong>{dataset?.dataset_name || "Not found"}</strong></div>
                <div className="ip-status-detail"><span>Size</span><strong>{dataset?.size_bytes ? `${(dataset.size_bytes / 1024 ** 2).toFixed(1)} MB` : "—"}</strong></div>
                <div className="ip-status-detail"><span>Live-compatible fields</span><strong>{dataset?.missing_columns?.length ? `${dataset.missing_columns.length} missing` : `${dataset?.required_columns?.length || 0} checked`}</strong></div>
                {dataset?.missing_columns?.length > 0 && <small className="ip-missing-columns">Missing: {dataset.missing_columns.join(", ")}</small>}
              </article>
              <article className="ip-status-card">
                <div className="ip-card-title"><Sparkles size={18} /><strong>Model evaluation</strong></div>
                <span className={`ip-status-pill ${model?.status === "TRAINED" ? "ready" : "pending"}`}>{modelStatusLabel(model?.status).toUpperCase()}</span>
                <p>{model?.message || "A held-out evaluation split reports attack-class performance."}</p>
                {model?.algorithm && <div className="ip-status-detail"><span>Algorithm</span><strong>{model.algorithm}</strong></div>}
                {model?.sample_rows_used && <div className="ip-status-detail"><span>Rows sampled</span><strong>{formatNumber(model.sample_rows_used)}</strong></div>}
                {model?.attack_labels?.length > 0 && <div className="ip-status-detail"><span>Attack labels in extract</span><strong>{model.attack_labels.join(", ")}</strong></div>}
                {isAdministrator && (
                  <button className="ip-train-button" disabled={training || !dataset?.ready_for_training} onClick={train}>
                    {training ? <><RefreshCw size={16} className="ip-spin" /> Training model…</> : <><BrainCircuit size={16} /> {model?.status === "TRAINED" ? "Retrain model" : "Train prediction model"}</>}
                  </button>
                )}
                {!isAdministrator && model?.status !== "TRAINED" && <small className="ip-permission-note">An Administrator can train the model after the dataset check passes.</small>}
              </article>
            </div>
            <details className="ip-evaluation-details"><summary>Training setup and evaluation metrics</summary><ModelMetrics model={model} /></details>
          </section>}

          {activeSection === "probability" && <section className="ip-section" id="ip-section-probability">
            <div className="ip-section-heading"><div><span>02 · CLASSIFIER OUTPUT</span><h2>Attack Probability</h2><p>The model estimates whether each observed flow resembles the attack-labeled examples in the selected dataset extract.</p></div><Target size={24} /></div>
            <div className="ip-formula-card"><strong>Probability output</strong><code>attack_probability = RandomForest.predict_proba(flow_features)[Attack]</code><span>Each bar counts captured flows in that estimated probability range. Results describe this model and dataset, not verified ground truth for your network.</span></div>
            {scored.length ? <ProbabilityDistribution items={analysis?.probability_distribution} /> : <div className="ip-empty"><Target size={25} /><strong>{model?.status === "TRAINED" ? "No flows in this observation window" : "No prediction scores yet"}</strong><span>{model?.status === "TRAINED" ? "Start or continue a packet capture and refresh this page." : "Confirm the dataset, then train the model to enable attack-probability scoring."}</span></div>}
          </section>}

          {activeSection === "risk" && <section className="ip-section" id="ip-section-risk">
            <div className="ip-section-heading"><div><span>03 · EXPLAINABLE SCALE</span><h2>Risk Scoring</h2><p>Risk score is a 0–100 display of the model’s estimated attack probability.</p></div><Gauge size={24} /></div>
            <div className="ip-risk-formula"><span>FORMULA</span><code>risk_score = round(attack_probability × 100)</code><strong>Example: 0.82 × 100 = 82/100 (High). The table below shows scores for captured flows.</strong></div>
            <div className="ip-subheading"><div><h3>Scores from analyzed traffic</h3><p>Each row is a bidirectional flow assembled from captured packet metadata.</p></div><span>{formatNumber(analysis?.scored_flows)} SCORED</span></div>
            <RiskScoreTable predictions={predictions} />
            <div className="ip-risk-bands">
              <div className="low"><span>LOW</span><strong>0–39</strong><small>Lower estimated attack likelihood</small></div>
              <div className="medium"><span>MEDIUM</span><strong>40–69</strong><small>Review supporting flow evidence</small></div>
              <div className="high"><span>HIGH</span><strong>70–94</strong><small>Prioritize analyst review</small></div>
              <div className="critical"><span>CRITICAL REVIEW</span><strong>95–100</strong><small>Check passwords and access point configuration</small></div>
            </div>
            <div className="ip-method-note"><AlertTriangle size={17} /><span>A 95/100 score triggers a review recommendation only. This module does not create alerts, block traffic, change passwords, or confirm that an attack is underway.</span></div>
          </section>}

          {activeSection === "forecast" && <section className="ip-section" id="ip-section-forecast">
            <div className="ip-section-heading"><div><span>04 · HISTORICAL RECURRENCE</span><h2>Intrusion Forecast</h2><p>Review daily traffic history and see which flow patterns have repeated across observed days.</p></div><Radar size={24} /></div>
            <ActivityTrend history={analysis?.daily_history} />
            <div className="ip-formula-card"><strong>Flow repeat likelihood</strong><code>repeat_probability = repeat_active_days ÷ observed_network_days × 100</code><span>Shown after at least three observed network days in the last 30 days. The line chart’s next active-day packet estimate is the mean of the last three observed days; neither measure is a calibrated future guarantee.</span></div>
            <div className="ip-subheading"><div><h3>Recurring flow patterns</h3><p>Patterns observed on at least two separate network days</p></div><span>{formatNumber(analysis?.recurrent_patterns?.length)} PATTERNS</span></div>
            {analysis?.recurrent_patterns?.length ? <div className="ip-recurrence-list">{analysis.recurrent_patterns.slice(0, 20).map((item, index) => <article className="ip-recurrence-row" key={`${item.source_ip}-${item.destination_ip}-${item.source_port}-${item.destination_port}-${index}`}><div><strong>{item.source_ip} <span>→</span> {item.destination_ip}</strong><small>{item.protocol} · {item.source_port || "—"} → {item.destination_port || "—"}</small></div><div><span>ACTIVE DAYS</span><strong>{item.active_days}</strong></div><div><span>CAPTURE SESSIONS</span><strong>{item.capture_sessions}</strong></div><div><span>REPEAT FREQUENCY</span><strong>{item.repeat_probability === null ? "Need 3 days" : `${item.repeat_probability.toFixed(1)}%`}</strong></div></article>)}</div> : <div className="ip-empty"><TrendingUp size={25} /><strong>No repeated flow patterns yet</strong><span>Capture traffic across multiple days to build recurrence evidence.</span></div>}
          </section>}
        </>
      )}

      <footer className="ip-footer"><span><Activity size={15} /> {analysis?.packets_analyzed ? `${formatNumber(analysis.packets_analyzed)} packets considered` : "Waiting for captured traffic"}</span><span><Clock3 size={15} /> Analysis generated {formatTime(analysis?.generated_at)}</span></footer>
    </div>
  );
}
