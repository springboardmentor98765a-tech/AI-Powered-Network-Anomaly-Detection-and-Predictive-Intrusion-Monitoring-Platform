import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  Database,
  FileCode2,
  FlaskConical,
  GitBranch,
  Layers,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TrendingUp,
} from "lucide-react";
import { Link } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import api, { getApiError } from "../services/api";
import "./AiDetectionPage.css";

const WINDOWS = [15, 30, 60, 120];
const METRIC_KEYS = [
  { key: "accuracy", label: "Accuracy" },
  { key: "f1_score", label: "F1 Score" },
  { key: "recall", label: "Recall" },
];

const FLOW_PRESETS = [
  {
    label: "Normal HTTPS",
    features: {
      "Dst Port": 443,
      Protocol: 6,
      "Flow Duration": 250000,
      "Tot Fwd Pkts": 10,
      "Tot Bwd Pkts": 12,
      "TotLen Fwd Pkts": 1200,
      "TotLen Bwd Pkts": 5400,
      "Flow Pkts/s": 88,
      "Flow Byts/s": 26400,
      "Pkt Len Mean": 300,
      "Pkt Len Std": 180,
    },
  },
  {
    label: "FTP Brute-Force",
    features: {
      "Dst Port": 21,
      Protocol: 6,
      "Flow Duration": 150000,
      "Tot Fwd Pkts": 14,
      "Tot Bwd Pkts": 12,
      "TotLen Fwd Pkts": 320,
      "TotLen Bwd Pkts": 480,
      "Flow Pkts/s": 173.3,
      "Flow Byts/s": 5333.3,
      "Pkt Len Mean": 30.8,
      "Pkt Len Std": 18.2,
    },
  },
  {
    label: "SSH Brute-Force",
    features: {
      "Dst Port": 22,
      Protocol: 6,
      "Flow Duration": 400000,
      "Tot Fwd Pkts": 22,
      "Tot Bwd Pkts": 20,
      "TotLen Fwd Pkts": 1900,
      "TotLen Bwd Pkts": 2600,
      "Flow Pkts/s": 105,
      "Flow Byts/s": 11250,
      "Pkt Len Mean": 107.1,
      "Pkt Len Std": 95,
    },
  },
  {
    label: "High-Rate Flood Probe",
    features: {
      "Dst Port": 80,
      Protocol: 6,
      "Flow Duration": 120000,
      "Tot Fwd Pkts": 450,
      "Tot Bwd Pkts": 4,
      "TotLen Fwd Pkts": 54000,
      "TotLen Bwd Pkts": 240,
      "Flow Pkts/s": 3783.3,
      "Flow Byts/s": 452000,
      "Pkt Len Mean": 119.5,
      "Pkt Len Std": 12,
    },
  },
];

const FEATURE_LABELS = [
  "Dst Port",
  "Protocol",
  "Flow Duration",
  "Tot Fwd Pkts",
  "Tot Bwd Pkts",
  "TotLen Fwd Pkts",
  "TotLen Bwd Pkts",
  "Flow Pkts/s",
  "Flow Byts/s",
  "Pkt Len Mean",
  "Pkt Len Std",
];

const num = (v) => new Intl.NumberFormat("en-IN").format(Number(v || 0));
const pct = (v) => (v == null ? "—" : `${(Number(v) * 100).toFixed(2)}%`);
const fmtBytes = (bytes) => {
  const b = Number(bytes || 0);
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${b} B`;
};
const fmtTime = (value) => (value ? new Date(value).toLocaleString() : "—");

function AlgorithmComparisonLineChart({ comparisons = [] }) {
  const [zoomMode, setZoomMode] = useState("auto");
  const [hidden, setHidden] = useState({});
  const [hovered, setHovered] = useState(null);

  const visible = comparisons.filter((item) => !hidden[item.name]);

  const bounds = useMemo(() => {
    if (zoomMode === "full" || !visible.length) return { min: 0, max: 100 };
    const values = visible.flatMap((c) => [
      c.accuracy * 100,
      c.f1_score * 100,
      c.recall * 100,
    ]);
    const rawMin = Math.min(...values);
    const rawMax = Math.max(...values);
    const span = Math.max(1, rawMax - rawMin);
    const pad = Math.max(0.5, span * 0.25);
    return {
      min: Math.max(0, Math.floor((rawMin - pad) * 10) / 10),
      max: Math.min(100, Math.ceil((rawMax + Math.min(pad, 100 - rawMax)) * 10) / 10),
    };
  }, [visible, zoomMode]);

  const width = 820;
  const height = 290;
  const padL = 62;
  const padR = 46;
  const padT = 26;
  const padB = 46;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const xFor = (idx) => padL + (idx / (METRIC_KEYS.length - 1)) * innerW;
  const yFor = (percentVal) => {
    const ratio = (percentVal - bounds.min) / Math.max(0.01, bounds.max - bounds.min);
    return padT + innerH - ratio * innerH;
  };

  const yTicks = useMemo(() => {
    const ticks = [];
    for (let i = 0; i <= 4; i += 1) {
      ticks.push(bounds.min + ((bounds.max - bounds.min) * i) / 4);
    }
    return ticks;
  }, [bounds]);

  const toggleSeries = (name) => {
    setHidden((prev) => ({ ...prev, [name]: !prev[name] }));
  };

  if (!comparisons.length) {
    return (
      <div className="m7-empty">
        <TrendingUp size={24} />
        Train the Module 7 benchmark to plot Accuracy, F1 Score, and Recall across algorithms.
      </div>
    );
  }

  return (
    <div className="m7-chart-wrap">
      <div className="m7-panel-heading" style={{ marginBottom: 10 }}>
        <div>
          <p style={{ margin: 0, fontSize: 11, color: "#90a5bc" }}>
            Each colored line represents one ML algorithm across Accuracy, F1 Score, and Recall (macro-averaged). Click legend items to toggle lines.
          </p>
        </div>
        <div className="m7-chart-controls">
          <button
            className={zoomMode === "auto" ? "active" : ""}
            onClick={() => setZoomMode("auto")}
          >
            Auto-zoom Y
          </button>
          <button
            className={zoomMode === "full" ? "active" : ""}
            onClick={() => setZoomMode("full")}
          >
            0–100% Scale
          </button>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="m7-line-svg"
        role="img"
        aria-label="Algorithm comparison line graph for accuracy, F1 score, and recall"
      >
        {yTicks.map((tick, idx) => {
          const y = yFor(tick);
          return (
            <g key={idx}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="#1f3146" strokeDasharray="4 4" />
              <text x={padL - 10} y={y + 4} textAnchor="end" fill="#8298b0" fontSize="11">
                {tick.toFixed(1)}%
              </text>
            </g>
          );
        })}

        {METRIC_KEYS.map((metric, idx) => {
          const x = xFor(idx);
          return (
            <g key={metric.key}>
              <line x1={x} y1={padT} x2={x} y2={height - padB} stroke="#1c2c40" />
              <text x={x} y={height - 16} textAnchor="middle" fill="#c7d6e6" fontSize="12" fontWeight="700">
                {metric.label}
              </text>
            </g>
          );
        })}

        {visible.map((algo) => {
          const points = METRIC_KEYS.map((m, idx) => ({
            x: xFor(idx),
            y: yFor(algo[m.key] * 100),
            value: algo[m.key] * 100,
            metric: m.label,
          }));
          const d = points.map((p, i) => `${i === 0 ? "M" : "L"}${p.x},${p.y}`).join(" ");
          const isFocus = hovered?.name === algo.name;
          return (
            <g key={algo.name} opacity={hovered && !isFocus ? 0.28 : 1}>
              <path
                d={d}
                fill="none"
                stroke={algo.color}
                strokeWidth={algo.is_winner || isFocus ? 3.6 : 2.4}
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              {points.map((pt, idx) => (
                <circle
                  key={`${algo.name}-${idx}`}
                  cx={pt.x}
                  cy={pt.y}
                  r={algo.is_winner || isFocus ? 6 : 4.5}
                  fill={algo.color}
                  stroke="#0c1521"
                  strokeWidth="2"
                  style={{ cursor: "pointer" }}
                  onMouseEnter={() => setHovered({ ...algo, activeMetric: pt.metric, activeVal: pt.value })}
                  onMouseLeave={() => setHovered(null)}
                />
              ))}
            </g>
          );
        })}
      </svg>

      {hovered && (
        <div className="m7-banner info" style={{ marginTop: 10 }}>
          <span className="m7-color-dot" style={{ background: hovered.color }} />
          <div>
            <strong>{hovered.name}</strong>{hovered.is_winner ? " (Winner)" : ""} ·{" "}
            Accuracy: <strong>{pct(hovered.accuracy)}</strong> ·{" "}
            F1 Score: <strong>{pct(hovered.f1_score)}</strong> ·{" "}
            Recall: <strong>{pct(hovered.recall)}</strong> ·{" "}
            5-Fold CV Accuracy: <strong>{pct(hovered.cv_accuracy_mean)}</strong> (±{pct(hovered.cv_accuracy_std)})
          </div>
        </div>
      )}

      <div className="m7-legend">
        {comparisons.map((algo) => (
          <button
            key={algo.name}
            type="button"
            className={`m7-legend-item ${hidden[algo.name] ? "dim" : ""}`}
            onClick={() => toggleSeries(algo.name)}
          >
            <i style={{ background: algo.color }} />
            <span>
              {algo.name}
              {algo.is_winner ? " ★" : ""}
            </span>
          </button>
        ))}
      </div>
    </div>
  );
}

function DailyForecastSvg({ points = [], estimate }) {
  if (!points.length) {
    return (
      <div className="m7-empty">
        <Activity size={22} />
        No daily capture history available yet in the last 30 days.
      </div>
    );
  }
  const maxVal = Math.max(1, ...points.map((p) => p.packet_count), estimate || 0);
  const w = 780;
  const h = 175;
  const pl = 46;
  const pr = 20;
  const pt = 20;
  const pb = 30;
  const iw = w - pl - pr;
  const ih = h - pt - pb;
  const coords = points.map((p, idx) => ({
    x: points.length === 1 ? pl + iw / 2 : pl + (idx / (points.length - 1)) * iw,
    y: pt + ih - (p.packet_count / maxVal) * ih,
    ...p,
  }));
  const line = coords.map((c) => `${c.x},${c.y}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="m7-line-svg" role="img" aria-label="30-day observed packet history">
      <line x1={pl} y1={pt + ih} x2={w - pr} y2={pt + ih} stroke="#243449" />
      <line x1={pl} y1={pt + ih / 2} x2={w - pr} y2={pt + ih / 2} stroke="#1d2d41" strokeDasharray="3 3" />
      <polyline points={line} fill="none" stroke="#38bdf8" strokeWidth="2.8" strokeLinejoin="round" />
      {coords.map((c, idx) => (
        <circle key={idx} cx={c.x} cy={c.y} r="3.5" fill="#7dd3fc" />
      ))}
      <text x={pl} y={h - 8} fill="#8498b0" fontSize="10">{points[0].day.slice(0, 10)}</text>
      <text x={w - pr} y={h - 8} textAnchor="end" fill="#8498b0" fontSize="10">{points.at(-1).day.slice(0, 10)}</text>
      <text x={pl - 8} y={pt + 4} textAnchor="end" fill="#8498b0" fontSize="10">{num(maxVal)}</text>
    </svg>
  );
}

export default function AiDetectionPage() {
  const { user } = useAuth();
  const isAdmin = (user?.roles || []).includes("Administrator");

  const [tab, setTab] = useState("training");
  const [windowMinutes, setWindowMinutes] = useState(60);
  const [data, setData] = useState(null);
  const [artifactInfo, setArtifactInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [classFilter, setClassFilter] = useState("ALL");

  const [flowInputs, setFlowInputs] = useState({ ...FLOW_PRESETS[0].features });
  const [classifying, setClassifying] = useState(false);
  const [singleResult, setSingleResult] = useState(null);

  const load = useCallback(async () => {
    try {
      const [analysisRes, artRes] = await Promise.all([
        api.get("/ai-detection/analysis", { params: { window_minutes: windowMinutes } }),
        api.get("/ai-detection/artifact/info"),
      ]);
      setData(analysisRes.data);
      setArtifactInfo(artRes.data);
      setError("");
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setLoading(false);
    }
  }, [windowMinutes]);

  useEffect(() => {
    load();
  }, [load]);

  const handleTrain = async () => {
    setTraining(true);
    setMessage("");
    setError("");
    try {
      await api.post("/ai-detection/train");
      setMessage("Multi-algorithm benchmark complete. Highest-accuracy model saved to module7_ai_detection_model.h5.");
      await load();
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setTraining(false);
    }
  };

  const handleClassifySingle = async (event) => {
    event.preventDefault();
    setClassifying(true);
    setError("");
    try {
      const res = await api.post("/ai-detection/classify-flow", { features: flowInputs });
      setSingleResult(res.data);
    } catch (err) {
      setError(getApiError(err));
    } finally {
      setClassifying(false);
    }
  };

  const model = data?.model_status || {};
  const datasets = data?.datasets_status || [];
  const comparisons = model.comparisons || [];
  const clsSummary = data?.classification_summary || {};
  const flows = data?.classified_flows || [];
  const filteredFlows = useMemo(() => {
    if (classFilter === "RISKY") return flows.filter((f) => f.is_risky);
    if (classFilter === "BENIGN") return flows.filter((f) => !f.is_risky);
    if (classFilter === "DDOS_HEURISTIC") return flows.filter((f) => f.ddos_behavioral_check?.suspected_ddos_behavior);
    return flows;
  }, [flows, classFilter]);

  const behavioral = data?.behavioral_analysis || {};
  const workflow = data?.workflow || {};
  const module4 = data?.module4_reuse || {};

  const tabs = [
    ["training", "Model Training & Comparison"],
    ["classification", "Attack Classification"],
    ["behavior", "Behavioral Analysis"],
    ["workflow", "Prediction Workflows"],
  ];

  return (
    <main className="m7-page">
      <header className="m7-heading">
        <div>
          <p className="m7-eyebrow">SECURITY OPERATIONS / MODULE 7</p>
          <h1>AI Detection Module</h1>
          <p>
            Dual-dataset preprocessing (CIC-IDS-2018 &amp; UNSW-NB15), multi-algorithm benchmarking with 5-fold cross-validation, HDF5 (<code>.h5</code>) winning-model storage, attack classification, behavioral profiling, and unified prediction workflows.
          </p>
        </div>
        <div className="m7-heading-actions">
          <label>
            Live traffic window
            <select value={windowMinutes} onChange={(e) => setWindowMinutes(Number(e.target.value))}>
              {WINDOWS.map((w) => (
                <option key={w} value={w}>{w} minutes</option>
              ))}
            </select>
          </label>
          <button className="m7-btn" onClick={load} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
          {isAdmin && (
            <button className="m7-btn m7-btn-primary" onClick={handleTrain} disabled={training}>
              <Sparkles size={15} />
              {training ? "Benchmarking 6 models…" : model.status === "TRAINED" ? "Retrain Benchmark" : "Train & Compare Models"}
            </button>
          )}
        </div>
      </header>

      {error && <div className="m7-banner error"><AlertTriangle size={16} />{error}</div>}
      {message && <div className="m7-banner success"><CheckCircle2 size={16} />{message}</div>}

      <nav className="m7-tabs" aria-label="AI Detection sections">
        {tabs.map(([id, label]) => (
          <button key={id} className={tab === id ? "active" : ""} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </nav>

      {loading && !data ? (
        <div className="m7-loading"><RefreshCw size={16} /> Loading AI Detection workspace…</div>
      ) : data && (
        <>
          {tab === "training" && (
            <>
              {model.status === "TRAINED" && model.winning_metrics && (
                <section className="m7-winner-strip">
                  <div>
                    <span className="m7-pill ok">★ HIGHEST-ACCURACY MODEL SELECTED &amp; SAVED</span>
                    <h3>{model.winning_algorithm}</h3>
                    <p>
                      Saved as <code>{model.artifact?.relative_path || "ml/artifacts/module7_ai_detection_model.h5"}</code> ({fmtBytes(model.artifact?.size_bytes)}) · Trained {fmtTime(model.trained_at)}
                    </p>
                  </div>
                  <div className="m7-winner-metrics">
                    <div><small>ACCURACY</small><strong>{pct(model.winning_metrics.accuracy)}</strong></div>
                    <div><small>F1 SCORE</small><strong>{pct(model.winning_metrics.f1_score)}</strong></div>
                    <div><small>RECALL</small><strong>{pct(model.winning_metrics.recall)}</strong></div>
                    <div><small>{model.cv_folds || 5}-FOLD CV</small><strong>{pct(model.winning_metrics.cv_accuracy_mean)}</strong></div>
                  </div>
                </section>
              )}

              <section className="m7-panel">
                <div className="m7-panel-heading">
                  <div>
                    <h2>1. Dataset Preprocessing (CIC-IDS-2018, CIC-DDoS &amp; UNSW-NB15)</h2>
                    <p>Attempts all three datasets automatically. CIC-DDoS adds real DDoS-labelled flows. UNSW-NB15 adds 9 attack categories. Missing datasets are skipped gracefully.</p>
                  </div>
                  <Database size={18} />
                </div>
                <div className="m7-two-col m7-three-col-datasets" style={{ marginBottom: 0 }}>
                  {datasets.map((ds) => {
                    const report = (model.dataset_report || []).find((r) => r.name === ds.name);
                    return (
                      <article className="m7-dataset-card" key={ds.name}>
                        <div className="m7-dataset-head">
                          <strong>{ds.name}</strong>
                          <span className={`m7-pill ${ds.ready ? "ok" : "warn"}`}>{ds.status}</span>
                        </div>
                        <p>{report?.message || ds.message}</p>
                        <div className="m7-dataset-meta">
                          <span>File: <strong>{ds.file_name || "Not present"}</strong></span>
                          {ds.size_bytes > 0 && <span>Size: <strong>{fmtBytes(ds.size_bytes)}</strong></span>}
                          {report?.rows_sampled > 0 && <span>Sampled: <strong>{num(report.rows_sampled)} rows</strong></span>}
                        </div>
                      </article>
                    );
                  })}
                </div>
              </section>

              <section className="m7-panel">
                <div className="m7-panel-heading">
                  <div>
                    <h2>2. Algorithm Comparison Line Graph (Accuracy, F1 Score &amp; Recall)</h2>
                    <p>Different color per algorithm comparing KNN, Decision Tree, Random Forest, Hist Gradient Boosting, Logistic Regression, and Neural Network (MLP).</p>
                  </div>
                  <TrendingUp size={18} />
                </div>
                <AlgorithmComparisonLineChart comparisons={comparisons} />
              </section>

              <section className="m7-panel">
                <div className="m7-panel-heading">
                  <div>
                    <h2>3. Holdout &amp; 5-Fold Cross-Validation Results</h2>
                    <p>{model.metric_basis || "Train the benchmark to populate holdout and cross-validation metrics."}</p>
                  </div>
                  <Layers size={18} />
                </div>
                {comparisons.length ? (
                  <div className="m7-table-wrap">
                    <table className="m7-table">
                      <thead>
                        <tr>
                          <th>Algorithm</th>
                          <th>Accuracy</th>
                          <th>Precision (Macro)</th>
                          <th>Recall (Macro)</th>
                          <th>F1 Score (Macro)</th>
                          <th>{model.cv_folds || 5}-Fold CV Acc</th>
                          <th>CV F1</th>
                          <th>Train Time</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {comparisons.map((row) => (
                          <tr key={row.name} className={row.is_winner ? "winner-row" : ""}>
                            <td>
                              <span className="m7-color-dot" style={{ background: row.color }} />
                              <strong>{row.name}</strong>
                            </td>
                            <td><strong>{pct(row.accuracy)}</strong></td>
                            <td>{pct(row.precision)}</td>
                            <td>{pct(row.recall)}</td>
                            <td>{pct(row.f1_score)}</td>
                            <td>{pct(row.cv_accuracy_mean)} <small style={{ color: "#7f94ac" }}>±{pct(row.cv_accuracy_std)}</small></td>
                            <td>{pct(row.cv_f1_mean)}</td>
                            <td>{row.training_seconds}s</td>
                            <td>
                              {row.is_winner
                                ? <span className="m7-pill ok">★ SELECTED</span>
                                : <span className="m7-pill muted">BENCHMARKED</span>}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="m7-empty">No trained models yet. Click “Train &amp; Compare Models” as an Administrator.</div>
                )}
              </section>

              <div className="m7-two-col">
                <section className="m7-panel" style={{ marginBottom: 0 }}>
                  <div className="m7-panel-heading">
                    <div>
                      <h2>Saved HDF5 (.h5) Artifact Inspector</h2>
                      <p>Inspects the winning model file stored under <code>ml/artifacts/</code></p>
                    </div>
                    <FileCode2 size={18} />
                  </div>
                  {artifactInfo?.available ? (
                    <>
                      <div className="m7-kv-grid">
                        <div><small>File</small><strong>{artifactInfo.file_name}</strong></div>
                        <div><small>Size</small><strong>{fmtBytes(artifactInfo.size_bytes)}</strong></div>
                        <div><small>Algorithm</small><strong>{artifactInfo.attributes?.algorithm}</strong></div>
                      </div>
                      <p className="m7-note">
                        HDF5 datasets: {(artifactInfo.datasets || []).map((d) => `${d.name} [${d.shape.join("×")}]`).join(", ")}.
                      </p>
                      <p className="m7-note">{artifactInfo.attributes?.storage_note}</p>
                    </>
                  ) : (
                    <div className="m7-empty">{artifactInfo?.message || "No .h5 artifact saved yet."}</div>
                  )}
                </section>

                <section className="m7-panel" style={{ marginBottom: 0 }}>
                  <div className="m7-panel-heading">
                    <div>
                      <h2>Reused Earlier Model (Module 4)</h2>
                      <p>Existing binary Benign/Attack Random Forest reused alongside Module 7</p>
                    </div>
                    <Radar size={18} />
                  </div>
                  <div className="m7-kv-grid">
                    <div><small>Status</small><strong>{module4.status || "UNKNOWN"}</strong></div>
                    <div><small>Accuracy</small><strong>{pct(module4.metrics?.accuracy)}</strong></div>
                    <div><small>Attack F1</small><strong>{pct(module4.metrics?.f1_score)}</strong></div>
                  </div>
                  <p className="m7-note">
                    Module 7 reuses Module 4&apos;s live flow extraction, 30-day recurrence calculation, and forecast chart instead of duplicating pipeline logic, while adding multiclass attack classification and 6-algorithm comparison.
                  </p>
                  <div style={{ marginTop: 10 }}>
                    <Link to="/intrusion-prediction" className="m7-btn">Open Module 4 Intrusion Prediction</Link>
                  </div>
                </section>
              </div>
            </>
          )}

          {tab === "classification" && (
            <>
              {data.packets_analyzed === 0 && (
                <div className="m7-banner info" style={{ marginBottom: 16 }}>
                  <Activity size={16} />
                  <div>
                    <strong>No live network traffic in the last {windowMinutes} minutes.</strong>{" "}
                    Flow counts below will be 0 until packets are captured. Go to{" "}
                    <Link to="/network-monitoring" className="m7-inline-link">Network Monitoring</Link>{" "}
                    to start a capture session, or use the <strong>Single-Flow Classifier</strong> below to test the model manually.
                  </div>
                </div>
              )}
              <div className="m7-kpi-grid">
                <article className="m7-kpi-card red">
                  <div className="m7-kpi-top"><small>RISKY FLOWS</small><ShieldAlert size={16} /></div>
                  <strong>{data.packets_analyzed === 0 ? "—" : num(clsSummary.risky_flows)}</strong>
                  <span>{data.packets_analyzed === 0 ? "No live traffic captured yet" : "Classified as Attack by winning .h5 model"}</span>
                </article>
                <article className="m7-kpi-card">
                  <div className="m7-kpi-top"><small>BENIGN FLOWS</small><ShieldCheck size={16} /></div>
                  <strong>{data.packets_analyzed === 0 ? "—" : num(clsSummary.benign_flows)}</strong>
                  <span>{data.packets_analyzed === 0 ? "Start a capture in Network Monitoring" : "Classified as Normal / Benign traffic"}</span>
                </article>
                <article className="m7-kpi-card orange">
                  <div className="m7-kpi-top"><small>DDOS (ML / HEURISTIC)</small><Activity size={16} /></div>
                  <strong>{data.packets_analyzed === 0 ? "—" : `${num(clsSummary.ddos_ml_flows)} / ${num(clsSummary.ddos_heuristic_flows)}`}</strong>
                  <span>{data.packets_analyzed === 0 ? "Awaiting live traffic" : (clsSummary.has_ddos_label_in_model ? "Direct ML DDoS labels active" : "Heuristic indicator")}</span>
                </article>
                <article className="m7-kpi-card purple">
                  <div className="m7-kpi-top"><small>OTHER ATTACK TYPES</small><BrainCircuit size={16} /></div>
                  <strong>{data.packets_analyzed === 0 ? "—" : num(clsSummary.other_attack_flows)}</strong>
                  <span>{data.packets_analyzed === 0 ? "Brute Force / DoS / Recon (live)" : "Brute Force / DoS / Recon / Other categories"}</span>
                </article>
              </div>

              {!clsSummary.has_ddos_label_in_model && model.status === "TRAINED" && (
                <div className="m7-banner warning" style={{ marginTop: 0, marginBottom: 16 }}>
                  <AlertTriangle size={16} />
                  <div>
                    <strong>Dataset label coverage note:</strong> The current model was trained on{" "}
                    <code>{(model.class_names || []).join(", ") || "no labels yet"}</code> — no DDoS rows in training data.{" "}
                    DDoS flood-burst detection uses a behavioral heuristic. Click <strong>Retrain Benchmark</strong> (the{" "}
                    <code>cic_ddos.csv</code> and <code>UNSW_NB15_training-set.csv</code> files are already in{" "}
                    <code>ml/data/raw/</code>) to train with real DDoS labels and remove this warning.
                  </div>
                </div>
              )}

              <section className="m7-panel">
                <div className="m7-panel-heading">
                  <div>
                    <h2>Interactive Single-Flow Classifier (.h5 Model Test)</h2>
                    <p>Test whether a flow is Risky or Benign, and whether it resembles DDoS behavior or another attack type.</p>
                  </div>
                  <FlaskConical size={18} />
                </div>
                <div className="m7-preset-row">
                  {FLOW_PRESETS.map((preset) => (
                    <button
                      key={preset.label}
                      type="button"
                      className="m7-btn"
                      onClick={() => {
                        setFlowInputs({ ...preset.features });
                        setSingleResult(null);
                      }}
                    >
                      Load: {preset.label}
                    </button>
                  ))}
                </div>
                <form onSubmit={handleClassifySingle}>
                  <div className="m7-form-grid">
                    {FEATURE_LABELS.map((label) => (
                      <label key={label}>
                        {label}
                        <input
                          type="number"
                          step="any"
                          value={flowInputs[label] ?? 0}
                          onChange={(e) => setFlowInputs((prev) => ({ ...prev, [label]: Number(e.target.value) }))}
                        />
                      </label>
                    ))}
                  </div>
                  <div style={{ marginTop: 12 }}>
                    <button type="submit" className="m7-btn m7-btn-primary" disabled={classifying || model.status !== "TRAINED"}>
                      <BrainCircuit size={15} />
                      {classifying ? "Classifying…" : "Classify Flow with .h5 Model"}
                    </button>
                  </div>
                </form>

                {singleResult && (
                  <div className="m7-result-box">
                    <div className="m7-dataset-head">
                      <div>
                        <span className={`m7-pill ${singleResult.classification.is_risky ? "danger" : "ok"}`}>
                          {singleResult.classification.is_risky ? "RISKY FLOW" : "NOT RISKY (BENIGN)"}
                        </span>{" "}
                        <span className="m7-pill info">{singleResult.classification.ddos_or_other}</span>{" "}
                        {singleResult.ddos_behavioral_check?.suspected_ddos_behavior && (
                          <span className="m7-pill warn">HEURISTIC: FLOOD / DDOS BURST</span>
                        )}
                      </div>
                      <strong style={{ fontSize: 15 }}>
                        Predicted: {singleResult.predicted_class} ({singleResult.confidence}% confidence)
                      </strong>
                    </div>
                    <div className="m7-kv-grid">
                      <div><small>Attack Group</small><strong>{singleResult.classification.attack_group}</strong></div>
                      <div><small>Risk Score</small><strong>{singleResult.risk_score}/100</strong></div>
                      <div><small>Model Used</small><strong>{singleResult.model_algorithm}</strong></div>
                    </div>
                    <p className="m7-note" style={{ marginTop: 0 }}>
                      Behavioral DDoS check: {singleResult.ddos_behavioral_check?.reason}{" "}
                      Class probabilities: {Object.entries(singleResult.probabilities || {}).map(([k, v]) => `${k} ${v}%`).join(" · ")}.
                    </p>
                  </div>
                )}
              </section>

              <section className="m7-panel">
                <div className="m7-panel-heading">
                  <div>
                    <h2>Live Flow Classification Table ({num(filteredFlows.length)} shown)</h2>
                    <p>{num(data.packets_analyzed)} packets analyzed across {num(data.flows_analyzed)} live flows in the last {windowMinutes} minutes.</p>
                  </div>
                  <select className="m7-select" value={classFilter} onChange={(e) => setClassFilter(e.target.value)}>
                    <option value="ALL">All Flows</option>
                    <option value="RISKY">Risky Only</option>
                    <option value="BENIGN">Benign Only</option>
                    <option value="DDOS_HEURISTIC">Flood / DDoS Heuristic Hits</option>
                  </select>
                </div>
                {filteredFlows.length ? (
                  <div className="m7-table-wrap">
                    <table className="m7-table">
                      <thead>
                        <tr>
                          <th>Source → Destination</th>
                          <th>Proto</th>
                          <th>Risky?</th>
                          <th>Attack Type</th>
                          <th>DDoS / Other</th>
                          <th>Confidence</th>
                          <th>Risk</th>
                          <th>Packets</th>
                          <th>Last Seen</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredFlows.slice(0, 60).map((f, idx) => (
                          <tr key={`${f.source_ip}-${f.destination_ip}-${idx}`}>
                            <td>{f.source_ip}:{f.source_port} → {f.destination_ip}:{f.destination_port}</td>
                            <td>{f.protocol}</td>
                            <td>
                              <span className={`m7-pill ${f.is_risky ? "danger" : f.risk_label === "BENIGN" ? "ok" : "muted"}`}>
                                {f.risk_label}
                              </span>
                            </td>
                            <td>{f.attack_type}</td>
                            <td>
                              {f.ddos_or_other}
                              {f.ddos_behavioral_check?.suspected_ddos_behavior && (
                                <> <span className="m7-pill warn">FLOOD*</span></>
                              )}
                            </td>
                            <td>{f.confidence == null ? "—" : `${f.confidence}%`}</td>
                            <td><strong>{f.risk_score == null ? "—" : `${f.risk_score}/100`}</strong></td>
                            <td>{num(f.packet_count)}</td>
                            <td>{fmtTime(f.last_seen)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="m7-empty">No captured live flows match this filter in the selected window. Start a capture in Network Monitoring or test with the Single-Flow Classifier above.</div>
                )}
              </section>
            </>
          )}

          {tab === "behavior" && (
            <>
              <div className="m7-two-col">
                <section className="m7-panel" style={{ marginBottom: 0 }}>
                  <div className="m7-panel-heading">
                    <div>
                      <h2>Top Driving Model Features</h2>
                      <p>{behavioral.feature_importances?.[0]?.method || "Feature importance reported after training."}</p>
                    </div>
                    <BrainCircuit size={18} />
                  </div>
                  {behavioral.feature_importances?.length ? (
                    <div className="m7-bar-list">
                      {behavioral.feature_importances.slice(0, 8).map((item) => (
                        <div className="m7-bar-row" key={item.feature}>
                          <span>{item.feature}</span>
                          <div className="m7-bar-track">
                            <span style={{ width: `${Math.max(3, item.importance)}%` }} />
                          </div>
                          <strong>{item.importance}%</strong>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="m7-empty">Train the model or select a tree/linear winner to inspect feature weights.</div>
                  )}
                </section>

                <section className="m7-panel" style={{ marginBottom: 0 }}>
                  <div className="m7-panel-heading">
                    <div>
                      <h2>Behavior Tags &amp; Module 3 Synergy</h2>
                      <p>Per-source behavioral summary across {num(behavioral.source_count)} active host(s).</p>
                    </div>
                    <Activity size={18} />
                  </div>
                  {behavioral.tag_distribution?.length ? (
                    <div className="m7-kv-grid">
                      {behavioral.tag_distribution.map((t) => (
                        <div key={t.tag}><small>{t.tag}</small><strong>{num(t.count)} host(s)</strong></div>
                      ))}
                    </div>
                  ) : (
                    <div className="m7-empty">No live host behavior profiles in this window.</div>
                  )}
                  <p className="m7-note">
                    Module 3 rule-based findings in window: <strong>{num(behavioral.module3_anomaly_summary?.classified_findings)}</strong> · Newly observed IPs: <strong>{num(behavioral.module3_anomaly_summary?.new_ips)}</strong>.{" "}
                    <Link to="/anomaly-detection" style={{ color: "#6ed5b0" }}>View Anomaly Detection</Link>
                  </p>
                </section>
              </div>

              <section className="m7-panel" style={{ marginTop: 16 }}>
                <div className="m7-panel-heading">
                  <div>
                    <h2>Source Host Behavioral Profiles</h2>
                    <p>Combines AI risk classification, protocol diversity, packet rate, byte rate, and flood-burst heuristics.</p>
                  </div>
                </div>
                {behavioral.profiles?.length ? (
                  <div className="m7-table-wrap">
                    <table className="m7-table">
                      <thead>
                        <tr>
                          <th>Source IP</th>
                          <th>Behavior Tag</th>
                          <th>Dominant Class</th>
                          <th>Flows (Risky)</th>
                          <th>Risk Ratio</th>
                          <th>Max Pkt/s</th>
                          <th>Max Byte/s</th>
                          <th>Protocols</th>
                          <th>Packets</th>
                        </tr>
                      </thead>
                      <tbody>
                        {behavioral.profiles.map((p) => (
                          <tr key={p.source_ip}>
                            <td><strong>{p.source_ip}</strong></td>
                            <td>
                              <span className={`m7-pill ${p.risky_flows > 0 || p.ddos_heuristic_hits > 0 ? "danger" : "info"}`}>
                                {p.behavior_tag}
                              </span>
                            </td>
                            <td>{p.dominant_class}</td>
                            <td>{p.flow_count} ({p.risky_flows})</td>
                            <td>{p.risky_ratio}%</td>
                            <td>{num(p.max_pkt_rate)}</td>
                            <td>{num(p.max_byte_rate)}</td>
                            <td>{p.protocols.join(", ")}</td>
                            <td>{num(p.packet_count)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="m7-empty">Capture live network traffic to generate per-host behavioral profiles.</div>
                )}
              </section>
            </>
          )}

          {tab === "workflow" && (
            <>
              <section className="m7-panel">
                <div className="m7-panel-heading">
                  <div>
                    <h2>End-to-End AI Detection &amp; Prediction Workflow</h2>
                    <p>Connects dataset preprocessing, multi-algorithm benchmarking, HDF5 storage, live behavioral analysis, Module 4 reuse, and Module 5 alerts.</p>
                  </div>
                  <GitBranch size={18} />
                </div>
                <div className="m7-workflow-grid">
                  {(workflow.steps || []).map((step) => {
                    const isGood = ["READY", "COMPLETED", "SAVED", "ACTIVE"].includes(step.status);
                    return (
                      <article className={`m7-step-card ${isGood ? "active" : ""}`} key={step.step}>
                        <div className="m7-step-num">
                          <span>STEP {step.step}</span>
                          <span className={`m7-pill ${isGood ? "ok" : "warn"}`}>{step.status}</span>
                        </div>
                        <strong>{step.name}</strong>
                        <small>{step.module}</small>
                        <p>{step.detail}</p>
                      </article>
                    );
                  })}
                </div>
              </section>

              <div className="m7-two-col">
                <section className="m7-panel" style={{ marginBottom: 0 }}>
                  <div className="m7-panel-heading">
                    <div>
                      <h2>30-Day Traffic Forecast (Reused from Module 4)</h2>
                      <p>
                        Observed days: <strong>{workflow.daily_history?.observed_days || 0}</strong> · Next active-day estimate:{" "}
                        <strong>
                          {workflow.daily_history?.next_active_day_packet_estimate != null
                            ? `${num(workflow.daily_history.next_active_day_packet_estimate)} packets`
                            : "Needs 3 observed days"}
                        </strong>
                      </p>
                    </div>
                    <TrendingUp size={18} />
                  </div>
                  <DailyForecastSvg
                    points={workflow.daily_history?.points || []}
                    estimate={workflow.daily_history?.next_active_day_packet_estimate}
                  />
                </section>

                <section className="m7-panel" style={{ marginBottom: 0 }}>
                  <div className="m7-panel-heading">
                    <div>
                      <h2>Module 5 Alert Integration &amp; Training Audit Log</h2>
                      <p>{num(workflow.alerts_total)} persisted alert(s) · {num(workflow.alerts_high)} high priority</p>
                    </div>
                    <ShieldCheck size={18} />
                  </div>
                  {workflow.training_history?.length ? (
                    <div className="m7-table-wrap">
                      <table className="m7-table">
                        <thead>
                          <tr>
                            <th>Event</th>
                            <th>Winner / Algorithm</th>
                            <th>Accuracy</th>
                            <th>Time</th>
                          </tr>
                        </thead>
                        <tbody>
                          {workflow.training_history.map((item) => (
                            <tr key={item.id}>
                              <td>{item.action === "AI_DETECTION_MODEL_TRAINED" ? "Module 7 Train" : "Module 4 Train"}</td>
                              <td>{item.details?.winning_algorithm || item.details?.algorithm || "—"}</td>
                              <td>
                                {item.details?.winning_accuracy != null
                                  ? pct(item.details.winning_accuracy)
                                  : item.details?.metrics?.accuracy != null
                                    ? pct(item.details.metrics.accuracy)
                                    : "—"}
                              </td>
                              <td>{fmtTime(item.created_at)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="m7-empty">No training runs recorded in audit logs yet.</div>
                  )}
                </section>
              </div>
            </>
          )}
        </>
      )}
    </main>
  );
}
