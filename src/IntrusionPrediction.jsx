import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Cpu,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  TrendingUp,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const API_BASE =
  (typeof import.meta !== "undefined" &&
    import.meta.env &&
    (import.meta.env.VITE_API_BASE || import.meta.env.VITE_API_URL)) ||
  "http://127.0.0.1:8000";

const HISTORY_STORAGE_KEY = "netshield_intrusion_trend_history_v1";

const SUBTABS = [
  { id: "threat", label: "Threat Prediction", badge: "Categories" },
  { id: "probability", label: "Attack Probability Analysis", badge: "Likelihood" },
  { id: "risk", label: "Risk Scoring", badge: "Severity Tiers" },
  { id: "trend", label: "Intrusion Trend Monitoring", badge: "History & Trends" },
];

const CHART_COLORS = [
  "#0284c7",
  "#d97706",
  "#b91c1c",
  "#15803d",
  "#475569",
  "#0d9488",
];

function formatShortTimeLabel(date = new Date()) {
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  const seconds = String(date.getSeconds()).padStart(2, "0");
  return `${hours}:${minutes}:${seconds}`;
}

function getTrendTickInterval(pointCount) {
  if (!Number.isFinite(pointCount) || pointCount <= 8) return 0;
  return Math.max(1, Math.ceil(pointCount / 6) - 1);
}

function getRiskBadgeStyle(level) {
  const val = String(level || "").toLowerCase();
  if (val.includes("high") || val.includes("critical")) {
    return {
      backgroundColor: "#fee2e2",
      color: "#b91c1c",
      borderColor: "#fecaca",
    };
  }
  if (
    val.includes("medium") ||
    val.includes("elevated") ||
    val.includes("moderate")
  ) {
    return {
      backgroundColor: "#fef3c7",
      color: "#b45309",
      borderColor: "#fde68a",
    };
  }
  return {
    backgroundColor: "#eaf6ee",
    color: "#15803d",
    borderColor: "#b7e4c7",
  };
}

function normalizePredictionPayload(rawPayload) {
  const data = rawPayload && typeof rawPayload === "object" ? rawPayload : {};
  const threatPred =
    data.threat_prediction && typeof data.threat_prediction === "object"
      ? data.threat_prediction
      : {};
  const probAnalysis =
    data.attack_probability_analysis &&
    typeof data.attack_probability_analysis === "object"
      ? data.attack_probability_analysis
      : {};
  const riskScoring =
    data.risk_scoring && typeof data.risk_scoring === "object"
      ? data.risk_scoring
      : {};
  const forecasting =
    data.forecasting && typeof data.forecasting === "object"
      ? data.forecasting
      : {};

  const confirmedAttacks = Array.isArray(threatPred.confirmed_attacks)
    ? threatPred.confirmed_attacks
    : Array.isArray(data.confirmed_attacks)
    ? data.confirmed_attacks
    : [];

  const categoryMap = {};
  const rawCategories =
    data.category_distribution ||
    data.threat_categories ||
    threatPred.category_distribution ||
    null;

  if (
    rawCategories &&
    typeof rawCategories === "object" &&
    !Array.isArray(rawCategories)
  ) {
    for (const [key, val] of Object.entries(rawCategories)) {
      const num = Number(val);
      if (Number.isFinite(num) && num > 0) {
        categoryMap[key] = num;
      }
    }
  } else if (Array.isArray(rawCategories)) {
    for (const item of rawCategories) {
      if (item && typeof item === "object") {
        const label = item.name || item.category || item.label || "Unknown";
        const count = Number(item.count ?? item.value ?? 0);
        if (Number.isFinite(count) && count > 0) {
          categoryMap[label] = (categoryMap[label] || 0) + count;
        }
      }
    }
  }

  if (Object.keys(categoryMap).length === 0) {
    for (const atk of confirmedAttacks) {
      if (atk && typeof atk === "object") {
        const key =
          atk.signature || atk.category || atk.name || "Confirmed Attack";
        categoryMap[key] =
          (Number(categoryMap[key]) || 0) +
          (Number(atk.count ?? atk.flows ?? 1) || 1);
      }
    }
    if (Object.keys(categoryMap).length === 0) {
      const anomalyCount =
        Number(threatPred.behavioral_anomaly_count ?? 0) || 0;
      const benignCount = Number(threatPred.excluded_benign_count ?? 0) || 0;
      if (anomalyCount > 0) categoryMap["Behavioral Anomaly"] = anomalyCount;
      if (benignCount > 0) categoryMap["Benign Traffic"] = benignCount;
    }
  }

  const rawTrend = Array.isArray(data.trend_points)
    ? data.trend_points
    : Array.isArray(data.trends)
    ? data.trends
    : Array.isArray(data.intervals)
    ? data.intervals
    : Array.isArray(forecasting.trend_points)
    ? forecasting.trend_points
    : [];

  const trendPoints = rawTrend.map((pt, idx) => ({
    time_interval:
      pt?.time_interval ||
      pt?.timestamp ||
      pt?.window ||
      pt?.label ||
      `Step ${idx + 1}`,
    average_attack_probability:
      Number(
        pt?.average_attack_probability ??
          pt?.attack_probability ??
          pt?.probability ??
          0
      ) || 0,
    flow_count: Number(pt?.flow_count ?? pt?.flows ?? pt?.count ?? 0) || 0,
  }));

  const explicitRecords = Array.isArray(data.history)
    ? data.history
    : Array.isArray(data.records)
    ? data.records
    : Array.isArray(data.flows)
    ? data.flows
    : Array.isArray(data.predictions)
    ? data.predictions
    : [];

  const peakRiskRaw = Number(
    data.highest_risk_score ??
      riskScoring.highest_risk_score ??
      riskScoring.peak_risk_score ??
      riskScoring.risk_score ??
      0
  );
  const highestRiskScore = Number.isFinite(peakRiskRaw) ? peakRiskRaw : 0;

  const riskRating =
    riskScoring.risk_rating ||
    data.risk_rating ||
    (highestRiskScore >= 75
      ? "High"
      : highestRiskScore >= 40
      ? "Medium"
      : "Low");

  const avgProbRaw = Number(
    data.average_attack_probability ??
      probAnalysis.average_attack_probability ??
      probAnalysis.attack_probability_pct ??
      probAnalysis.attack_probability ??
      0
  );
  const averageAttackProbability = Number.isFinite(avgProbRaw) ? avgProbRaw : 0;

  const records =
    explicitRecords.length > 0
      ? explicitRecords.map((rec, idx) => ({
          id: rec?.id ?? `flow-${idx + 1}`,
          timestamp:
            rec?.timestamp || rec?.captured_at || data.generated_at || "",
          source_ip: rec?.source_ip || rec?.src_ip || "N/A",
          destination_ip: rec?.destination_ip || rec?.dst_ip || "N/A",
          protocol: rec?.protocol || rec?.proto || "TCP/IP",
          prediction:
            rec?.prediction ||
            rec?.signature ||
            rec?.category ||
            "Monitored Flow",
          attack_probability:
            Number(
              rec?.attack_probability ??
                rec?.probability ??
                averageAttackProbability
            ) || 0,
          risk_score: Number(rec?.risk_score ?? highestRiskScore) || 0,
          risk_level: rec?.risk_level || rec?.risk_rating || riskRating,
          flow_count: Number(rec?.count ?? rec?.flow_count ?? 1) || 1,
          avg_packets_per_sec: Number(rec?.avg_packets_per_sec ?? 0) || 0,
        }))
      : confirmedAttacks.map((atk, idx) => ({
          id: atk?.id ?? `sig-${idx + 1}`,
          timestamp: data.generated_at || "",
          source_ip: atk?.source_ip || atk?.src_ip || "Aggregate Flow",
          destination_ip: atk?.destination_ip || atk?.dst_ip || "Aggregate Flow",
          protocol: atk?.protocol || "TCP/IP",
          prediction: atk?.signature || atk?.category || "Confirmed Attack",
          attack_probability:
            Number(
              atk?.attack_probability ??
                atk?.probability ??
                averageAttackProbability
            ) || 0,
          risk_score: Number(atk?.risk_score ?? highestRiskScore) || 0,
          risk_level: atk?.risk_level || riskRating,
          flow_count: Number(atk?.count ?? 1) || 1,
          avg_packets_per_sec: Number(atk?.avg_packets_per_sec ?? 0) || 0,
        }));

  const resolvedTotal = Number(
    data.total_records ?? threatPred.total_inspected ?? records.length ?? 0
  );

  return {
    total_records: Number.isFinite(resolvedTotal) ? resolvedTotal : 0,
    average_attack_probability: averageAttackProbability,
    highest_risk_score: highestRiskScore,
    risk_rating: riskRating,
    explanation: riskScoring.explanation || "",
    formula: riskScoring.formula || "",
    future_predicted: Boolean(forecasting.will_future_attacks_occur),
    confirmed_attack_count:
      Number(threatPred.confirmed_attack_count ?? confirmedAttacks.length) || 0,
    behavioral_anomaly_count:
      Number(threatPred.behavioral_anomaly_count ?? 0) || 0,
    excluded_benign_count: Number(threatPred.excluded_benign_count ?? 0) || 0,
    category_distribution: categoryMap,
    trend_points: trendPoints,
    history: records,
  };
}

export default function IntrusionPrediction({ token: propToken }) {
  const authToken =
    propToken ||
    (typeof window !== "undefined"
      ? localStorage.getItem("access_token") ||
        localStorage.getItem("netshield_token") ||
        localStorage.getItem("token") ||
        ""
      : "");

  const [activeTab, setActiveTab] = useState("threat");
  const [predictionState, setPredictionState] = useState(() =>
    normalizePredictionPayload(null)
  );
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [page, setPage] = useState(1);

  const [trendHistory, setTrendHistory] = useState(() => {
    try {
      const saved = localStorage.getItem(HISTORY_STORAGE_KEY);
      const parsed = saved ? JSON.parse(saved) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  });
  const [selectedSnapshotId, setSelectedSnapshotId] = useState(null);

  const pageSize = 10;

  const recordSnapshot = useCallback((normalized, sourceLabel = "Sync") => {
    if (!normalized) return;
    const totalRecords = Number(normalized.total_records ?? 0) || 0;
    const avgProb = Number(normalized.average_attack_probability ?? 0) || 0;
    const peakRisk = Number(normalized.highest_risk_score ?? 0) || 0;
    if (totalRecords === 0 && avgProb === 0 && peakRisk === 0) return;

    const topCategories = Object.entries(normalized.category_distribution || {})
      .map(([name, count]) => ({ name, count: Number(count) || 0 }))
      .sort((a, b) => b.count - a.count);

    const now = new Date();
    const entry = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      recordedAt: formatShortTimeLabel(now),
      recordedFullAt: now.toLocaleString(),
      source: sourceLabel,
      totalRecords,
      averageAttackProbability: avgProb,
      highestRiskScore: peakRisk,
      riskRating: normalized.risk_rating || "Low",
      futurePredicted: Boolean(normalized.future_predicted),
      confirmedAttackCount: Number(normalized.confirmed_attack_count ?? 0) || 0,
      behavioralAnomalyCount:
        Number(normalized.behavioral_anomaly_count ?? 0) || 0,
      excludedBenignCount: Number(normalized.excluded_benign_count ?? 0) || 0,
      topCategories,
    };

    setTrendHistory((prev) => {
      const next = [entry, ...prev].slice(0, 30);
      try {
        localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage quota errors
      }
      return next;
    });
    setSelectedSnapshotId(entry.id);
  }, []);

  const handleClearTrendHistory = useCallback(() => {
    setTrendHistory([]);
    setSelectedSnapshotId(null);
    try {
      localStorage.removeItem(HISTORY_STORAGE_KEY);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const inspectedSnapshot = useMemo(() => {
    if (trendHistory.length === 0) return null;
    return (
      trendHistory.find((item) => item.id === selectedSnapshotId) ||
      trendHistory[0]
    );
  }, [trendHistory, selectedSnapshotId]);

  const authHeaders = useMemo(() => {
    const headers = {
      "Content-Type": "application/json",
    };
    if (authToken) {
      headers.Authorization = `Bearer ${authToken}`;
    }
    return headers;
  }, [authToken]);

  const fetchPrediction = useCallback(
    async (showLoader = true) => {
      if (showLoader) setLoading(true);
      setError("");
      try {
        const res = await fetch(`${API_BASE}/api/intrusion-prediction`, {
          method: "GET",
          headers: authHeaders,
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(
            body?.detail ||
              body?.message ||
              `Failed to load predictions (${res.status})`
          );
        }
        const normalized = normalizePredictionPayload(body);
        setPredictionState(normalized);
        recordSnapshot(normalized, showLoader ? "Initial Load" : "Refresh");
      } catch (err) {
        setError(err?.message || "Unable to load intrusion predictions.");
      } finally {
        if (showLoader) setLoading(false);
      }
    },
    [authHeaders, recordSnapshot]
  );

  async function handleRunPrediction() {
    if (analyzing) return;
    setAnalyzing(true);
    setError("");
    setNotice("");
    try {
      const res = await fetch(`${API_BASE}/api/intrusion-prediction/analyze`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          force_high_risk_demo: false,
          use_benchmark_fallback: false,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          body?.detail ||
            body?.message ||
            `Prediction analysis failed (${res.status})`
        );
      }
      const normalized = normalizePredictionPayload(body);
      setPredictionState(normalized);
      recordSnapshot(normalized, "AI Prediction Run");
      setNotice("New AI prediction snapshot completed and recorded.");
    } catch (err) {
      setError(err?.message || "Failed to run AI prediction.");
    } finally {
      setAnalyzing(false);
    }
  }

  useEffect(() => {
    fetchPrediction(true);
  }, [fetchPrediction]);

  const categories = predictionState.category_distribution || {};
  const categoryEntries = useMemo(
    () =>
      Object.entries(categories)
        .map(([name, count]) => ({
          name,
          count: Number(count) || 0,
        }))
        .sort((a, b) => b.count - a.count),
    [categories]
  );

  const totalCategoryCount = useMemo(
    () => categoryEntries.reduce((sum, item) => sum + item.count, 0),
    [categoryEntries]
  );

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (predictionState.history || []).filter((row) => {
      const lvl = String(row?.risk_level || "").toLowerCase();
      const matchesLevel =
        riskFilter === "ALL" || lvl === String(riskFilter).toLowerCase();
      if (!matchesLevel) return false;
      if (!q) return true;
      const hay = [
        row?.source_ip,
        row?.destination_ip,
        row?.protocol,
        row?.prediction,
        row?.risk_level,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [predictionState.history, riskFilter, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filteredRecords.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const paginatedRecords = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredRecords.slice(start, start + pageSize);
  }, [filteredRecords, safePage]);

  const firstRecordNum =
    filteredRecords.length === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const lastRecordNum = Math.min(filteredRecords.length, safePage * pageSize);

  const riskTierSummary = useMemo(() => {
    let high = 0;
    let medium = 0;
    let low = 0;
    for (const r of predictionState.history || []) {
      const score = Number(r?.risk_score ?? 0);
      if (score >= 75 || String(r?.risk_level || "").toLowerCase() === "high") {
        high += 1;
      } else if (
        score >= 40 ||
        String(r?.risk_level || "").toLowerCase() === "medium"
      ) {
        medium += 1;
      } else {
        low += 1;
      }
    }
    return { high, medium, low };
  }, [predictionState.history]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
      <div className="ns-page-header">
        <div>
          <h1>Intrusion Prediction</h1>
          <p>
            Switch tabs for Threat Prediction, Attack Probability Analysis, Risk
            Scoring, or Intrusion Trend Monitoring.
          </p>
        </div>

        <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
          <button
            type="button"
            className="ns-action-btn"
            onClick={() => fetchPrediction(false)}
            disabled={loading || analyzing}
          >
            <RefreshCw size={14} />
            Refresh Data
          </button>

          <button
            type="button"
            className="ns-action-btn primary"
            onClick={handleRunPrediction}
            disabled={analyzing}
          >
            <Play size={14} />
            {analyzing ? "Predicting..." : "Run New AI Prediction"}
          </button>
        </div>
      </div>

      <div
        className="ns-card"
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "10px",
        }}
      >
        <div style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}>
          {SUBTABS.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                className={`ns-action-btn ${active ? "primary" : ""}`}
                onClick={() => setActiveTab(tab.id)}
              >
                <span>{tab.label}</span>
                <span className="ns-badge">{tab.badge}</span>
              </button>
            );
          })}
        </div>
      </div>

      {error && (
        <div className="ns-banner error">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="ns-banner success">
          <CheckCircle2 size={16} />
          <span>{notice}</span>
        </div>
      )}

      <div className="ns-banner info">
        <Activity size={16} />
        <span>
          <strong>AI prediction information:</strong> Threat predictions, attack
          probabilities, and risk scores are model outputs—confirm underlying
          packet and flow behavior before treating as a confirmed incident.
        </span>
      </div>

      <div className="ns-kpi-grid">
        <div className="ns-card">
          <div className="ns-kpi-top">
            <span>Total Prediction Records</span>
            <Cpu size={15} />
          </div>
          <div className="ns-kpi-value">
            {loading ? 0 : predictionState.total_records}
          </div>
          <div className="ns-kpi-sub">Historical AI flow evaluations</div>
        </div>

        <div className="ns-card">
          <div className="ns-kpi-top">
            <span>Average Attack Probability</span>
            <TrendingUp size={15} />
          </div>
          <div className="ns-kpi-value">
            {Number(predictionState.average_attack_probability || 0).toFixed(2)}%
          </div>
          <div className="ns-kpi-sub">Mean model attack likelihood</div>
        </div>

        <div className="ns-card">
          <div className="ns-kpi-top">
            <span>Highest Recorded Risk Score</span>
            <ShieldAlert size={15} />
          </div>
          <div className="ns-kpi-value">
            {Number(predictionState.highest_risk_score || 0).toFixed(2)}
          </div>
          <div className="ns-kpi-sub">
            Peak risk score (0–100 scale) • {predictionState.risk_rating}
          </div>
        </div>

        <div className="ns-card">
          <div className="ns-kpi-top">
            <span>AI Threat Categories</span>
            <BarChart3 size={15} />
          </div>
          <div className="ns-kpi-value">{categoryEntries.length}</div>
          <div className="ns-kpi-sub">Distinct predicted classes</div>
        </div>
      </div>

      {/* Tab 1: Threat Prediction */}
      {activeTab === "threat" && (
        <div className="ns-card">
          <div
            className="ns-card-header"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "12px",
              flexWrap: "wrap",
            }}
          >
            <div>
              <h2 className="ns-card-title">Threat Prediction & Flow Records</h2>
              <p className="ns-card-subtitle">
                Showing {firstRecordNum}–{lastRecordNum} of{" "}
                {filteredRecords.length} matching records
              </p>
            </div>

            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <div style={{ position: "relative" }}>
                <Search
                  size={14}
                  style={{
                    position: "absolute",
                    left: "10px",
                    top: "50%",
                    transform: "translateY(-50%)",
                    color: "var(--text-muted)",
                  }}
                />
                <input
                  type="text"
                  className="ns-input"
                  style={{ paddingLeft: "30px", minWidth: "210px" }}
                  placeholder="Search IP, protocol, class..."
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setPage(1);
                  }}
                />
              </div>

              <select
                className="ns-select"
                value={riskFilter}
                onChange={(e) => {
                  setRiskFilter(e.target.value);
                  setPage(1);
                }}
              >
                <option value="ALL">All Risk Levels</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
          </div>

          {paginatedRecords.length === 0 ? (
            <div className="ns-empty-state" style={{ padding: "28px 16px" }}>
              <div style={{ fontWeight: 600, marginBottom: "4px" }}>
                No flow or prediction records match the current view.
              </div>
              <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                Run a new AI prediction or adjust your search and risk filter.
              </div>
            </div>
          ) : (
            <>
              <div style={{ overflowX: "auto" }}>
                <table className="ns-table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Destination IP</th>
                      <th>Protocol</th>
                      <th>Prediction</th>
                      <th>Attack Prob</th>
                      <th>Risk Score</th>
                      <th>Risk Level</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paginatedRecords.map((row) => (
                      <tr key={row.id}>
                        <td className="ns-mono-num">{row.source_ip}</td>
                        <td className="ns-mono-num">{row.destination_ip}</td>
                        <td>{row.protocol}</td>
                        <td>{row.prediction}</td>
                        <td className="ns-mono-num">
                          {Number(row.attack_probability || 0).toFixed(2)}%
                        </td>
                        <td className="ns-mono-num">
                          {Number(row.risk_score || 0).toFixed(2)}
                        </td>
                        <td>
                          <span
                            className="ns-badge"
                            style={getRiskBadgeStyle(row.risk_level)}
                          >
                            {row.risk_level}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginTop: "12px",
                  fontSize: "12.5px",
                }}
              >
                <span>
                  Page {safePage} of {totalPages}
                </span>
                <div style={{ display: "flex", gap: "8px" }}>
                  <button
                    type="button"
                    className="ns-action-btn"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="ns-action-btn"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* Tab 2: Attack Probability Analysis */}
      {activeTab === "probability" && (
        <div className="ns-card">
          <div className="ns-card-header">
            <div>
              <h2 className="ns-card-title">Attack Probability by Category</h2>
              <p className="ns-card-subtitle">
                Distribution across {totalCategoryCount} total classified events
              </p>
            </div>
          </div>

          {categoryEntries.length === 0 ? (
            <div className="ns-empty-state" style={{ padding: "24px 16px" }}>
              No probability category distribution available yet.
            </div>
          ) : (
            <div style={{ width: "100%", height: "260px" }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={categoryEntries}
                  margin={{ top: 10, right: 16, left: 0, bottom: 20 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis
                    dataKey="name"
                    tick={{ fontSize: 11, fill: "#475569" }}
                  />
                  <YAxis tick={{ fontSize: 11, fill: "#475569" }} />
                  <Tooltip />
                  <Bar dataKey="count" name="Events">
                    {categoryEntries.map((entry, idx) => (
                      <Cell
                        key={entry.name}
                        fill={CHART_COLORS[idx % CHART_COLORS.length]}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      )}

      {/* Tab 3: Risk Scoring */}
      {activeTab === "risk" && (
        <div className="ns-card">
          <div className="ns-card-header">
            <div>
              <h2 className="ns-card-title">Risk Scoring Summary</h2>
              <p className="ns-card-subtitle">
                Current Peak Risk Rating:{" "}
                <strong>{predictionState.risk_rating}</strong> (
                {Number(predictionState.highest_risk_score || 0).toFixed(2)} /
                100)
              </p>
            </div>
          </div>

          <div className="ns-kpi-grid" style={{ marginBottom: "12px" }}>
            <div
              className="ns-sev-box"
              style={{ backgroundColor: "#fef2f2", borderColor: "#fecaca" }}
            >
              <div
                style={{ fontSize: "12px", fontWeight: 600, color: "#b91c1c" }}
              >
                High Risk
              </div>
              <div
                className="ns-kpi-value"
                style={{ margin: "6px 0 0", color: "#991b1b" }}
              >
                {riskTierSummary.high}
              </div>
            </div>

            <div
              className="ns-sev-box"
              style={{ backgroundColor: "#fffbeb", borderColor: "#fde68a" }}
            >
              <div
                style={{ fontSize: "12px", fontWeight: 600, color: "#b45309" }}
              >
                Medium Risk
              </div>
              <div
                className="ns-kpi-value"
                style={{ margin: "6px 0 0", color: "#92400e" }}
              >
                {riskTierSummary.medium}
              </div>
            </div>

            <div
              className="ns-sev-box"
              style={{ backgroundColor: "#eaf6ee", borderColor: "#b7e4c7" }}
            >
              <div
                style={{ fontSize: "12px", fontWeight: 600, color: "#15803d" }}
              >
                Low Risk
              </div>
              <div
                className="ns-kpi-value"
                style={{ margin: "6px 0 0", color: "#166534" }}
              >
                {riskTierSummary.low}
              </div>
            </div>
          </div>

          {predictionState.explanation && (
            <p style={{ margin: "6px 0", fontSize: "13px" }}>
              {predictionState.explanation}
            </p>
          )}
          {predictionState.formula && (
            <code
              style={{
                display: "block",
                padding: "8px 10px",
                borderRadius: "6px",
                backgroundColor: "#f1f5f9",
                fontSize: "12px",
              }}
            >
              {predictionState.formula}
            </code>
          )}
        </div>
      )}

      {/* Tab 4: Intrusion Trend Monitoring */}
      {activeTab === "trend" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
          <div className="ns-content-grid">
            <div className="ns-card">
              <div className="ns-card-header">
                <div>
                  <h2 className="ns-card-title">Intrusion Probability Trend</h2>
                  <p className="ns-card-subtitle">
                    Forecast Outlook:{" "}
                    <strong>
                      {predictionState.future_predicted
                        ? "Future Attacks Projected"
                        : "No Immediate Surge Projected"}
                    </strong>
                  </p>
                </div>
              </div>

              {(() => {
                const chronologicalHistory = [...trendHistory]
                  .reverse()
                  .map((snap) => ({
                    time_interval: snap.recordedAt,
                    full_timestamp: snap.recordedFullAt || snap.recordedAt,
                    source_label: snap.source,
                    average_attack_probability: Number(
                      snap.averageAttackProbability || 0
                    ),
                    flow_count: Number(snap.totalRecords || 0),
                  }));

                const usingRecordedHistory =
                  predictionState.trend_points.length === 0 &&
                  chronologicalHistory.length > 0;

                const effectiveTrendPoints =
                  predictionState.trend_points.length > 0
                    ? predictionState.trend_points
                    : usingRecordedHistory
                    ? chronologicalHistory
                    : Number(predictionState.average_attack_probability || 0) > 0
                    ? [
                        {
                          time_interval: "Current Snapshot",
                          full_timestamp: "Current Snapshot",
                          source_label: "Baseline",
                          average_attack_probability: Number(
                            predictionState.average_attack_probability || 0
                          ),
                          flow_count: Number(predictionState.total_records || 0),
                        },
                      ]
                    : [];

                if (effectiveTrendPoints.length === 0) {
                  return (
                    <div
                      className="ns-empty-state"
                      style={{ padding: "28px 16px" }}
                    >
                      <div style={{ fontWeight: 600, marginBottom: "4px" }}>
                        No trend interval points returned yet.
                      </div>
                      <div
                        style={{
                          fontSize: "12px",
                          color: "var(--text-muted)",
                        }}
                      >
                        Run additional prediction snapshots over time to populate
                        multi-interval probability trends.
                      </div>
                    </div>
                  );
                }

                const xTickInterval = getTrendTickInterval(
                  effectiveTrendPoints.length
                );

                return (
                  <div
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: "8px",
                    }}
                  >
                    <div style={{ width: "100%", height: "235px" }}>
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart
                          data={effectiveTrendPoints}
                          margin={{ top: 10, right: 18, left: 0, bottom: 12 }}
                        >
                          <CartesianGrid
                            strokeDasharray="3 3"
                            stroke="#e2e8f0"
                          />
                          <XAxis
                            dataKey="time_interval"
                            interval={xTickInterval}
                            minTickGap={28}
                            tick={{ fontSize: 11, fill: "#475569" }}
                          />
                          <YAxis
                            domain={[0, "auto"]}
                            tick={{ fontSize: 11, fill: "#475569" }}
                          />
                          <Tooltip
                            formatter={(val) => [
                              `${Number(val || 0).toFixed(2)}%`,
                              "Attack Probability",
                            ]}
                            labelFormatter={(label, payload) => {
                              const row = payload?.[0]?.payload;
                              if (row?.source_label) {
                                return `${label} • ${row.source_label}`;
                              }
                              return String(label || "");
                            }}
                          />
                          <Area
                            type="monotone"
                            dataKey="average_attack_probability"
                            stroke="#0284c7"
                            fill="#e0f2fe"
                            strokeWidth={2}
                            dot={{ r: 3.5, fill: "#0284c7" }}
                            name="Attack Probability (%)"
                          />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>

                    {usingRecordedHistory ? (
                      <div
                        style={{
                          fontSize: "11.5px",
                          color: "var(--text-muted)",
                        }}
                      >
                        Plotting {chronologicalHistory.length} recorded
                        snapshot(s) with automatic axis spacing. Hover any point
                        or select a row below to inspect exact values.
                      </div>
                    ) : (
                      predictionState.trend_points.length === 0 && (
                        <div
                          style={{
                            fontSize: "11.5px",
                            color: "var(--text-muted)",
                          }}
                        >
                          Showing current single-snapshot baseline (
                          {Number(
                            predictionState.average_attack_probability || 0
                          ).toFixed(2)}
                          %). Run additional prediction snapshots over time to
                          build a multi-interval trend curve.
                        </div>
                      )
                    )}
                  </div>
                );
              })()}
            </div>

            <div className="ns-card">
              <div className="ns-card-header">
                <div>
                  <h2 className="ns-card-title">Category Share Pie</h2>
                  <p className="ns-card-subtitle">
                    Relative weight of predicted classes
                  </p>
                </div>
              </div>

              {categoryEntries.length > 0 ? (
                <div
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: "10px",
                  }}
                >
                  <div style={{ width: "100%", height: "220px" }}>
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={categoryEntries}
                          dataKey="count"
                          nameKey="name"
                          cx="50%"
                          cy="50%"
                          innerRadius={46}
                          outerRadius={76}
                          paddingAngle={3}
                        >
                          {categoryEntries.map((entry, idx) => (
                            <Cell
                              key={entry.name}
                              fill={CHART_COLORS[idx % CHART_COLORS.length]}
                            />
                          ))}
                        </Pie>
                        <Tooltip />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>

                  <div
                    style={{
                      display: "flex",
                      flexWrap: "wrap",
                      gap: "8px 14px",
                      fontSize: "12px",
                    }}
                  >
                    {categoryEntries.map((entry, idx) => (
                      <span
                        key={entry.name}
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: "6px",
                        }}
                      >
                        <span
                          style={{
                            width: "9px",
                            height: "9px",
                            borderRadius: "50%",
                            backgroundColor:
                              CHART_COLORS[idx % CHART_COLORS.length],
                            display: "inline-block",
                          }}
                        />
                        <span>{entry.name}:</span>
                        <strong className="ns-mono-num">{entry.count}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              ) : (
                <div
                  className="ns-empty-state"
                  style={{ padding: "28px 16px" }}
                >
                  No threat category distribution available yet.
                </div>
              )}
            </div>
          </div>

          <div className="ns-card">
            <div
              className="ns-card-header"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "12px",
                flexWrap: "wrap",
              }}
            >
              <div>
                <h2 className="ns-card-title">
                  Prediction Snapshot History & Value Inspector
                </h2>
                <p className="ns-card-subtitle">
                  Click any recorded snapshot ({trendHistory.length} saved) to
                  inspect its metrics, category counts, and full payload values.
                </p>
              </div>

              {trendHistory.length > 0 && (
                <button
                  type="button"
                  className="ns-action-btn"
                  onClick={handleClearTrendHistory}
                >
                  Clear History
                </button>
              )}
            </div>

            {trendHistory.length === 0 ? (
              <div
                className="ns-empty-state"
                style={{ padding: "24px 16px" }}
              >
                <div style={{ fontWeight: 600, marginBottom: "4px" }}>
                  No history snapshots recorded yet.
                </div>
                <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                  Click Refresh Data or Run New AI Prediction to record
                  snapshots and inspect their values.
                </div>
              </div>
            ) : (
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
                  gap: "16px",
                  alignItems: "start",
                }}
              >
                <div style={{ overflowX: "auto" }}>
                  <table className="ns-table">
                    <thead>
                      <tr>
                        <th>Recorded</th>
                        <th>Source</th>
                        <th>Records</th>
                        <th>Avg Prob</th>
                        <th>Peak Risk</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {trendHistory.map((snap) => {
                        const isSelected = inspectedSnapshot?.id === snap.id;
                        return (
                          <tr
                            key={snap.id}
                            onClick={() => setSelectedSnapshotId(snap.id)}
                            style={{
                              cursor: "pointer",
                              backgroundColor: isSelected
                                ? "#f0f9ff"
                                : undefined,
                            }}
                          >
                            <td className="ns-mono-num">{snap.recordedAt}</td>
                            <td>{snap.source}</td>
                            <td className="ns-mono-num">
                              {snap.totalRecords}
                            </td>
                            <td className="ns-mono-num">
                              {Number(snap.averageAttackProbability).toFixed(2)}
                              %
                            </td>
                            <td className="ns-mono-num">
                              {Number(snap.highestRiskScore).toFixed(2)}
                            </td>
                            <td>
                              <button
                                type="button"
                                className="ns-action-btn"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSelectedSnapshotId(snap.id);
                                }}
                              >
                                {isSelected ? "Inspecting" : "Inspect"}
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {inspectedSnapshot && (
                  <div
                    className="ns-card"
                    style={{
                      backgroundColor: "#f8fafc",
                      border: "1px solid #e2e8f0",
                    }}
                  >
                    <h3 style={{ margin: "0 0 10px", fontSize: "15px" }}>
                      Inspected Snapshot Values ({inspectedSnapshot.recordedAt})
                    </h3>

                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                        gap: "8px 14px",
                        fontSize: "13px",
                        marginBottom: "12px",
                      }}
                    >
                      <div>
                        <span style={{ color: "var(--text-muted)" }}>
                          Source:{" "}
                        </span>
                        <strong>{inspectedSnapshot.source}</strong>
                      </div>
                      <div>
                        <span style={{ color: "var(--text-muted)" }}>
                          Risk Rating:{" "}
                        </span>
                        <strong>{inspectedSnapshot.riskRating}</strong>
                      </div>
                      <div>
                        <span style={{ color: "var(--text-muted)" }}>
                          Total Records:{" "}
                        </span>
                        <strong className="ns-mono-num">
                          {inspectedSnapshot.totalRecords}
                        </strong>
                      </div>
                      <div>
                        <span style={{ color: "var(--text-muted)" }}>
                          Avg Attack Prob:{" "}
                        </span>
                        <strong className="ns-mono-num">
                          {Number(
                            inspectedSnapshot.averageAttackProbability
                          ).toFixed(2)}
                          %
                        </strong>
                      </div>
                      <div>
                        <span style={{ color: "var(--text-muted)" }}>
                          Highest Risk Score:{" "}
                        </span>
                        <strong className="ns-mono-num">
                          {Number(inspectedSnapshot.highestRiskScore).toFixed(
                            2
                          )}
                        </strong>
                      </div>
                      <div>
                        <span style={{ color: "var(--text-muted)" }}>
                          Future Surge:{" "}
                        </span>
                        <strong>
                          {inspectedSnapshot.futurePredicted ? "Yes" : "No"}
                        </strong>
                      </div>
                    </div>

                    <div style={{ fontSize: "12.5px", marginBottom: "10px" }}>
                      <div style={{ fontWeight: 600, marginBottom: "4px" }}>
                        Threat Category Breakdown
                      </div>
                      {inspectedSnapshot.topCategories.length > 0 ? (
                        <div
                          style={{
                            display: "flex",
                            flexWrap: "wrap",
                            gap: "6px",
                          }}
                        >
                          {inspectedSnapshot.topCategories.map((cat) => (
                            <span
                              key={cat.name}
                              className="ns-badge"
                              style={{ padding: "3px 8px", fontSize: "11.5px" }}
                            >
                              {cat.name}: {cat.count}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span style={{ color: "var(--text-muted)" }}>
                          No category counts in this snapshot
                        </span>
                      )}
                    </div>

                    <pre
                      style={{
                        margin: 0,
                        padding: "10px",
                        borderRadius: "8px",
                        backgroundColor: "#0f172a",
                        color: "#e2e8f0",
                        fontSize: "11.5px",
                        overflowX: "auto",
                      }}
                    >
                      {JSON.stringify(inspectedSnapshot, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}