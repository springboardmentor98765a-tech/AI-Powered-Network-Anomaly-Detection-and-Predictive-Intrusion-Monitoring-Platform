import React, { useEffect, useState } from "react";

import {
  Brain,
  ShieldCheck,
  AlertTriangle,
  Activity,
  RefreshCw
} from "lucide-react";

import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip
} from "recharts";

const API =
  import.meta.env.VITE_API_URL ||
  "http://localhost:8000";

const panel = {
  background: "#111827",
  border: "1px solid #253247",
  borderRadius: "12px",
  padding: "20px",
  marginBottom: "20px"
};

const grid = {
  display: "grid",
  gridTemplateColumns:
    "repeat(auto-fit, minmax(180px, 1fr))",
  gap: "16px"
};

const inputStyle = {
  width: "100%",
  boxSizing: "border-box",
  padding: "10px",
  background: "#0b1220",
  border: "1px solid #334155",
  borderRadius: "6px",
  color: "#f8fafc"
};

const buttonStyle = {
  background: "#0891b2",
  color: "#ffffff",
  border: "none",
  borderRadius: "7px",
  padding: "11px 18px",
  cursor: "pointer",
  fontWeight: "600"
};

const SSH_SAMPLE = {
  "Dst Port": 22,
  "Protocol": 6,
  "Flow Duration": 555650,
  "Tot Fwd Pkts": 22,
  "Tot Bwd Pkts": 22,
  "TotLen Fwd Pkts": 1928,
  "TotLen Bwd Pkts": 2665,
  "Fwd Pkt Len Max": 640,
  "Bwd Pkt Len Max": 976,
  "SYN Flag Cnt": 0,
  "RST Flag Cnt": 0,
  "ACK Flag Cnt": 0,
  "Fwd Pkt Len Mean": 87.6363636364,
  "Bwd Pkt Len Mean": 121.1363636364,
  "Fwd Pkt Len Std": 137.7805520365,
  "Bwd Pkt Len Std": 258.6415602914,
  "Flow IAT Mean": 12922.0930232558,
  "Flow IAT Std": 38554.860044959,
  "Flow IAT Max": 231137,
  "Flow IAT Min": 4
};

async function apiRequest(path, options = {}) {

  const response = await fetch(`${API}${path}`, {
    ...options,
    credentials: "include"
  });

  const result = await response.json();

  if (!response.ok) {
    throw new Error(
      typeof result.detail === "string"
        ? result.detail
        : `Request failed: ${response.status}`
    );
  }

  return result;
}

function percent(value, digits = 2) {
  return value == null
    ? "—"
    : `${(Number(value) * 100).toFixed(digits)}%`;
}

function MetricCard({ title, value, color = "#22d3ee" }) {

  return (
    <div style={{
      ...panel,
      background: "#0b1220",
      marginBottom: 0
    }}>
      <p style={{ color: "#94a3b8" }}>
        {title}
      </p>

      <h2 style={{ color }}>
        {value}
      </h2>
    </div>
  );
}

export default function MLAnalysis() {

  const [status, setStatus] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [features, setFeatures] = useState([]);
  const [inputs, setInputs] = useState({});
  const [prediction, setPrediction] = useState(null);

  const [loading, setLoading] = useState(true);
  const [predicting, setPredicting] = useState(false);
  const [error, setError] = useState("");
  const [predictionError, setPredictionError] =
    useState("");

  async function loadMLData() {

    setLoading(true);
    setError("");

    try {

      const [statusData, metricsData, featureData] =
        await Promise.all([
          apiRequest("/ml/status"),
          apiRequest("/ml/metrics"),
          apiRequest("/ml/features")
        ]);

      setStatus(statusData);
      setMetrics(metricsData);
      setFeatures(featureData.features || []);

    } catch (err) {

      setError(err.message);

    } finally {

      setLoading(false);
    }
  }

  useEffect(() => {
    loadMLData();
  }, []);

  function loadSample() {

    setInputs({ ...SSH_SAMPLE });
    setPrediction(null);
    setPredictionError("");
  }

  async function runPrediction(event) {

    event.preventDefault();

    setPredicting(true);
    setPredictionError("");
    setPrediction(null);

    try {

      const payload = {};

      for (const feature of features) {

        const value = inputs[feature];

        if (
          value === undefined ||
          value === "" ||
          !Number.isFinite(Number(value))
        ) {
          throw new Error(
            `Enter a valid value for ${feature}.`
          );
        }

        payload[feature] = Number(value);
      }

      const result = await apiRequest(
        "/ml/predict",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            features: payload
          })
        }
      );

      setPrediction(result);

    } catch (err) {

      setPredictionError(err.message);

    } finally {

      setPredicting(false);
    }
  }

  const classifier =
    metrics?.classifier?.metrics;

  const anomaly =
    metrics?.anomaly_detector?.metrics;

  const importance =
    classifier?.feature_importance
      ?.slice(0, 10) || [];

  const classes = classifier?.classes || [];

  const matrix =
    classifier?.confusion_matrix || [];

  const risk =
    prediction?.assessment?.risk_level;

  const riskColor =
    risk === "CRITICAL" ? "#ef4444" :
    risk === "HIGH" ? "#f87171" :
    risk === "MEDIUM" ? "#fbbf24" :
    risk === "LOW" ? "#22c55e" :
    "#94a3b8";

  return (

    <div style={{ color: "#f8fafc" }}>

      <div style={panel}>

        <div style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "12px"
        }}>

          <h2>
            <Brain size={24} color="#a855f7" />
            {" "}AI Detection Engine
          </h2>

          <button
            style={buttonStyle}
            onClick={loadMLData}
            disabled={loading}
          >
            <RefreshCw size={15} />
            {" "}Refresh
          </button>

        </div>

        <p style={{ color: "#94a3b8" }}>
          Random Forest classification and Isolation
          Forest anomaly detection.
        </p>

        <p style={{
          color: status?.engine_ready
            ? "#22c55e"
            : "#fbbf24"
        }}>
          {loading
            ? "Loading AI engine..."
            : status?.engine_ready
              ? "● AI Engine Ready"
              : "● AI Engine Not Ready"}
        </p>

        <p>
          Engine Mode: {status?.mode || "—"}
        </p>

        <p>
          Engine Version: {status?.engine_version || "—"}
        </p>

        {status?.errors?.map((message, index) => (
          <p key={index} style={{ color: "#f87171" }}>
            {message}
          </p>
        ))}

        {error && (
          <p style={{ color: "#f87171" }}>
            {error}
          </p>
        )}

      </div>

      {/* RANDOM FOREST METRICS */}

      <div style={panel}>

        <h3>
          <ShieldCheck size={20} color="#22c55e" />
          {" "}Random Forest — Model Performance
        </h3>

        <p style={{ color: "#94a3b8" }}>
          Historical held-out dataset evaluation.
        </p>

        <div style={grid}>

          <MetricCard
            title="Accuracy"
            value={percent(classifier?.accuracy, 4)}
            color="#22c55e"
          />

          <MetricCard
            title="Weighted Precision"
            value={percent(classifier?.precision_weighted)}
          />

          <MetricCard
            title="Weighted Recall"
            value={percent(classifier?.recall_weighted)}
          />

          <MetricCard
            title="Macro F1 Score"
            value={percent(classifier?.f1_macro)}
          />

          <MetricCard
            title="Training Records"
            value={
              classifier?.training_records
                ?.toLocaleString() || "—"
            }
          />

          <MetricCard
            title="Testing Records"
            value={
              classifier?.testing_records
                ?.toLocaleString() || "—"
            }
          />

        </div>

      </div>

      {/* CONFUSION MATRIX */}

      <div style={panel}>

        <h3>Classification Confusion Matrix</h3>

        <p style={{ color: "#94a3b8" }}>
          Rows represent actual classes.
          Columns represent predicted classes.
        </p>

        <div style={{ overflowX: "auto" }}>

          <table style={{
            width: "100%",
            borderCollapse: "collapse"
          }}>

            <thead>

              <tr>

                <th style={{ padding: "12px" }}>
                  Actual / Predicted
                </th>

                {classes.map(label => (
                  <th
                    key={label}
                    style={{ padding: "12px" }}
                  >
                    {label}
                  </th>
                ))}

              </tr>

            </thead>

            <tbody>

              {matrix.map((row, i) => (

                <tr key={i}>

                  <th style={{ padding: "12px" }}>
                    {classes[i]}
                  </th>

                  {row.map((value, j) => (

                    <td
                      key={j}
                      style={{
                        padding: "16px",
                        textAlign: "center",
                        background:
                          i === j
                            ? "#064e3b"
                            : value > 0
                              ? "#7f1d1d"
                              : "#0b1220",
                        border: "1px solid #253247"
                      }}
                    >
                      {value.toLocaleString()}
                    </td>

                  ))}

                </tr>

              ))}

            </tbody>

          </table>

        </div>

      </div>

      {/* FEATURE IMPORTANCE */}

      <div style={panel}>

        <h3>Top 10 Important Network Features</h3>

        <ResponsiveContainer
          width="100%"
          height={380}
        >

          <BarChart
            data={importance}
            layout="vertical"
            margin={{ left: 20, right: 20 }}
          >

            <CartesianGrid
              stroke="#253247"
              strokeDasharray="3 3"
            />

            <XAxis
              type="number"
              stroke="#94a3b8"
            />

            <YAxis
              type="category"
              dataKey="feature"
              width={150}
              stroke="#94a3b8"
            />

            <Tooltip />

            <Bar
              dataKey="importance"
              fill="#22d3ee"
              name="Feature Importance"
              radius={[0, 5, 5, 0]}
            />

          </BarChart>

        </ResponsiveContainer>

      </div>

      {/* ANOMALY DETECTION */}

      <div style={panel}>

        <h3>
          <Activity size={20} color="#a855f7" />
          {" "}Isolation Forest — Anomaly Detection
        </h3>

        <p style={{ color: "#fbbf24" }}>
          Experimental anomaly detection.
          Original evaluation metrics are shown below.
        </p>

        <div style={grid}>

          <MetricCard
            title="Original Accuracy"
            value={percent(anomaly?.accuracy)}
          />

          <MetricCard
            title="Original Recall"
            value={percent(anomaly?.recall)}
          />

          <MetricCard
            title="Original False Positive Rate"
            value={percent(anomaly?.false_positive_rate)}
          />

          <MetricCard
            title="Active Experimental Threshold"
            value={status?.anomaly_threshold ?? "—"}
            color="#fbbf24"
          />

        </div>

        <p style={{
          color: "#94a3b8",
          marginTop: "18px"
        }}>
          The original evaluation used a different
          threshold. The active threshold requires
          independent validation before production use.
        </p>

      </div>

      {/* PREDICTION FORM */}

      <div style={panel}>

        <h3>Network Flow Prediction</h3>

        <p style={{ color: "#94a3b8" }}>
          Submit network flow features to the trained
          hybrid detection engine.
        </p>

        <button
          type="button"
          style={buttonStyle}
          onClick={loadSample}
        >
          Load Historical SSH Sample
        </button>

        <form onSubmit={runPrediction}>

          <div style={{
            ...grid,
            marginTop: "20px",
            marginBottom: "20px"
          }}>

            {features.map(feature => (

              <label key={feature}>

                <span style={{
                  display: "block",
                  marginBottom: "7px",
                  color: "#94a3b8"
                }}>
                  {feature}
                </span>

                <input
                  type="number"
                  step="any"
                  required
                  style={inputStyle}
                  value={inputs[feature] ?? ""}
                  onChange={event => {

                    setInputs(previous => ({
                      ...previous,
                      [feature]: event.target.value
                    }));

                    setPrediction(null);
                  }}
                />

              </label>

            ))}

          </div>

          <button
            type="submit"
            style={buttonStyle}
            disabled={
              predicting ||
              !status?.engine_ready ||
              features.length === 0
            }
          >
            {predicting
              ? "Analyzing Network Flow..."
              : "Run AI Prediction"}
          </button>

        </form>

        {predictionError && (
          <p style={{ color: "#f87171" }}>
            {predictionError}
          </p>
        )}

      </div>

      {/* PREDICTION RESULT */}

      {prediction && (

        <div style={panel}>

          <h3>
            <AlertTriangle size={22} color={riskColor} />
            {" "}Hybrid Threat Assessment
          </h3>

          <div style={grid}>

            <MetricCard
              title="Predicted Traffic Class"
              value={
                prediction.random_forest?.predicted_class
                || "—"
              }
            />

            <MetricCard
              title="Model Confidence (Uncalibrated)"
              value={percent(
                prediction.random_forest?.confidence
              )}
            />

            <MetricCard
              title="Anomaly Detected"
              value={
                prediction.isolation_forest?.is_anomaly
                  ? "YES"
                  : "NO"
              }
            />

            <MetricCard
              title="Risk Level"
              value={risk || "—"}
              color={riskColor}
            />

            <MetricCard
              title="Anomaly Score"
              value={
                prediction.isolation_forest
                  ?.anomaly_score ?? "—"
              }
            />

            <MetricCard
              title="Classification"
              value={
                prediction.assessment?.classification
                || "—"
              }
              color={riskColor}
            />

          </div>

          <p style={{
            color: riskColor,
            marginTop: "20px"
          }}>
            {prediction.assessment?.description}
          </p>

          <p>
            Manual Review Required:{" "}
            {prediction.assessment?.requires_review
              ? "Yes"
              : "No"}
          </p>

          <h4>Class Probabilities</h4>

          {Object.entries(
            prediction.random_forest
              ?.class_probabilities || {}
          ).map(([label, value]) => (

            <div key={label} style={{
              marginBottom: "14px"
            }}>

              <p>
                {label}: {percent(value)}
              </p>

              <div style={{
                height: "9px",
                background: "#253247",
                borderRadius: "5px"
              }}>

                <div style={{
                  width: `${value * 100}%`,
                  height: "100%",
                  background: "#22d3ee",
                  borderRadius: "5px"
                }} />

              </div>

            </div>

          ))}

        </div>

      )}

      {/* MODEL LIMITATIONS */}

      <div style={panel}>

        <h3>Model Limitations</h3>

        <ul style={{
          color: "#94a3b8",
          lineHeight: "1.9"
        }}>

          {(classifier?.limitations || [])
            .map((item, index) => (
              <li key={index}>{item}</li>
            ))}

          <li>
            Anomaly detection remains experimental.
          </li>

          <li>
            Historical flow classification does not
            constitute future attack forecasting.
          </li>

        </ul>

      </div>

    </div>
  );
}