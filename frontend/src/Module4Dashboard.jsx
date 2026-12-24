import { useCallback, useEffect, useState } from "react";

const API = "http://127.0.0.1:8000";

export default function Module4Dashboard({ token }) {
  const [model, setModel] = useState(null);
  const [prediction, setPrediction] = useState(null);
  const [risk, setRisk] = useState(null);
  const [forecast, setForecast] = useState(null);
  const [featuresText, setFeaturesText] = useState("");
  const [anomalyScore, setAnomalyScore] = useState(50);
  const [minutes, setMinutes] = useState(60);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const request = useCallback(async (url, options = {}) => {
    const response = await fetch(`${API}${url}`, {
      ...options,
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        ...options.headers,
      },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || `Request failed (${response.status})`);
    }
    return data;
  }, [token]);

  const loadOverview = useCallback(async () => {
    try {
      setError("");
      const [modelData, forecastData] = await Promise.all([
        request("/module4/model-info"),
        request(`/module4/forecast?minutes=${minutes}`),
      ]);
      setModel(modelData);
      setForecast(forecastData);
    } catch (err) {
      setError(err.message || "Unable to load Module 4 data.");
    }
  }, [request, minutes]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  const runPrediction = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    setMessage("");
    setPrediction(null);
    setRisk(null);

    try {
      const parsed = JSON.parse(featuresText);
      if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") {
        throw new Error("Enter a JSON object containing the 78 numeric model features.");
      }
      if (Object.keys(parsed).length !== 78) {
        throw new Error(`The model requires 78 features; your input contains ${Object.keys(parsed).length}.`);
      }
      if (Object.values(parsed).some((value) => value === "" || value === null || !Number.isFinite(Number(value)))) {
        throw new Error("Every feature must contain a numeric value.");
      }

      const numericFeatures = Object.fromEntries(
        Object.entries(parsed).map(([key, value]) => [key, Number(value)])
      );

      const predictionData = await request("/module4/predict", {
        method: "POST",
        body: JSON.stringify({ features: numericFeatures }),
      });
      setPrediction(predictionData);

      const riskData = await request("/module4/risk", {
        method: "POST",
        body: JSON.stringify({
          features: numericFeatures,
          anomaly_score: Number(anomalyScore),
        }),
      });
      setRisk(riskData);
      setMessage("Prediction and risk assessment completed.");
    } catch (err) {
      setError(err instanceof SyntaxError ? "Invalid JSON. Check the feature object format." : err.message);
    } finally {
      setLoading(false);
    }
  };

  const value = (item) => item === null || item === undefined ? "—" :
    typeof item === "object" ? JSON.stringify(item) : String(item);

  const predictionLabel =
    prediction?.prediction ?? prediction?.predicted_class ??
    prediction?.label ?? prediction?.classification ?? "Prediction returned";

  const attackProbability =
    prediction?.attack_probability ?? prediction?.probability ??
    prediction?.attack_probability_percent;

  const riskScore = risk?.risk_score ?? risk?.score ?? risk?.riskScore;
  const riskLevel = risk?.risk_level ?? risk?.level ?? "Assessment complete";
  const patterns = forecast?.repeated_patterns ?? forecast?.patterns ?? [];

  const percent = (number) => {
    if (number === null || number === undefined || !Number.isFinite(Number(number))) return "—";
    const n = Number(number);
    return `${(n <= 1 ? n * 100 : n).toFixed(2)}%`;
  };

  const metric = (key) => {
    const direct = model?.[key];
    const nested = model?.metrics?.[key];
    const result = direct ?? nested;
    return result === undefined || result === null ? "—" :
      `${(Number(result) <= 1 ? Number(result) * 100 : Number(result)).toFixed(2)}%`;
  };

  return (
    <div className="network-page module4-page">
      <div className="page-title-row">
        <div>
          <span className="eyebrow">MODULE 04 / PREDICTIVE SECURITY</span>
          <h2>Threat Prediction &amp; Risk Intelligence</h2>
          <p>Machine-learning attack probability, risk assessment and intrusion recurrence analysis.</p>
        </div>
        <button onClick={loadOverview} disabled={loading}>Refresh data</button>
      </div>

      {error && <div className="network-error">{error}</div>}
      {message && <div className="dashboard-message">{message}</div>}

      <section className="module4-model-banner">
        <div>
          <span className="eyebrow">PREDICTION ENGINE</span>
          <h3>{model?.model_name || model?.model || "Attack Probability Model"}</h3>
          <p>CIC-IDS2017 trained model · {model?.feature_count ?? 78} input features</p>
        </div>
        <span className={`module4-status ${model ? "ready" : ""}`}>
          {model ? "MODEL INFORMATION LOADED" : "LOADING MODEL"}
        </span>
      </section>

      <div className="network-stats-grid module4-metrics">
        <div className="network-stat-card"><span>Model accuracy</span><strong>{metric("accuracy")}</strong><small>Saved test-set metric</small></div>
        <div className="network-stat-card"><span>Precision</span><strong>{metric("precision")}</strong><small>Saved test-set metric</small></div>
        <div className="network-stat-card"><span>Recall</span><strong>{metric("recall")}</strong><small>Saved test-set metric</small></div>
        <div className="network-stat-card"><span>F1 score</span><strong>{metric("f1_score")}</strong><small>Saved test-set metric</small></div>
      </div>

      <div className="module4-two-column">
        <section className="network-panel">
          <h3>01 · ML Threat Prediction</h3>
          <p className="network-muted">Submit one complete CIC-IDS2017 flow feature record to the trained model.</p>
          <form className="module4-input-form" onSubmit={runPrediction}>
            <label htmlFor="m4-features">Feature data (JSON object — 78 numeric features)</label>
            <textarea
              id="m4-features"
              value={featuresText}
              onChange={(event) => setFeaturesText(event.target.value)}
              placeholder={'Paste a complete 78-feature JSON object here.\nAll model feature names must be included.'}
              required
            />
            <label htmlFor="m4-anomaly">Observed anomaly score (0–100)</label>
            <input
              id="m4-anomaly"
              type="number"
              min="0"
              max="100"
              value={anomalyScore}
              onChange={(event) => setAnomalyScore(event.target.value)}
              required
            />
            <button type="submit" disabled={loading || !token}>
              {loading ? "Analysing..." : "Predict threat & calculate risk"}
            </button>
          </form>
          <p className="network-footnote">
            The model requires all 78 feature names and numeric values. Live packet metadata alone is not a complete model input.
          </p>
        </section>

        <section className="network-panel module4-results-panel">
          <h3>02 · Prediction Results</h3>
          {!prediction ? <p className="module4-placeholder">Submit a valid feature record to view the predicted class and attack probability.</p> : (
            <>
              <div className={`module4-verdict ${String(predictionLabel).toUpperCase().includes("ATTACK") ? "attack" : ""}`}>
                <span>MODEL CLASSIFICATION</span>
                <strong>{value(predictionLabel)}</strong>
              </div>
              <div className="module4-probability-row"><span>Attack probability</span><strong>{percent(attackProbability)}</strong></div>
              <div className="module4-probability-row"><span>Benign probability</span><strong>{percent(prediction?.benign_probability)}</strong></div>
              <div className="module4-probability-row"><span>Model</span><strong>{value(prediction?.model_name)}</strong></div>
            </>
          )}

          <h3>03 · Risk Scoring</h3>
          {!risk ? <p className="module4-placeholder">Risk score will appear after prediction and assessment.</p> : (
            <>
              <div className="module4-risk-result">
                <span>Calculated risk score</span>
                <strong>{riskScore !== undefined ? `${Number(riskScore).toFixed(1)} / 100` : "—"}</strong>
                <span className={`risk-badge ${
                  String(riskLevel).toLowerCase().includes("critical") ? "risk-critical" :
                  String(riskLevel).toLowerCase().includes("high") ? "risk-high" :
                  String(riskLevel).toLowerCase().includes("moderate") ? "risk-medium" : "risk-low"
                }`}>{value(riskLevel)}</span>
                <p>{risk?.advisory || risk?.recommendation || "Review the assessment and investigate suspicious activity."}</p>
              </div>
              <p className="network-footnote">Risk combines attack probability, observed anomaly score and recurrence indicators.</p>
            </>
          )}
        </section>
      </div>

      <section className="network-panel">
        <div className="network-heading">
          <div>
            <h3>04 · Intrusion Recurrence Forecast</h3>
            <p>Repeated communication patterns observed in the current packet-monitoring window.</p>
          </div>
          <div className="network-controls">
            <label htmlFor="m4-window">Analysis window</label>
            <select id="m4-window" value={minutes} onChange={(event) => setMinutes(Number(event.target.value))}>
              <option value={15}>15 minutes</option>
              <option value={30}>30 minutes</option>
              <option value={60}>60 minutes</option>
              <option value={1440}>24 hours</option>
            </select>
          </div>
        </div>

        {forecast ? (
          <>
            <div className="module4-forecast-summary">
              <div><span>Recurrence score</span><strong>{value(forecast.recurrence_score)}</strong></div>
              <div><span>Recurrence level</span><strong>{value(forecast.recurrence_level)}</strong></div>
              <div><span>Repeated patterns</span><strong>{Array.isArray(patterns) ? patterns.length : "—"}</strong></div>
            </div>
            <div className="table-container">
              <table>
                <thead><tr><th>Repeated pattern</th><th>Occurrences</th><th>Details</th></tr></thead>
                <tbody>
                  {Array.isArray(patterns) && patterns.length ? patterns.map((item, index) => (
                    <tr key={index}>
                      <td>{value(item.signature ?? item.pattern ?? item.source_ip ?? `Pattern ${index + 1}`)}</td>
                      <td>{value(item.count ?? item.occurrences ?? item.frequency)}</td>
                      <td>{value(item)}</td>
                    </tr>
                  )) : <tr><td colSpan="3">No repeated patterns reported in this window.</td></tr>}
                </tbody>
              </table>
            </div>
            <p className="network-footnote">
              This is a recurrence estimate from the current in-memory capture buffer, not an exact prediction of when an attack will occur. The buffer resets when the backend restarts.
            </p>
          </>
        ) : <p className="module4-placeholder">Forecast data is not available yet.</p>}
      </section>

      <section className="network-panel module4-method-panel">
        <h3>Risk calculation methodology</h3>
        <div className="module4-formula">
          Risk = (0.70 × Attack Probability) + (0.20 × Anomaly Score) + (0.10 × Recurrence Score)
        </div>
        <p className="network-footnote">
          Risk levels: Low (0–24), Moderate (25–49), High (50–74), Critical (75–100).
          These weights are configured engineering rules, not learned model parameters.
          Predictions are decision-support outputs and do not automatically block traffic.
        </p>
      </section>
    </div>
  );
}
