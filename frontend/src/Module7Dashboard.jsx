import { useCallback, useEffect, useMemo, useState } from "react";
import "./Module7Dashboard.css";

const API = "http://127.0.0.1:8000";

const formatPercent = (value) => {
  if (value === null || value === undefined || value === "") return "—";
  const number = Number(value);
  if (!Number.isFinite(number)) return String(value);
  return `${(number <= 1 ? number * 100 : number).toFixed(2)}%`;
};

const prettyClass = (value) =>
  String(value || "Unknown").replaceAll("_", " ").replace(/\s+/g, " ").trim();

function Module7Dashboard({ token, roleId }) {
  const [modelInfo, setModelInfo] = useState(null);
  const [featuresText, setFeaturesText] = useState("");
  const [prediction, setPrediction] = useState(null);
  const [error, setError] = useState("");
  const [loadingInfo, setLoadingInfo] = useState(true);
  const [predicting, setPredicting] = useState(false);

  const headers = useMemo(
    () => ({ Authorization: `Bearer ${token}` }),
    [token]
  );

  const fetchModelInfo = useCallback(async () => {
    if (!token || ![1, 2].includes(Number(roleId))) return;
    setLoadingInfo(true);
    setError("");
    try {
      const response = await fetch(`${API}/module7/model-info`, { headers });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Unable to load Module 7 model information.");
      }
      setModelInfo(data);
    } catch (err) {
      setError(err.message || "Module 7 model service is unavailable.");
    } finally {
      setLoadingInfo(false);
    }
  }, [headers, roleId, token]);

  useEffect(() => {
    fetchModelInfo();
  }, [fetchModelInfo]);

  const runPrediction = async (event) => {
    event.preventDefault();
    setError("");
    setPrediction(null);

    let features;
    try {
      features = JSON.parse(featuresText);
      if (!features || Array.isArray(features) || typeof features !== "object") {
        throw new Error("Enter a JSON object containing one flow's feature values.");
      }
      const count = Object.keys(features).length;
      if (count !== 78) {
        throw new Error(`Expected 78 feature values; received ${count}. Check the CIC-IDS2017 feature names and values.`);
      }
      for (const [name, value] of Object.entries(features)) {
        if (typeof value !== "number" || !Number.isFinite(value)) {
          throw new Error(`Feature "${name}" must have a finite numeric value.`);
        }
      }
    } catch (err) {
      setError(err.message || "Enter valid JSON feature data.");
      return;
    }

    setPredicting(true);
    try {
      const response = await fetch(`${API}/module7/predict`, {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({ features }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Multiclass prediction failed.");
      }
      setPrediction(data);
    } catch (err) {
      setError(err.message || "Unable to complete the prediction.");
    } finally {
      setPredicting(false);
    }
  };

  const predictedLabel =
    prediction?.predicted_attack ??
    prediction?.predicted_class ??
    prediction?.prediction ??
    prediction?.predicted_label ??
    prediction?.label ??
    prediction?.class_name ??
    "Prediction returned";

  const confidence =
    prediction?.confidence ??
    prediction?.prediction_probability ??
    prediction?.probability ??
    prediction?.confidence_score;

  const ranked = useMemo(() => {
    const raw =
      prediction?.top_predictions ??
      prediction?.class_probabilities ??
      prediction?.probabilities ??
      prediction?.all_probabilities ??
      prediction?.scores;

    if (Array.isArray(raw)) {
      return raw
        .map((item) => ({
          label:
            item.attack_type ??
            item.class_name ??
            item.label ??
            item.class ??
            item.name ??
            "Unknown",
          value: Number(item.probability ?? item.confidence ?? item.score ?? item.value ?? 0),
        }))
        .filter((item) => Number.isFinite(item.value))
        .sort((a, b) => b.value - a.value)
        .slice(0, 8);
    }

    if (raw && typeof raw === "object") {
      return Object.entries(raw)
        .map(([label, value]) => ({
          label,
          value: Number(
            typeof value === "object"
              ? value.probability ?? value.confidence ?? value.score ?? 0
              : value
          ),
        }))
        .filter((item) => Number.isFinite(item.value))
        .sort((a, b) => b.value - a.value)
        .slice(0, 8);
    }
    return [];
  }, [prediction]);

  const metricCards = [
    ["Test accuracy", formatPercent(modelInfo?.accuracy)],
    ["Balanced accuracy", formatPercent(modelInfo?.balanced_accuracy)],
    ["Macro F1-score", formatPercent(modelInfo?.macro_f1)],
    ["Weighted F1-score", formatPercent(modelInfo?.weighted_f1)],
  ];

  if (![1, 2].includes(Number(roleId))) {
    return (
      <section className="m7-page">
        <div className="m7-error">Module 7 is available to Admin and Analyst accounts only.</div>
      </section>
    );
  }

  return (
    <section className="m7-page">
      <div className="m7-hero">
        <div>
          <span className="m7-eyebrow">MODULE 7 · MULTICLASS MACHINE LEARNING</span>
          <h2>AI-Powered Intrusion Classification</h2>
          <p>
            Classify a network-flow record into one of 15 traffic classes using the
            trained CatBoost model.
          </p>
        </div>
        <div className="m7-hero-mark" aria-hidden="true">✦</div>
      </div>

      {error && <div className="m7-error" role="alert">{error}</div>}

      <div className="m7-model-strip">
        <div>
          <span className="m7-label">MODEL</span>
          <strong>{modelInfo?.model_name || "NetShield AI Multiclass Intrusion Detection"}</strong>
          <small>
            {modelInfo?.algorithm || "CatBoost"} · {modelInfo?.task || "Multiclass Classification"}
          </small>
        </div>
        <div className="m7-model-status">
          <span className={`m7-status-dot ${modelInfo?.status === "loaded" ? "is-ready" : ""}`} />
          {loadingInfo ? "Loading model…" : modelInfo?.status || "Status unavailable"}
        </div>
        <button type="button" className="m7-refresh" onClick={fetchModelInfo} disabled={loadingInfo}>
          {loadingInfo ? "Refreshing…" : "↻ Refresh model"}
        </button>
      </div>

      <div className="m7-metrics-grid">
        {metricCards.map(([label, value]) => (
          <article className="m7-metric-card" key={label}>
            <span>{label}</span>
            <strong>{loadingInfo ? "…" : value}</strong>
            <small>Saved test-set evaluation</small>
          </article>
        ))}
      </div>

      <div className="m7-details-grid">
        <article className="m7-panel m7-model-details">
          <div className="m7-panel-heading">
            <div>
              <span className="m7-step">MODEL PROFILE</span>
              <h3>Training configuration</h3>
            </div>
            <span className="m7-chip">CIC-IDS2017</span>
          </div>
          <div className="m7-detail-list">
            <div><span>Algorithm</span><strong>{modelInfo?.algorithm || "CatBoost"}</strong></div>
            <div><span>Traffic classes</span><strong>{modelInfo?.number_of_classes ?? modelInfo?.classes?.length ?? 15}</strong></div>
            <div><span>Input features</span><strong>{modelInfo?.number_of_features ?? modelInfo?.features ?? 78}</strong></div>
            <div><span>Training records</span><strong>{Number(modelInfo?.training_records || 0).toLocaleString()}</strong></div>
            <div><span>Validation records</span><strong>{Number(modelInfo?.validation_records || 0).toLocaleString()}</strong></div>
            <div><span>Final test records</span><strong>{Number(modelInfo?.final_test_records || 0).toLocaleString()}</strong></div>
            <div><span>Training hardware</span><strong>{modelInfo?.gpu || "—"}</strong></div>
          </div>
          {Array.isArray(modelInfo?.classes) && (
            <div className="m7-classes">
              <h4>Recognized traffic classes</h4>
              <div className="m7-class-tags">
                {modelInfo.classes.map((item) => <span key={item}>{prettyClass(item)}</span>)}
              </div>
            </div>
          )}
        </article>

        <article className="m7-panel m7-predict-panel">
          <div className="m7-panel-heading">
            <div>
              <span className="m7-step">LIVE INFERENCE</span>
              <h3>Analyze a network flow</h3>
            </div>
            <span className="m7-chip m7-chip-accent">78 FEATURES</span>
          </div>
          <form onSubmit={runPrediction}>
            <label htmlFor="m7-features">CIC-IDS2017 flow features (JSON)</label>
            <textarea
              id="m7-features"
              value={featuresText}
              onChange={(event) => setFeaturesText(event.target.value)}
              placeholder={'Paste one JSON object containing all 78 numeric feature names and values.\n\nExample format:\n{\n  "Destination Port": 443,\n  "Flow Duration": 1200\n}'}
              rows={12}
              spellCheck="false"
              required
            />
            <p className="m7-input-help">
              Submit a real feature row with the exact feature names used during training.
              The API expects 78 numeric values. Captured TShark packet metadata is not
              automatically converted into these model features.
            </p>
            <button type="submit" className="m7-run-button" disabled={predicting || !featuresText.trim()}>
              {predicting ? "Analyzing flow…" : "✦ Run multiclass prediction"}
            </button>
          </form>
        </article>
      </div>

      <article className="m7-panel m7-result-panel">
        <div className="m7-panel-heading">
          <div>
            <span className="m7-step">INFERENCE OUTPUT</span>
            <h3>Classification result</h3>
          </div>
          {prediction && <span className="m7-chip m7-chip-success">PREDICTION COMPLETE</span>}
        </div>
        {!prediction ? (
          <div className="m7-empty">
            <span className="m7-empty-icon">⌁</span>
            <strong>No flow analyzed yet</strong>
            <p>Provide a valid 78-feature flow record to view the predicted traffic class.</p>
          </div>
        ) : (
          <>
            <div className="m7-verdict">
              <div>
                <span>Predicted traffic class</span>
                <strong>{prettyClass(predictedLabel)}</strong>
              </div>
              <div className="m7-confidence">
                <span>Confidence</span>
                <strong>{confidence === undefined ? "See class scores" : formatPercent(confidence)}</strong>
              </div>
            </div>
            {prediction.note && <p className="m7-input-help">{prediction.note}</p>}
            {ranked.length > 0 && (
              <div className="m7-ranking">
                <h4>Class probability ranking</h4>
                {ranked.map((item) => {
                  const pct = Math.max(0, Math.min(100, item.value <= 1 ? item.value * 100 : item.value));
                  return (
                    <div className="m7-rank-row" key={item.label}>
                      <span>{prettyClass(item.label)}</span>
                      <div className="m7-rank-track"><i style={{ width: `${pct}%` }} /></div>
                      <strong>{formatPercent(item.value)}</strong>
                    </div>
                  );
                })}
              </div>
            )}
            <details className="m7-raw-result">
              <summary>View complete API response</summary>
              <pre>{JSON.stringify(prediction, null, 2)}</pre>
            </details>
          </>
        )}
      </article>

      <p className="m7-caveat">
        Evaluation note: the saved metrics describe the 47,362-row CIC-IDS2017 sample
        used for this model, not the full cleaned dataset or production traffic. Rare
        attack classes have very small test support, so their scores should be interpreted
        cautiously. A prediction is a model output and should be reviewed alongside
        other security evidence.
      </p>
    </section>
  );
}

export default Module7Dashboard;
