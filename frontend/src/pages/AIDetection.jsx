
import React, { useEffect, useMemo, useRef, useState } from "react";
import api from "../api/api";
import "./AIDetection.css";

const TABS = [
  "Overview",
  "Model Training",
  "Attack Classification",
  "Behavioral Analysis",
  "Prediction Workflows",
  "Training History",
];

const formatMetric = (value) => {
  if (value === undefined || value === null || value === "") return "—";

  if (typeof value === "number") {
    return `${(value <= 1 ? value * 100 : value).toFixed(2)}%`;
  }

  return String(value);
};

const getModelName = (data) =>
  data?.selected_model ||
  data?.best_model ||
  data?.model_name ||
  data?.best_model_name ||
  "Not trained yet";

const getMetrics = (data) =>
  data?.test_metrics ||
  data?.metrics ||
  data?.best_metrics ||
  data?.performance ||
  data?.evaluation_metrics ||
  {};

const getArray = (data) => {
  if (Array.isArray(data)) return data;

  return (
    data?.items ||
    data?.flows ||
    data?.predictions ||
    data?.history ||
    data?.runs ||
    data?.records ||
    data?.results ||
    data?.data ||
    []
  );
};

const getPredictionLabel = (row) =>
  row?.predicted_label ||
  row?.prediction ||
  row?.predicted_class ||
  row?.attack_type ||
  row?.label ||
  row?.class_name ||
  "Unknown";

const getProbability = (row) =>
  row?.attack_probability ??
  row?.probability ??
  row?.confidence ??
  row?.prediction_probability ??
  null;

const getRisk = (row) =>
  row?.risk_score ??
  row?.risk ??
  row?.anomaly_score ??
  null;

const isAttack = (row) => {
  const label = String(getPredictionLabel(row)).toLowerCase();

  return (
    label.includes("attack") ||
    label.includes("malicious") ||
    label.includes("brute") ||
    label.includes("intrusion") ||
    label.includes("suspicious") ||
    label.includes("dos") ||
    label.includes("botnet")
  );
};

const isBenign = (row) => {
  const label = String(getPredictionLabel(row)).toLowerCase();

  return label.includes("benign") || label.includes("normal");
};

export default function AIDetection() {
  const [activeTab, setActiveTab] = useState("Overview");

  const [trainingResult, setTrainingResult] = useState(null);
  const [trainingStatus, setTrainingStatus] = useState(null);
  const [history, setHistory] = useState([]);

  const [predictionRows, setPredictionRows] = useState([]);
  const [predictionHours, setPredictionHours] = useState("1");

  const [predictionsLoaded, setPredictionsLoaded] = useState(false);

  const [loading, setLoading] = useState(false);
  const [statusLoading, setStatusLoading] = useState(true);
  const [predictionLoading, setPredictionLoading] = useState(false);
  const [historyLoading, setHistoryLoading] = useState(false);

  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [backendStatus, setBackendStatus] = useState("Checking");

  // Prevent duplicate prediction requests.
  // This also protects against duplicate effects in React Strict Mode.
  const predictionRequestRef = useRef(false);

  // Remember whether predictions have successfully loaded.
  const predictionsLoadedRef = useRef(false);

  const modelName = getModelName(trainingResult);
  const metrics = getMetrics(trainingResult);

  const isTraining =
    loading ||
    trainingStatus?.status === "running" ||
    trainingStatus?.status === "started";

  // --------------------------------------------------
  // BACKEND CONNECTION
  // --------------------------------------------------

  const checkBackend = async () => {
    try {
      await api.get("/openapi.json");
      setBackendStatus("Connected");
    } catch {
      setBackendStatus("Unavailable");
    }
  };

  // --------------------------------------------------
  // LOAD TRAINING STATUS
  // --------------------------------------------------

  const loadStatus = async () => {
    try {
      const response = await api.get("/ai-detection/status");
      const data = response.data;

      setTrainingStatus(data);

      if (
        data?.status === "completed" ||
        data?.status === "failed"
      ) {
        setLoading(false);
      }

      if (data?.status === "completed") {
        setTrainingResult(data);
      }

      if (data?.status === "failed") {
        setError(
          data?.error ||
          data?.message ||
          "Model training failed. Check the backend logs."
        );
      }

      setBackendStatus("Connected");
      return data;
    } catch {
      setBackendStatus("Unavailable");
      return null;
    } finally {
      setStatusLoading(false);
    }
  };

  // --------------------------------------------------
  // LOAD TRAINING HISTORY
  // --------------------------------------------------

  const loadHistory = async () => {
    setHistoryLoading(true);

    try {
      const response = await api.get("/ai-detection/history");
      setHistory(getArray(response.data));
    } catch (err) {
      console.error("Unable to load training history:", err);
    } finally {
      setHistoryLoading(false);
    }
  };

  // --------------------------------------------------
  // INITIAL PAGE LOAD
  // --------------------------------------------------

  useEffect(() => {
    checkBackend();
    loadStatus();
    loadHistory();
  }, []);

  // --------------------------------------------------
  // POLL TRAINING STATUS
  // --------------------------------------------------

  useEffect(() => {
    if (!isTraining) return;

    const interval = setInterval(async () => {
      const data = await loadStatus();

      if (
        data?.status === "completed" ||
        data?.status === "failed"
      ) {
        setLoading(false);
        loadHistory();
      }
    }, 3000);

    return () => clearInterval(interval);
  }, [isTraining]);

  // --------------------------------------------------
  // START MODEL TRAINING
  // --------------------------------------------------

  const startTraining = async () => {
    if (isTraining) return;

    setLoading(true);
    setError("");
    setNotice("");
    setActiveTab("Model Training");

    try {
      const response = await api.post("/ai-detection/train");

      setTrainingStatus(response.data);

      setNotice(
        "Training started. The page will automatically update the training status."
      );

      await loadStatus();
    } catch (err) {
      const detail =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message;

      if (err.response?.status === 401) {
        setError("Your login session has expired. Please log in again.");
      } else if (err.response?.status === 403) {
        setError("Your account does not have permission to train models.");
      } else if (err.response?.status === 404) {
        setError("Training endpoint not found. Check the backend router.");
      } else {
        setError(
          typeof detail === "string"
            ? detail
            : "Unable to start model training."
        );
      }

      setLoading(false);
    }
  };

  // --------------------------------------------------
  // MODEL COMPARISON
  // --------------------------------------------------

  const comparisons = useMemo(() => {
    const data =
      trainingResult?.model_comparison ||
      trainingResult?.comparison ||
      trainingResult?.models ||
      trainingResult?.results ||
      trainingStatus?.model_comparison ||
      trainingStatus?.comparison ||
      [];

    if (Array.isArray(data)) return data;

    if (data && typeof data === "object") {
      return Object.entries(data).map(([name, values]) => ({
        model: name,
        ...(typeof values === "object" && values !== null
          ? values
          : { score: values }),
      }));
    }

    return [];
  }, [trainingResult, trainingStatus]);

  // --------------------------------------------------
  // METRIC CARDS
  // --------------------------------------------------

  const metricCards = [
    {
      title: "Accuracy",
      value: formatMetric(metrics.accuracy),
      icon: "◎",
      color: "blue",
    },
    {
      title: "Precision",
      value: formatMetric(metrics.precision),
      icon: "◈",
      color: "purple",
    },
    {
      title: "Recall",
      value: formatMetric(metrics.recall),
      icon: "↗",
      color: "green",
    },
    {
      title: "F1 Score",
      value: formatMetric(metrics.f1_score ?? metrics.f1),
      icon: "✦",
      color: "orange",
    },
  ];

  // --------------------------------------------------
  // LOAD PREDICTIONS - CACHED BETWEEN TAB SWITCHES
  // --------------------------------------------------

  const loadPredictions = async (forceRefresh = false) => {
    // Do not start another request while one is already running.
    if (predictionRequestRef.current) return;

    // Do not fetch again if data has already been loaded.
    // Manual refresh passes true to bypass this check.
    if (predictionsLoadedRef.current && !forceRefresh) return;

    predictionRequestRef.current = true;
    setPredictionLoading(true);
    setError("");

    try {
      const response = await api.get(
        `/prediction/flows?hours=${predictionHours}&limit=10000`
      );

      const rows = getArray(response.data);

      setPredictionRows(rows);

      predictionsLoadedRef.current = true;
      setPredictionsLoaded(true);
    } catch (err) {
      const detail =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message;

      setError(
        typeof detail === "string"
          ? detail
          : "Unable to load prediction results."
      );
    } finally {
      predictionRequestRef.current = false;
      setPredictionLoading(false);
    }
  };

  // --------------------------------------------------
  // AUTOMATICALLY LOAD ONLY ON FIRST TAB VISIT
  // --------------------------------------------------

  useEffect(() => {
    if (
      activeTab === "Prediction Workflows" &&
      !predictionsLoadedRef.current
    ) {
      loadPredictions();
    }
  }, [activeTab]);

  const attackRows = predictionRows.filter(isAttack);
  const benignRows = predictionRows.filter(isBenign);

  const averageRisk = predictionRows.length
    ? (
        predictionRows.reduce(
          (total, row) => total + (Number(getRisk(row)) || 0),
          0
        ) / predictionRows.length
      ).toFixed(2)
    : "—";

  // --------------------------------------------------
  // RENDER PAGE
  // --------------------------------------------------

  return (
    <main className="ai-page">
      <div className="ai-container">

        {/* PAGE HEADER */}

        <header className="ai-header">
          <div>
            <div className="ai-breadcrumb">
              NETSHIELD <span>/</span> AI INTELLIGENCE <span>/</span> MODULE 07
            </div>

            <h1>AI Detection Center</h1>

            <p>
              Machine learning intelligence, threat classification and
              network behavioral analysis.
            </p>
          </div>

          <div className={`ai-connection ${backendStatus.toLowerCase()}`}>
            <span className="ai-status-dot" />
            Backend: {backendStatus}
          </div>
        </header>

        {/* HERO SECTION */}

        <section className="ai-hero">
          <div className="ai-hero-content">
            <span className="ai-eyebrow">
              INTELLIGENT THREAT ANALYTICS
            </span>

            <h2>Turn network traffic into security intelligence.</h2>

            <p>
              Train machine learning models, evaluate performance and
              identify suspicious network activity through one workspace.
            </p>

            <button
              className="ai-primary-button"
              onClick={startTraining}
              disabled={isTraining}
            >
              {isTraining ? (
                <>
                  <span className="ai-spinner" />
                  Training in progress...
                </>
              ) : (
                <>▶ &nbsp; Start Model Training</>
              )}
            </button>
          </div>

          <div className="ai-hero-visual" aria-hidden="true">
            <div className="ai-orbit ai-orbit-one" />
            <div className="ai-orbit ai-orbit-two" />

            <div className="ai-core">
              <span>AI</span>
              <small>ENGINE</small>
            </div>

            <span className="ai-orbit-label label-one">ML</span>
            <span className="ai-orbit-label label-two">IDS</span>
            <span className="ai-orbit-label label-three">NTA</span>
          </div>
        </section>

        {/* ALERT MESSAGES */}

        {error && (
          <div className="ai-alert ai-alert-error">
            <strong>Request failed</strong>
            <span>{error}</span>
            <button onClick={() => setError("")}>×</button>
          </div>
        )}

        {notice && (
          <div className="ai-alert ai-alert-success">
            <strong>Success</strong>
            <span>{notice}</span>
            <button onClick={() => setNotice("")}>×</button>
          </div>
        )}

        {/* TOP STATISTICS */}

        <section className="ai-stat-grid">
          <article className="ai-stat-card model-stat">
            <div className="ai-stat-top">
              <span>SELECTED MODEL</span>
              <span className="ai-stat-icon">◈</span>
            </div>

            <h3 className="ai-model-name">{modelName}</h3>

            <p>Automatically selected model</p>

            <div className="ai-stat-footer">
              <span className="ai-mini-dot" />
              {trainingResult
                ? "Training result available"
                : "Awaiting training"}
            </div>
          </article>

          {metricCards.map((item) => (
            <article className="ai-stat-card" key={item.title}>
              <div className="ai-stat-top">
                <span>{item.title.toUpperCase()}</span>

                <span className={`ai-stat-icon ${item.color}`}>
                  {item.icon}
                </span>
              </div>

              <h3>{item.value}</h3>

              <p>Model evaluation metric</p>

              <div className="ai-stat-footer">
                <span className="ai-mini-dot" />
                {trainingResult
                  ? "Evaluation available"
                  : "Awaiting evaluation"}
              </div>
            </article>
          ))}
        </section>

        {/* NAVIGATION TABS */}

        <nav className="ai-tabs">
          {TABS.map((tab) => (
            <button
              key={tab}
              className={activeTab === tab ? "active" : ""}
              onClick={() => setActiveTab(tab)}
            >
              {tab}
            </button>
          ))}
        </nav>

        {/* OVERVIEW */}

        {activeTab === "Overview" && (
          <section className="ai-content-grid">

            <div className="ai-panel ai-capability-panel">
              <div className="ai-panel-heading">
                <div>
                  <span className="ai-section-label">
                    INTELLIGENCE WORKSPACE
                  </span>

                  <h2>Detection capabilities</h2>
                </div>

                <span className="ai-heading-symbol">✧</span>
              </div>

              <div className="ai-capability-list">
                <Capability
                  number="01"
                  title="Machine Learning Training"
                  description="Train and evaluate candidate models using the existing CIC dataset."
                  tag="TRAINING"
                />

                <Capability
                  number="02"
                  title="Automatic Model Selection"
                  description="Compare Random Forest and HistGradientBoosting performance and select the best-performing model."
                  tag="OPTIMIZATION"
                />

                <Capability
                  number="03"
                  title="Attack Classification"
                  description="Classify network traffic using the deployed intrusion detection model."
                  tag="CLASSIFICATION"
                />

                <Capability
                  number="04"
                  title="Behavioral Analysis"
                  description="Analyze network traffic patterns and identify suspicious activity through prediction results."
                  tag="ANALYTICS"
                />
              </div>
            </div>

            <div className="ai-panel ai-model-panel">
              <div className="ai-panel-heading">
                <div>
                  <span className="ai-section-label">MODEL STATUS</span>
                  <h2>Training overview</h2>
                </div>

                <span className="ai-live-indicator">● LIVE</span>
              </div>

              <div className="ai-model-status">
                <div className="ai-model-avatar">AI</div>

                <div>
                  <h3>{modelName}</h3>

                  <p>
                    {trainingStatus?.status === "running"
                      ? "Training currently running"
                      : trainingResult
                        ? "Latest training result"
                        : "No model result yet"}
                  </p>
                </div>
              </div>

              <div className="ai-divider" />

              <ResultRow
                label="Training status"
                value={trainingStatus?.status || "Not started"}
              />

              <ResultRow
                label="Accuracy"
                value={formatMetric(metrics.accuracy)}
              />

              <ResultRow
                label="Precision"
                value={formatMetric(metrics.precision)}
              />

              <ResultRow
                label="Recall"
                value={formatMetric(metrics.recall)}
              />

              <ResultRow
                label="F1 Score"
                value={formatMetric(metrics.f1_score ?? metrics.f1)}
              />

              <button
                className="ai-secondary-button"
                onClick={() => setActiveTab("Model Training")}
              >
                View training details <span>→</span>
              </button>
            </div>
          </section>
        )}

        {/* MODEL TRAINING */}

        {activeTab === "Model Training" && (
          <section className="ai-panel">
            <div className="ai-panel-heading">
              <div>
                <span className="ai-section-label">
                  MODEL DEVELOPMENT
                </span>

                <h2>Machine learning training</h2>

                <p className="ai-panel-description">
                  Train and evaluate candidate models using the existing
                  CIC dataset. The backend selects and deploys the best model.
                </p>
              </div>

              <span className="ai-heading-symbol">◈</span>
            </div>

            <div className="ai-training-banner">
              <div>
                <span className="ai-section-label">
                  TRAINING PIPELINE
                </span>

                <h3>
                  {isTraining
                    ? trainingStatus?.stage || "Training is running..."
                    : trainingStatus?.status === "completed"
                      ? "Training completed"
                      : "Ready to train"}
                </h3>

                <p>
                  The backend handles dataset processing, model evaluation,
                  model comparison and automatic model selection.
                </p>
              </div>

              <button
                className="ai-primary-button"
                onClick={startTraining}
                disabled={isTraining}
              >
                {isTraining ? "Please wait..." : "▶ Start Training"}
              </button>
            </div>

            {isTraining && (
              <div className="ai-progress-track">
                <div
                  className="ai-progress-bar"
                  style={{
                    width: `${Math.min(
                      Number(trainingStatus?.progress) || 0,
                      100
                    )}%`,
                  }}
                />
              </div>
            )}

            {isTraining && (
              <p className="ai-panel-description">
                Progress: {trainingStatus?.progress ?? 0}%
              </p>
            )}

            <div className="ai-result-heading">
              <h3>Latest training result</h3>

              <span>
                {trainingResult ? "RESULT AVAILABLE" : "NO RESULTS YET"}
              </span>
            </div>

            {trainingResult ? (
              <>
                <div className="ai-result-highlight">
                  <span>BEST PERFORMING MODEL</span>

                  <h3>{modelName}</h3>

                  <p>Selected model returned by the backend.</p>
                </div>

                <div className="ai-metric-grid">
                  {metricCards.map((item) => (
                    <div className="ai-metric-box" key={item.title}>
                      <span>{item.title}</span>
                      <strong>{item.value}</strong>
                    </div>
                  ))}
                </div>

                <div className="ai-panel-heading ai-comparison-heading">
                  <div>
                    <span className="ai-section-label">EVALUATION</span>
                    <h2>Model comparison</h2>
                  </div>
                </div>

                {comparisons.length > 0 ? (
                  <div className="ai-table-wrap">
                    <table className="ai-table">
                      <thead>
                        <tr>
                          <th>Model</th>
                          <th>Accuracy</th>
                          <th>Precision</th>
                          <th>Recall</th>
                          <th>F1 Score</th>
                        </tr>
                      </thead>

                      <tbody>
                        {comparisons.map((item, index) => (
                          <tr key={index}>
                            <td>
                              {item.model ||
                                item.name ||
                                item.model_name ||
                                `Model ${index + 1}`}
                            </td>

                            <td>{formatMetric(item.accuracy)}</td>
                            <td>{formatMetric(item.precision)}</td>
                            <td>{formatMetric(item.recall)}</td>
                            <td>
                              {formatMetric(item.f1_score ?? item.f1)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="ai-empty-note">
                    Individual model comparison records were not returned
                    by the backend.
                  </p>
                )}

                {trainingResult.dataset_report && (
                  <>
                    <div className="ai-panel-heading ai-comparison-heading">
                      <div>
                        <span className="ai-section-label">
                          DATASET INFORMATION
                        </span>

                        <h2>Training dataset summary</h2>
                      </div>
                    </div>

                    <div className="ai-metric-grid">
                      <div className="ai-metric-box">
                        <span>Dataset</span>
                        <strong>
                          {trainingResult.dataset_report.file || "CIC dataset"}
                        </strong>
                      </div>

                      <div className="ai-metric-box">
                        <span>Rows used</span>
                        <strong>
                          {Number(
                            trainingResult.dataset_report.rows_used || 0
                          ).toLocaleString()}
                        </strong>
                      </div>

                      <div className="ai-metric-box">
                        <span>Features used</span>
                        <strong>
                          {trainingResult.dataset_report.features_used ?? "—"}
                        </strong>
                      </div>

                      <div className="ai-metric-box">
                        <span>Training samples</span>
                        <strong>
                          {Number(
                            trainingResult.dataset_report.train_samples || 0
                          ).toLocaleString()}
                        </strong>
                      </div>
                    </div>
                  </>
                )}

                {Array.isArray(trainingResult.confusion_matrix) && (
                  <>
                    <div className="ai-panel-heading ai-comparison-heading">
                      <div>
                        <span className="ai-section-label">
                          MODEL EVALUATION
                        </span>

                        <h2>Confusion matrix</h2>
                      </div>
                    </div>

                    <div className="ai-table-wrap">
                      <table className="ai-table">
                        <thead>
                          <tr>
                            <th />
                            <th>Predicted class 0</th>
                            <th>Predicted class 1</th>
                          </tr>
                        </thead>

                        <tbody>
                          {trainingResult.confusion_matrix.map(
                            (row, index) => (
                              <tr key={index}>
                                <td>Actual class {index}</td>

                                {row.map((value, columnIndex) => (
                                  <td key={columnIndex}>
                                    {Number(value).toLocaleString()}
                                  </td>
                                ))}
                              </tr>
                            )
                          )}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}

                {Array.isArray(trainingResult.feature_importance) &&
                  trainingResult.feature_importance.length > 0 && (
                    <>
                      <div className="ai-panel-heading ai-comparison-heading">
                        <div>
                          <span className="ai-section-label">
                            MODEL INTERPRETABILITY
                          </span>

                          <h2>Feature importance</h2>
                        </div>
                      </div>

                      <div className="ai-feature-list">
                        {trainingResult.feature_importance
                          .slice(0, 10)
                          .map((feature, index) => {
                            const name =
                              feature.feature ||
                              feature.name ||
                              feature.feature_name ||
                              `Feature ${index + 1}`;

                            const score = Number(
                              feature.importance ??
                              feature.score ??
                              feature.value ??
                              0
                            );

                            const maxScore = Math.max(
                              ...trainingResult.feature_importance.map(
                                (item) =>
                                  Number(
                                    item.importance ??
                                    item.score ??
                                    item.value ??
                                    0
                                  )
                              ),
                              0.000001
                            );

                            return (
                              <div
                                className="ai-feature-item"
                                key={name}
                              >
                                <div className="ai-feature-label">
                                  <span>{name}</span>
                                  <strong>{score.toFixed(4)}</strong>
                                </div>

                                <div className="ai-progress-track">
                                  <div
                                    className="ai-progress-bar"
                                    style={{
                                      width: `${(score / maxScore) * 100}%`,
                                    }}
                                  />
                                </div>
                              </div>
                            );
                          })}
                      </div>

                      <p className="ai-panel-description">
                        Feature importance indicates which input features
                        contributed most to the trained model.
                      </p>
                    </>
                  )}

                <details className="ai-raw-details">
                  <summary>View complete backend response</summary>
                  <pre>
                    {JSON.stringify(trainingResult, null, 2)}
                  </pre>
                </details>
              </>
            ) : (
              <div className="ai-empty-state">
                <div className="ai-empty-icon">◈</div>

                <h3>No training results available</h3>

                <p>
                  Start training to view model selection, comparison
                  and evaluation results.
                </p>
              </div>
            )}
          </section>
        )}

        {/* ATTACK CLASSIFICATION */}

        {activeTab === "Attack Classification" && (
          <section className="ai-panel">
            <div className="ai-panel-heading">
              <div>
                <span className="ai-section-label">
                  THREAT INTELLIGENCE
                </span>

                <h2>Attack classification</h2>

                <p className="ai-panel-description">
                  View the prediction labels and confidence values returned
                  by the existing intrusion prediction workflow.
                </p>
              </div>

              <span className="ai-heading-symbol">⌁</span>
            </div>

            <div className="ai-metric-grid">
              <div className="ai-metric-box">
                <span>Total analyzed flows</span>
                <strong>{predictionRows.length}</strong>
              </div>

              <div className="ai-metric-box">
                <span>Attack predictions</span>
                <strong>{attackRows.length}</strong>
              </div>

              <div className="ai-metric-box">
                <span>Benign predictions</span>
                <strong>{benignRows.length}</strong>
              </div>
            </div>

            <div className="ai-result-heading">
              <h3>Classification results</h3>

              <button
                className="ai-secondary-button"
                onClick={() => setActiveTab("Prediction Workflows")}
              >
                View prediction workflows →
              </button>
            </div>

            {predictionRows.length > 0 ? (
              <div className="ai-table-wrap">
                <table className="ai-table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Destination IP</th>
                      <th>Protocol</th>
                      <th>Predicted class</th>
                      <th>Attack probability</th>
                    </tr>
                  </thead>

                  <tbody>
                    {predictionRows.slice(0, 100).map((row, index) => (
                      <tr key={row.id || row.flow_id || index}>
                        <td>
                          {row.source_ip || row.src_ip || row.src || "—"}
                        </td>

                        <td>
                          {row.destination_ip || row.dst_ip || row.dst || "—"}
                        </td>

                        <td>{row.protocol || "—"}</td>

                        <td>{getPredictionLabel(row)}</td>

                        <td>{formatMetric(getProbability(row))}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="ai-empty-state">
                <div className="ai-empty-icon">⌁</div>

                <h3>No classification records loaded</h3>

                <p>
                  Load prediction workflows to view the available
                  classification results.
                </p>

                <button
                  className="ai-primary-button"
                  onClick={() => setActiveTab("Prediction Workflows")}
                >
                  Open Prediction Workflows
                </button>
              </div>
            )}
          </section>
        )}

        {/* BEHAVIORAL ANALYSIS */}

        {activeTab === "Behavioral Analysis" && (
          <section className="ai-panel">
            <div className="ai-panel-heading">
              <div>
                <span className="ai-section-label">
                  NETWORK INTELLIGENCE
                </span>

                <h2>Behavioral analysis</h2>

                <p className="ai-panel-description">
                  Review prediction records and their available risk
                  indicators to identify potentially suspicious traffic.
                </p>
              </div>

              <span className="ai-heading-symbol">⌘</span>
            </div>

            <div className="ai-metric-grid">
              <div className="ai-metric-box">
                <span>Total analyzed flows</span>
                <strong>{predictionRows.length}</strong>
              </div>

              <div className="ai-metric-box">
                <span>Attack-like predictions</span>
                <strong>{attackRows.length}</strong>
              </div>

              <div className="ai-metric-box">
                <span>Average risk score</span>
                <strong>{averageRisk}</strong>
              </div>
            </div>

            <div className="ai-result-heading">
              <h3>Suspicious activity indicators</h3>

              <button
                className="ai-secondary-button"
                onClick={() => setActiveTab("Prediction Workflows")}
              >
                View all predictions →
              </button>
            </div>

            {attackRows.length > 0 ? (
              <div className="ai-table-wrap">
                <table className="ai-table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Destination IP</th>
                      <th>Predicted class</th>
                      <th>Attack probability</th>
                      <th>Risk score</th>
                    </tr>
                  </thead>

                  <tbody>
                    {attackRows.slice(0, 100).map((row, index) => (
                      <tr key={row.id || row.flow_id || index}>
                        <td>
                          {row.source_ip || row.src_ip || row.src || "—"}
                        </td>

                        <td>
                          {row.destination_ip || row.dst_ip || row.dst || "—"}
                        </td>

                        <td>{getPredictionLabel(row)}</td>

                        <td>{formatMetric(getProbability(row))}</td>

                        <td>{getRisk(row) ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="ai-empty-state">
                <div className="ai-empty-icon">⌘</div>

                <h3>No attack-like predictions available</h3>

                <p>
                  Load prediction workflows to review the available
                  traffic analysis results.
                </p>

                <button
                  className="ai-primary-button"
                  onClick={() => setActiveTab("Prediction Workflows")}
                >
                  Load prediction results
                </button>
              </div>
            )}
          </section>
        )}

        {/* PREDICTION WORKFLOWS */}

        {activeTab === "Prediction Workflows" && (
          <section className="ai-panel">
            <div className="ai-panel-heading">
              <div>
                <span className="ai-section-label">
                  LIVE MODEL INFERENCE
                </span>

                <h2>Prediction workflows</h2>

                <p className="ai-panel-description">
                  Review network flows processed by the deployed intrusion
                  detection model.
                </p>
              </div>

              <span className="ai-heading-symbol">⌁</span>
            </div>

            <div className="ai-training-banner">
              <div>
                <span className="ai-section-label">
                  PREDICTION TIME WINDOW
                </span>

                <h3>Analyze network traffic</h3>

                <p>
                  Select a time window and retrieve the prediction records
                  from the existing backend endpoint.
                </p>
              </div>

              <div className="ai-prediction-controls">
                <select
                  value={predictionHours}
                  onChange={(event) =>
                    setPredictionHours(event.target.value)
                  }
                  className="ai-select"
                >
                  <option value="1">Last 1 hour</option>
                  <option value="6">Last 6 hours</option>
                  <option value="12">Last 12 hours</option>
                  <option value="24">Last 24 hours</option>
                </select>

                <button
                  className="ai-primary-button"
                  onClick={() => loadPredictions(true)}
                  disabled={predictionLoading}
                >
                  {predictionLoading
                    ? "Loading..."
                    : predictionsLoaded
                      ? "Refresh Predictions"
                      : "Load Predictions"}
                </button>
              </div>
            </div>

            <div className="ai-metric-grid">
              <div className="ai-metric-box">
                <span>Total flows</span>
                <strong>{predictionRows.length}</strong>
              </div>

              <div className="ai-metric-box">
                <span>Attack-like predictions</span>
                <strong>{attackRows.length}</strong>
              </div>

              <div className="ai-metric-box">
                <span>Benign predictions</span>
                <strong>{benignRows.length}</strong>
              </div>

              <div className="ai-metric-box">
                <span>Average risk score</span>
                <strong>{averageRisk}</strong>
              </div>
            </div>

            <div className="ai-result-heading">
              <h3>Network flow prediction records</h3>

              <span>{predictionRows.length} RECORDS</span>
            </div>

            {predictionLoading ? (
              <div className="ai-empty-state">
                <div className="ai-spinner" />
                <h3>Loading prediction records...</h3>
              </div>
            ) : predictionRows.length > 0 ? (
              <div className="ai-table-wrap">
                <table className="ai-table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Destination IP</th>
                      <th>Protocol</th>
                      <th>Prediction</th>
                      <th>Attack probability</th>
                      <th>Risk score</th>
                      <th>Timestamp</th>
                    </tr>
                  </thead>

                  <tbody>
                    {predictionRows.map((row, index) => (
                      <tr key={row.id || row.flow_id || index}>
                        <td>
                          {row.source_ip || row.src_ip || row.src || "—"}
                        </td>

                        <td>
                          {row.destination_ip || row.dst_ip || row.dst || "—"}
                        </td>

                        <td>{row.protocol || "—"}</td>

                        <td>{getPredictionLabel(row)}</td>

                        <td>{formatMetric(getProbability(row))}</td>

                        <td>{getRisk(row) ?? "—"}</td>

                        <td>
                          {row.timestamp ||
                            row.created_at ||
                            row.flow_start ||
                            "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="ai-empty-state">
                <div className="ai-empty-icon">⌁</div>

                <h3>No prediction records found</h3>

                <p>
                  No records were returned for the selected time window.
                  Check whether monitoring has collected traffic and
                  whether the prediction endpoint has records available.
                </p>
              </div>
            )}
          </section>
        )}

        {/* TRAINING HISTORY */}

        {activeTab === "Training History" && (
          <section className="ai-panel">
            <div className="ai-panel-heading">
              <div>
                <span className="ai-section-label">
                  AUDIT & EVALUATION
                </span>

                <h2>Training history</h2>

                <p className="ai-panel-description">
                  View training sessions returned by the backend.
                </p>
              </div>

              <span className="ai-heading-symbol">◷</span>
            </div>

            {historyLoading ? (
              <div className="ai-empty-state">
                <div className="ai-spinner" />
                <h3>Loading training history...</h3>
              </div>
            ) : history.length > 0 ? (
              <div className="ai-history-list">
                {history.map((item, index) => {
                  const itemMetrics =
                    item.test_metrics ||
                    item.metrics ||
                    item.best_metrics ||
                    {};

                  return (
                    <div
                      className="ai-history-item"
                      key={item.id || item.run_id || index}
                    >
                      <div className="ai-history-icon">✓</div>

                      <div className="ai-history-info">
                        <h3>{getModelName(item)}</h3>

                        <p>
                          {item.created_at ||
                            item.completed_at ||
                            item.started_at ||
                            item.timestamp ||
                            "Training session"}
                        </p>

                        <p>
                          Status: {item.status || "Completed"}
                        </p>
                      </div>

                      <div className="ai-history-score">
                        <span>F1 SCORE</span>

                        <strong>
                          {formatMetric(
                            itemMetrics.f1_score ?? itemMetrics.f1
                          )}
                        </strong>
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="ai-empty-state">
                <div className="ai-empty-icon">◷</div>

                <h3>No training history available</h3>

                <p>
                  Completed training sessions returned by the backend
                  will appear here.
                </p>
              </div>
            )}
          </section>
        )}

        {/* FOOTER */}

        <footer className="ai-footer">
          <span>NETSHIELD SECURITY PLATFORM</span>
          <span>AI DETECTION MODULE · 07</span>
        </footer>

      </div>
    </main>
  );
}

// --------------------------------------------------
// DETECTION CAPABILITY COMPONENT
// --------------------------------------------------

function Capability({ number, title, description, tag }) {
  return (
    <div className="ai-capability">
      <span className="ai-cap-number">{number}</span>

      <div className="ai-cap-text">
        <h3>{title}</h3>
        <p>{description}</p>
      </div>

      <span className="ai-cap-tag">{tag}</span>
    </div>
  );
}

// --------------------------------------------------
// MODEL RESULT ROW
// --------------------------------------------------

function ResultRow({ label, value }) {
  return (
    <div className="ai-result-row">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}
