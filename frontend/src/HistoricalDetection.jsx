import React, { useState } from "react";

import "./HistoricalDetection.css";

const API_URL =
  import.meta.env.VITE_API_URL ||
  "http://localhost:8000";

export default function HistoricalDetection() {

  const [limit, setLimit] = useState(100);
  const [offset, setOffset] = useState(699000);

  const [result, setResult] = useState(null);
  const [forecast, setForecast] = useState(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const params = () =>
    new URLSearchParams({
      limit: String(limit),
      offset: String(offset)
    });

  const request = async (path, overrideLimit) => {

    const response = await fetch(
      `${API_URL}${path}?${overrideLimit ? new URLSearchParams({limit:String(overrideLimit),offset:String(offset)}) : params()}`,
      {
        credentials: "include"
      }
    );

    if (!response.ok) {
      throw new Error(
        `Request failed: ${response.status}`
      );
    }

    return response.json();
  };

  const runDetection = async () => {

    setLoading(true);
    setError("");
    setResult(null);
    setForecast(null);

    try {

      const data = await request(
        "/ml/historical-detection"
      );

      setResult(data);

    } catch (err) {

      setError(err.message);

    } finally {

      setLoading(false);
    }
  };

  const runForecast = async () => {

    setLoading(true);
    setError("");
    setForecast(null);

    try {

      const data = await request(
        "/ml/intrusion-forecast", 2000
      );

      setForecast(data);

    } catch (err) {

      setError(err.message);

    } finally {

      setLoading(false);
    }
  };

  const downloadReport = async () => {

    setLoading(true);
    setError("");

    try {

      const response = await fetch(
        `${API_URL}/ml/detection-report?${params()}`,
        {
          credentials: "include"
        }
      );

      if (!response.ok) {
        throw new Error("Report download failed.");
      }

      const blob = await response.blob();

      const url = URL.createObjectURL(blob);

      const link = document.createElement("a");

      link.href = url;

      link.download =
        "NetShield_AI_Detection_Report.csv";

      link.click();

      URL.revokeObjectURL(url);

    } catch (err) {

      setError(err.message);

    } finally {

      setLoading(false);
    }
  };

  return (

    <section className="hd-container">

      <h2>Automated AI Traffic Detection</h2>

      <p className="hd-muted">
        Historical network traffic assessment using
        Random Forest and Isolation Forest.
      </p>

      <div className="hd-banner">
        Historical Replay · Experimental AI Engine
      </div>

      <div className="hd-controls">

        <label>
          Number of Flows

          <select
            value={limit}
            disabled={loading}
            onChange={(e) =>
              setLimit(Number(e.target.value))
            }
          >
            <option value={50}>50</option>
            <option value={100}>100</option>
            <option value={250}>250</option>
            <option value={500}>500</option>
          </select>

        </label>

        <label>
          Starting Offset

          <input
            type="number"
            min="0"
            max="1048574"
            value={offset}
            disabled={loading}
            onChange={(e) =>
              setOffset(Number(e.target.value))
            }
          />

        </label>

        <button
          disabled={loading}
          onClick={runDetection}
        >
          Run AI Detection
        </button>

        <button
          disabled={loading}
          onClick={runForecast}
        >
          Generate Risk Forecast (2,000 flows)
        </button>

        <button
          disabled={loading}
          onClick={downloadReport}
        >
          Download Report
        </button>

      </div>

      {loading && (
        <p className="hd-muted">
          Processing network traffic...
        </p>
      )}

      {error && (
        <p className="hd-error">{error}</p>
      )}

      {result && (

        <>

          <div className="hd-cards">

            <div className="hd-card">
              <span>Processed Flows</span>
              <strong>
                {result.processed_records}
              </strong>
            </div>

            <div className="hd-card">
              <span>Anomalies Detected</span>
              <strong>
                {result.anomalies_detected}
              </strong>
            </div>

            <div className="hd-card">
              <span>Requires Review</span>
              <strong>
                {result.requires_review}
              </strong>
            </div>

            <div className="hd-card">
              <span>Average Risk Score</span>
              <strong>
                {result.average_risk_score}/100
              </strong>
            </div>

          </div>

          <h3>AI Detection Results</h3>

          <div className="hd-table-wrapper">

            <table className="hd-table">

              <thead>
                <tr>
                  <th>Flow ID</th>
                  <th>Timestamp</th>
                  <th>Predicted Class</th>
                  <th>Model Attack Score</th>
                  <th>Anomaly</th>
                  <th>Risk Score</th>
                  <th>Risk Level</th>
                  <th>Classification</th>
                </tr>
              </thead>

              <tbody>

                {result.records.map((record) => (

                  <tr key={record.flow_id}>

                    <td>{record.flow_id}</td>

                    <td>{record.timestamp}</td>

                    <td>{record.predicted_class}</td>

                    <td>
                      {(
                        record.attack_probability * 100
                      ).toFixed(2)}%
                    </td>

                    <td>
                      {record.is_anomaly ? "Yes" : "No"}
                    </td>

                    <td>{record.risk_score}</td>

                    <td>
                      <span
                        className={
                          `hd-risk ${record.risk_level.toLowerCase()}`
                        }
                      >
                        {record.risk_level}
                      </span>
                    </td>

                    <td>{record.classification}</td>

                  </tr>

                ))}

              </tbody>

            </table>

          </div>

        </>

      )}

      {forecast && (

        <div className="hd-forecast">

          <h3>Experimental Intrusion Risk Forecast</h3>

          {forecast.status !== "COMPLETED" ? (

            <p>{forecast.message || "Insufficient data for forecasting."}</p>

          ) : (

            <>

              <div className="hd-cards">

                <div className="hd-card">
                  <span>Current Risk</span>
                  <strong>
                    {forecast.current_risk_score}
                  </strong>
                </div>

                <div className="hd-card">
                  <span>Risk Trend</span>
                  <strong>{forecast.trend}</strong>
                </div>

                <div className="hd-card">
                  <span>Forecasting Model</span>
                  <strong>{forecast.method}</strong>
                </div>

              </div>

              {forecast.validation && <div className="hd-cards">
                {Object.entries(forecast.validation).map(([k,v])=><div className="hd-card" key={k}><span>{k.replaceAll('_',' ')}</span><strong>{v}</strong></div>)}
                <div className="hd-card"><span>Historical attack fraction estimate (next minute)</span><strong>{(forecast.attack_fraction_estimate*100).toFixed(1)}%</strong></div>
              </div>}
              {forecast.limitations?.map(x=><p key={x} className="hd-muted">{x}</p>)}
              {forecast.forecast.map((item) => (

                <div
                  className="hd-forecast-row"
                  key={item.future_window}
                >

                  <span>
                    Minute {item.future_window}
                  </span>

                  <div className="hd-track">

                    <div
                      className={
                        `hd-bar ${item.risk_level.toLowerCase()}`
                      }
                      style={{
                        width:
                          `${item.predicted_risk_score}%`
                      }}
                    />

                  </div>

                  <span>
                    {item.predicted_risk_score}/100
                  </span>

                  <span>{item.risk_level}</span>

                </div>

              ))}

              <p className="hd-muted">
                Experimental risk extrapolation based
                on historical traffic. Not validated
                future attack prediction.
              </p>

            </>

          )}

        </div>

      )}

    </section>

  );
}