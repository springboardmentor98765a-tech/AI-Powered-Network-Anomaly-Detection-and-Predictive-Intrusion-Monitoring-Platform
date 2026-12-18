
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Bar, Doughnut, Line } from "react-chartjs-2";
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Tooltip,
  Legend,
  Filler,
} from "chart.js";

import api from "../api/api";
import { useAuth } from "../context/AuthContext";
import "./Dashboard.css";

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Tooltip,
  Legend,
  Filler
);

const EMPTY = {
  alertSummary: {},
  alerts: [],
  incidents: [],
  capture: {},
  health: null,
  anomaly: {},
  classification: {},
  sessions: [],
  trafficSummary: null,
  trafficTimeline: [],
};

const number = (value) => Number(value || 0).toLocaleString();

const dateTime = (value) => {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
};

const chartBaseOptions = {
  responsive: true,
  maintainAspectRatio: false,
  plugins: {
    legend: {
      labels: {
        color: "#9EACC5",
        usePointStyle: true,
        boxWidth: 7,
        padding: 16,
        font: { size: 10 },
      },
    },
    tooltip: {
      backgroundColor: "#111D32",
      titleColor: "#FFFFFF",
      bodyColor: "#C7D4E8",
      borderColor: "rgba(76, 132, 220, 0.25)",
      borderWidth: 1,
      padding: 10,
    },
  },
  scales: {
    x: {
      ticks: { color: "#8292AC", maxTicksLimit: 8 },
      grid: { color: "rgba(130, 150, 180, 0.08)" },
      border: { display: false },
    },
    y: {
      beginAtZero: true,
      ticks: { color: "#8292AC" },
      grid: { color: "rgba(130, 150, 180, 0.08)" },
      border: { display: false },
    },
  },
};

function MetricCard({ icon, label, value, detail, tone = "blue", to }) {
  const content = (
    <>
      <div className="ns-metric-top">
        <span className={`ns-metric-icon ${tone}`}>{icon}</span>
        <span className="ns-metric-indicator">{detail || "LIVE DATA"}</span>
      </div>
      <div className="ns-metric-label">{label}</div>
      <div className="ns-metric-value">{value}</div>
    </>
  );

  return to ? (
    <Link className="ns-metric-card" to={to}>
      {content}
    </Link>
  ) : (
    <div className="ns-metric-card">{content}</div>
  );
}

function Panel({ title, eyebrow, action, children, className = "" }) {
  return (
    <section className={`ns-panel ${className}`}>
      <div className="ns-panel-heading">
        <div>
          {eyebrow && <div className="ns-eyebrow">{eyebrow}</div>}
          <h2>{title}</h2>
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

function StatusDot({ state }) {
  const normalized = String(state || "").toLowerCase();
  const tone =
    normalized === "operational" || normalized === "running" || normalized === "ok"
      ? "green"
      : normalized === "warning" || normalized === "starting"
        ? "amber"
        : normalized === "offline" || normalized === "error" || normalized === "stopped"
          ? "red"
          : "gray";

  return <span className={`ns-status-dot ${tone}`} />;
}

export default function Dashboard() {
  const { user, roles } = useAuth();
  const [data, setData] = useState(EMPTY);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);
  const [range, setRange] = useState(60);

  const loadDashboard = useCallback(async () => {
    setError("");

    const requests = await Promise.allSettled([
      api.get("/alerts/summary"),
      api.get("/alerts/"),
      api.get("/alerts/incidents"),
      api.get("/monitoring/status"),
      api.get("/monitoring/health"),
      api.get("/anomaly/overview", { params: { hours: Math.max(1, Math.ceil(range / 60)) } }),
      api.get("/anomaly/classification", {
        params: { hours: Math.max(1, Math.ceil(range / 60)), limit: 100 },
      }),
      api.get("/monitoring/sessions", { params: { limit: 20 } }),
    ]);

    const result = {};
    const keys = [
      "alertSummary",
      "alerts",
      "incidents",
      "capture",
      "health",
      "anomaly",
      "classification",
      "sessions",
    ];

    requests.forEach((request, index) => {
      if (request.status === "fulfilled") {
        result[keys[index]] = request.value.data;
      } else {
        result[keys[index]] = EMPTY[keys[index]];
      }
    });

    const sessions = result.sessions?.sessions || [];
    const runningSession = sessions.find(
      (session) => String(session.status || "").toLowerCase() === "running"
    );

    let trafficSummary = null;
    let trafficTimeline = [];

    if (runningSession?.id) {
      const [summaryResult, timelineResult] = await Promise.allSettled([
        api.get(`/monitoring/sessions/${runningSession.id}/summary`, {
          params: { minutes: range, top: 8 },
        }),
        api.get(`/monitoring/sessions/${runningSession.id}/timeline`, {
          params: { minutes: range, bucket_seconds: range <= 60 ? 30 : 60 },
        }),
      ]);

      if (summaryResult.status === "fulfilled") {
        trafficSummary = summaryResult.value.data;
      }
      if (timelineResult.status === "fulfilled") {
        trafficTimeline = timelineResult.value.data.points || [];
      }
    }

    setData({
      ...EMPTY,
      ...result,
      alerts: Array.isArray(result.alerts) ? result.alerts : [],
      incidents: Array.isArray(result.incidents) ? result.incidents : [],
      sessions,
      trafficSummary,
      trafficTimeline,
    });

    const failedCount = requests.filter((item) => item.status === "rejected").length;
    if (failedCount === requests.length) {
      setError("Dashboard services could not be reached. Check that the backend is running.");
    } else if (failedCount > 0) {
      setError("Some dashboard data sources are currently unavailable. Available data is still shown.");
    }

    setLastUpdated(new Date());
    setLoading(false);
  }, [range]);

  useEffect(() => {
    loadDashboard();
    const interval = window.setInterval(loadDashboard, 30000);
    return () => window.clearInterval(interval);
  }, [loadDashboard]);

  const summary = data.alertSummary || {};
  const classificationSummary = data.classification?.summary || {};
  const incidents = data.incidents || [];
  const alerts = data.alerts || [];
  const traffic = data.trafficSummary;
  const captureState = data.capture?.state || "unknown";

  const openIncidents = incidents.filter(
    (incident) => !["resolved", "closed"].includes(
      String(incident.status || "").toLowerCase()
    )
  ).length;

  const criticalCount = Number(summary.critical_alerts || 0);
  const highCount = Number(summary.high_alerts || 0);
  const mediumCount = Number(summary.medium_alerts || 0);
  const lowCount = Number(summary.low_alerts || 0);

  const threatChart = useMemo(() => ({
    labels: ["Critical", "High", "Medium", "Low"],
    datasets: [{
      data: [criticalCount, highCount, mediumCount, lowCount],
      backgroundColor: ["#F05270", "#F59E42", "#F5C451", "#2D83F7"],
      borderWidth: 0,
      hoverOffset: 5,
    }],
  }), [criticalCount, highCount, mediumCount, lowCount]);

  const trafficChart = useMemo(() => {
    const points = data.trafficTimeline || [];
    return {
      labels: points.map((point) => {
        const date = new Date(point.t || point.epoch * 1000);
        return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      }),
      datasets: [{
        label: "Captured packets",
        data: points.map((point) => point.packets_total || 0),
        borderColor: "#3285FF",
        backgroundColor: "rgba(50, 133, 255, 0.18)",
        fill: true,
        tension: 0.38,
        pointRadius: 0,
        borderWidth: 2,
      }],
    };
  }, [data.trafficTimeline]);

  const sourceChart = useMemo(() => {
    const sources = traffic?.top_sources || [];
    return {
      labels: sources.slice(0, 6).map((item) => item.ip || "Unknown"),
      datasets: [{
        label: "Packets",
        data: sources.slice(0, 6).map((item) => item.packets || 0),
        backgroundColor: [
          "#3285FF", "#695BDA", "#19BFA0", "#E6A84B", "#D65D91", "#27B6D8",
        ],
        borderRadius: 5,
        maxBarThickness: 24,
      }],
    };
  }, [traffic]);

  const destinations = traffic?.top_destinations || [];
  const sources = traffic?.top_sources || [];
  const recentAlerts = alerts.slice(0, 7);

  const services = [
    {
      name: "Packet Collection",
      state: captureState,
      detail: data.capture?.interface || data.capture?.engine || "Capture engine",
    },
    {
      name: "Network Monitoring",
      state: data.capture?.state || "unknown",
      detail: data.capture?.packets_processed != null
        ? `${number(data.capture.packets_processed)} packets processed`
        : "Monitoring session status",
    },
    {
      name: "Anomaly Detection",
      state: data.anomaly?.classified_findings != null ? "operational" : "unknown",
      detail: data.anomaly?.classified_findings != null
        ? `${number(data.anomaly.classified_findings)} findings in selected window`
        : "Service data unavailable",
    },
    {
      name: "Intrusion Prediction",
      state: "unknown",
      detail: "Prediction runs on demand",
    },
    {
      name: "Alert Management",
      state: summary.total_alerts != null ? "operational" : "unknown",
      detail: summary.total_alerts != null
        ? `${number(summary.total_alerts)} stored alerts`
        : "Alert data unavailable",
    },
    {
      name: "System Health / Database",
      state: data.health ? "operational" : "unknown",
      detail: data.health ? `Health sampled ${dateTime(data.health.sampled_at)}` : "Health endpoint unavailable",
    },
  ];

  const roleLabel = roles?.includes("administrator")
    ? "ADMINISTRATOR"
    : roles?.includes("team_lead")
      ? "TEAM LEAD"
      : "SECURITY ANALYST";

  return (
    <div className="ns-dashboard">
      <header className="ns-dashboard-header">
        <div>
          <div className="ns-dashboard-brand">
            <span className="ns-brand-mark">N</span>
            <div>
              <div className="ns-brand-name">NETSHIELD <span>AI</span></div>
              <div className="ns-brand-subtitle">SECURITY OPERATIONS CENTER</div>
            </div>
          </div>
        </div>

        <div className="ns-header-status">
          <StatusDot state={data.health ? "operational" : "unknown"} />
          <span>{data.health ? "SYSTEM CONNECTED" : "SYSTEM STATUS UNKNOWN"}</span>
        </div>

        <div className="ns-header-user">
          <div className="ns-user-avatar">
            {(user?.name || user?.username || "U").charAt(0).toUpperCase()}
          </div>
          <div>
            <strong>{user?.name || user?.username || "User"}</strong>
            <span>{roleLabel}</span>
          </div>
        </div>
      </header>

      {error && <div className="ns-dashboard-notice">{error}</div>}

      <section className="ns-risk-strip">
        <div className="ns-risk-main">
          <div className="ns-risk-ring">
            <span>{number(summary.total_alerts)}</span>
          </div>
          <div>
            <div className="ns-eyebrow">GLOBAL SECURITY OVERVIEW</div>
            <h1>Threat Intelligence</h1>
            <p>{openIncidents} active incidents require attention</p>
          </div>
        </div>

        <div className="ns-overview-stat">
          <span>CRITICAL ALERTS</span>
          <strong className="red-text">{number(criticalCount)}</strong>
        </div>
        <div className="ns-overview-stat">
          <span>OPEN INCIDENTS</span>
          <strong>{number(openIncidents)}</strong>
        </div>
        <div className="ns-overview-stat">
          <span>ANOMALY FINDINGS</span>
          <strong className="amber-text">{number(classificationSummary.total)}</strong>
        </div>
        <div className="ns-overview-stat">
          <span>CAPTURE STATUS</span>
          <strong className="green-text">{captureState.toUpperCase()}</strong>
        </div>
      </section>

      <div className="ns-dashboard-section-title">
        <div>
          <div className="ns-eyebrow">LIVE SECURITY TELEMETRY</div>
          <h2>Security Overview</h2>
        </div>
        <div className="ns-dashboard-controls">
          <span className="ns-updated">
            Updated {lastUpdated ? lastUpdated.toLocaleTimeString() : "—"}
          </span>
          <button className="ns-refresh-button" onClick={loadDashboard} disabled={loading}>
            ↻ {loading ? "Loading" : "Refresh"}
          </button>
        </div>
      </div>

      <div className="ns-metrics-grid">
        <MetricCard icon="◈" label="Security Events" value={number(summary.total_alerts)} detail="ALL STORED ALERTS" to="/alert-management/security-alerts" />
        <MetricCard icon="✹" label="Critical Issues" value={number(criticalCount)} detail="CRITICAL SEVERITY" tone="red" to="/alert-management/security-alerts" />
        <MetricCard icon="⚠" label="Warnings" value={number(highCount + mediumCount)} detail="HIGH + MEDIUM" tone="amber" to="/alert-management/security-alerts" />
        <MetricCard icon="⌁" label="Captured Packets" value={number(traffic?.totals?.packets ?? data.capture?.packets_processed)} detail={captureState.toUpperCase()} tone="cyan" to="/network-monitoring/traffic-monitoring" />
        <MetricCard icon="◎" label="Anomaly Findings" value={number(classificationSummary.total)} detail="RULE-BASED FINDINGS" tone="purple" to="/anomaly-detection/classification" />
        <MetricCard icon="▣" label="Low Risk Alerts" value={number(lowCount)} detail="LOW SEVERITY" tone="green" to="/alert-management/security-alerts" />
        <MetricCard icon="▤" label="Active Cases" value={number(openIncidents)} detail="NOT RESOLVED / CLOSED" tone="blue" to="/alert-management/incidents" />
      </div>

      <div className="ns-dashboard-grid ns-dashboard-grid-four">
        <Panel title="Threat Landscape" eyebrow="ALERT SEVERITY DISTRIBUTION" className="ns-chart-panel">
          {summary.total_alerts > 0 ? (
            <div className="ns-donut-wrap">
              <Doughnut
                data={threatChart}
                options={{
                  responsive: true,
                  maintainAspectRatio: false,
                  cutout: "76%",
                  plugins: {
                    legend: { display: false },
                    tooltip: chartBaseOptions.plugins.tooltip,
                  },
                }}
              />
              <div className="ns-donut-center">
                <strong>{number(summary.total_alerts)}</strong>
                <span>TOTAL ALERTS</span>
              </div>
            </div>
          ) : (
            <div className="ns-empty-chart">No alert severity data available.</div>
          )}
          <div className="ns-chart-legend">
            {[
              ["Critical", criticalCount, "red"],
              ["High", highCount, "amber"],
              ["Medium", mediumCount, "yellow"],
              ["Low", lowCount, "blue"],
            ].map(([label, value, tone]) => (
              <div key={label}><i className={tone} />{label}<b>{number(value)}</b></div>
            ))}
          </div>
        </Panel>

        <Panel title="Attack Vectors" eyebrow="ANOMALY CLASSIFICATION" className="ns-chart-panel">
          {Object.keys(classificationSummary.by_category || {}).length ? (
            <div className="ns-bar-wrap">
              <Bar
                data={{
                  labels: Object.keys(classificationSummary.by_category),
                  datasets: [{
                    label: "Findings",
                    data: Object.values(classificationSummary.by_category),
                    backgroundColor: "#536DE0",
                    borderRadius: 5,
                    maxBarThickness: 30,
                  }],
                }}
                options={{
                  ...chartBaseOptions,
                  plugins: { ...chartBaseOptions.plugins, legend: { display: false } },
                }}
              />
            </div>
          ) : (
            <div className="ns-empty-chart">No classified anomaly findings in this window.</div>
          )}
        </Panel>

        <Panel title="Top Destinations" eyebrow="CAPTURED NETWORK FLOWS" className="ns-chart-panel">
          {destinations.length ? (
            <div className="ns-ip-list">
              {destinations.slice(0, 6).map((item, index) => (
                <div className="ns-ip-row" key={`${item.ip}-${index}`}>
                  <span className="ns-ip-rank">{String(index + 1).padStart(2, "0")}</span>
                  <span className="ns-ip-address">{item.ip || "Unknown"}</span>
                  <strong>{number(item.packets)}</strong>
                </div>
              ))}
            </div>
          ) : (
            <div className="ns-empty-chart">Start network monitoring to collect destination statistics.</div>
          )}
        </Panel>

        <Panel title="Most Active Sources" eyebrow="TOP SOURCE IP ADDRESSES" className="ns-chart-panel">
          {sources.length ? (
            <div className="ns-bar-wrap">
              <Bar
                data={sourceChart}
                options={{
                  ...chartBaseOptions,
                  indexAxis: "y",
                  plugins: { ...chartBaseOptions.plugins, legend: { display: false } },
                }}
              />
            </div>
          ) : (
            <div className="ns-empty-chart">No captured source IP statistics available.</div>
          )}
        </Panel>
      </div>

      <div className="ns-dashboard-grid ns-dashboard-grid-main">
        <Panel
          title="Threat Trend Matrix"
          eyebrow="NETWORK ACTIVITY OVER TIME"
          className="ns-trend-panel"
          action={
            <select value={range} onChange={(event) => setRange(Number(event.target.value))}>
              <option value={60}>Last 1 hour</option>
              <option value={360}>Last 6 hours</option>
              <option value={1440}>Last 24 hours</option>
            </select>
          }
        >
          {data.trafficTimeline.length ? (
            <div className="ns-trend-chart">
              <Line
                data={trafficChart}
                options={{
                  ...chartBaseOptions,
                  plugins: {
                    ...chartBaseOptions.plugins,
                    legend: { display: true, position: "top", align: "end" },
                  },
                }}
              />
            </div>
          ) : (
            <div className="ns-empty-chart ns-trend-empty">
              <span className="ns-empty-symbol">⌁</span>
              <strong>No traffic timeline available</strong>
              <span>Start a network monitoring session to populate this chart with captured packet activity.</span>
              <Link to="/network-monitoring/packet-collection">Open Packet Collection →</Link>
            </div>
          )}
        </Panel>

        <Panel title="Infrastructure Health" eyebrow="SERVICE AVAILABILITY">
          <div className="ns-service-list">
            {services.map((service) => (
              <div className="ns-service-row" key={service.name}>
                <div className="ns-service-name">
                  <StatusDot state={service.state} />
                  <div>
                    <strong>{service.name}</strong>
                    <span>{service.detail}</span>
                  </div>
                </div>
                <span className={`ns-service-state ${String(service.state).toLowerCase()}`}>
                  {service.state}
                </span>
              </div>
            ))}
          </div>
          {data.health && (
            <div className="ns-resource-grid">
              <div><span>CPU</span><strong>{data.health.cpu?.percent ?? "—"}%</strong></div>
              <div><span>MEMORY</span><strong>{data.health.memory?.percent ?? "—"}%</strong></div>
              <div><span>DISK</span><strong>{data.health.disk?.percent ?? "—"}%</strong></div>
            </div>
          )}
        </Panel>
      </div>

      <div className="ns-dashboard-grid ns-dashboard-grid-bottom">
        <Panel title="Neural Awareness" eyebrow="DETECTION INTELLIGENCE">
          <div className="ns-intelligence-card">
            <div className="ns-intelligence-icon">◉</div>
            <div>
              <strong>Anomaly analysis</strong>
              <p>
                {data.anomaly?.classified_findings != null
                  ? `${number(data.anomaly.classified_findings)} findings classified in the selected analysis window.`
                  : "Anomaly analysis information is currently unavailable."}
              </p>
            </div>
          </div>
          <div className="ns-intelligence-card">
            <div className="ns-intelligence-icon blue">⌁</div>
            <div>
              <strong>Intrusion prediction</strong>
              <p>
                Predictions are generated on demand from captured flows. This dashboard does not run the prediction model automatically.
              </p>
              <Link to="/intrusion-prediction/threat-prediction">Open threat prediction →</Link>
            </div>
          </div>
          <div className="ns-intelligence-foot">
            <span>ANALYSIS WINDOW</span>
            <strong>{Math.max(1, Math.ceil(range / 60))} hour(s)</strong>
          </div>
        </Panel>

        <Panel title="Incident Response" eyebrow="CURRENT CASE STATUS" action={<Link to="/alert-management/incidents">View incidents →</Link>}>
          <div className="ns-incident-total">
            <strong>{number(incidents.length)}</strong>
            <span>TOTAL INCIDENTS</span>
          </div>
          <div className="ns-incident-stats">
            {[
              ["Open", incidents.filter((item) => String(item.status).toLowerCase() === "open").length, "blue"],
              ["Investigating", incidents.filter((item) => String(item.status).toLowerCase() === "investigating").length, "amber"],
              ["Resolved", incidents.filter((item) => String(item.status).toLowerCase() === "resolved").length, "green"],
              ["Closed", incidents.filter((item) => String(item.status).toLowerCase() === "closed").length, "gray"],
            ].map(([label, value, tone]) => (
              <div key={label}>
                <span className={`ns-incident-dot ${tone}`} />
                <span>{label}</span>
                <strong>{number(value)}</strong>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      <Panel
        title="Recent Security Events"
        eyebrow="LATEST STORED ALERTS"
        action={<Link to="/alert-management/security-alerts">View all alerts →</Link>}
      >
        {recentAlerts.length ? (
          <div className="ns-table-scroll">
            <table className="ns-events-table">
              <thead>
                <tr>
                  <th>EVENT</th>
                  <th>SOURCE IP</th>
                  <th>DESTINATION IP</th>
                  <th>PROTOCOL</th>
                  <th>RISK SCORE</th>
                  <th>SEVERITY</th>
                  <th>STATUS</th>
                  <th>TIME</th>
                </tr>
              </thead>
              <tbody>
                {recentAlerts.map((alert) => (
                  <tr key={alert.id}>
                    <td><strong>#{alert.id}</strong><span>{alert.title || "Security alert"}</span></td>
                    <td>{alert.source_ip || "—"}</td>
                    <td>{alert.destination_ip || "—"}</td>
                    <td>{alert.protocol || "—"}</td>
                    <td>{alert.risk_score ?? "—"}</td>
                    <td><span className={`ns-severity ${String(alert.severity || "").toLowerCase()}`}>{alert.severity || "Unknown"}</span></td>
                    <td>{alert.status || "—"}</td>
                    <td>{dateTime(alert.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="ns-empty-table">No security alerts have been recorded yet.</div>
        )}
      </Panel>

      <footer className="ns-dashboard-footer">
        <span>NETSHIELD AI · SECURITY OPERATIONS</span>
        <span>{user?.name || user?.username || "Authenticated user"} · {roleLabel}</span>
        <button onClick={loadDashboard} disabled={loading}>Refresh dashboard ↻</button>
      </footer>
    </div>
  );
}
