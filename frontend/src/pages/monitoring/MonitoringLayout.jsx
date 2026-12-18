import { NavLink, Outlet } from "react-router-dom";
import { MonitoringProvider, useMonitoring } from "./MonitoringContext";
import { ERROR_HINTS, MONITORING_SECTIONS, TIME_RANGES } from "./config";
import { formatDateTime, formatDuration, formatTime } from "./format";
import { Badge } from "./ui";
import "./Monitoring.css";

const STATE_LABELS = {
  running: "Monitoring running",
  stopped: "Monitoring stopped",
  error: "Capture error",
  starting: "Starting…",
  stopping: "Stopping…",
};
const STATE_TONES = { running: "success", stopped: "neutral", error: "danger" };

function ControlBar() {
  const m = useMonitoring();
  const selected = m.interfaces.find((i) => i.id === m.selectedInterface);
  const state = m.status?.state ?? "stopped";
  const lastError = state === "error" ? m.status?.last_error : null;
  const hint = m.error?.code ? ERROR_HINTS[m.error.code] : null;

  return (
    <section className="mon-control">
      <div className="mon-control-top">
        <div>
          <h1>Network Monitoring</h1>
          <p>Collect, measure, analyse and visualise live network traffic.</p>
        </div>
        <div className="mon-status">
          <Badge tone={STATE_TONES[state] ?? "warn"}>{STATE_LABELS[state] ?? state}</Badge>
          {m.running && (
            <span className="mon-status-meta">
              {m.status.interface} · session #{m.status.session_id} · running {formatDuration(m.status.uptime_seconds)}
            </span>
          )}
        </div>
      </div>

      {m.error && (
        <div className="mon-banner mon-banner-danger">
          <div>
            <strong>{m.error.message}</strong>
            {hint && <div className="mon-banner-hint">{hint}</div>}
          </div>
          <button type="button" className="mon-btn mon-btn-ghost mon-btn-small" onClick={m.dismissError}>
            Dismiss
          </button>
        </div>
      )}
      {lastError && !m.error && (
        <div className="mon-banner mon-banner-danger">
          <div>
            <strong>{lastError.message}</strong>
            {ERROR_HINTS[lastError.code] && <div className="mon-banner-hint">{ERROR_HINTS[lastError.code]}</div>}
          </div>
        </div>
      )}
      {!m.canControl && (
        <div className="mon-banner mon-banner-info">
          You have view-only access. Administrators and security analysts start and stop monitoring.
        </div>
      )}
      {selected?.looks_virtual && !m.running && (
        <div className="mon-banner mon-banner-warn">
          “{selected.name}” looks like a virtual or VPN adapter. On a VPN you will only see encrypted tunnel traffic on
          the physical adapter. Choose your normal Wi-Fi or Ethernet adapter for a typical capture.
        </div>
      )}
      {selected?.is_loopback && !m.running && (
        <div className="mon-banner mon-banner-info">
          A loopback adapter only shows traffic inside this computer. Choose Wi-Fi or Ethernet to see network traffic.
        </div>
      )}

      <div className="mon-control-row">
        <label className="mon-field">
          Network interface
          <select
            value={m.selectedInterface}
            onChange={(e) => m.setSelectedInterface(e.target.value)}
            disabled={m.running || m.busy || !m.canControl}
          >
            {m.interfaces.length === 0 && <option value="">No interfaces found</option>}
            {m.interfaces.map((i) => (
              <option key={i.id} value={i.id}>
                {i.name}
                {i.ipv4?.[0] ? ` (${i.ipv4[0]})` : ""}
                {i.is_up === false ? " – down" : ""}
              </option>
            ))}
          </select>
        </label>

        {m.canControl &&
          (m.running ? (
            <button type="button" className="mon-btn mon-btn-stop" onClick={m.stop} disabled={m.busy}>
              {m.busy ? "Stopping…" : "Stop monitoring"}
            </button>
          ) : (
            <button
              type="button"
              className="mon-btn mon-btn-start"
              onClick={m.start}
              disabled={m.busy || !m.selectedInterface}
            >
              {m.busy ? "Starting…" : "Start monitoring"}
            </button>
          ))}

        <label className="mon-field">
          Capture session
          <select value={m.selectedSession} onChange={(e) => m.setSelectedSession(e.target.value)}>
            {m.sessions.length === 0 && <option value="">No sessions yet</option>}
            {m.sessions.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} · {s.interface} · {s.status} · {formatDateTime(s.started_at)}
              </option>
            ))}
          </select>
        </label>

        <label className="mon-field">
          Time range
          <select value={m.minutes} onChange={(e) => m.setMinutes(e.target.value)}>
            {TIME_RANGES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
        </label>

        <button type="button" className="mon-btn mon-btn-ghost" onClick={m.refresh}>
          Refresh
        </button>
      </div>

      <div className="mon-live-note">
        {m.running ? "Live: refreshing every 2 seconds." : "Not capturing: showing saved data."}
        {m.updatedAt && ` Last updated ${formatTime(m.updatedAt)}.`}
      </div>
    </section>
  );
}

function Body() {
  const { loading } = useMonitoring();
  if (loading) return <div className="mon-empty">Loading network monitoring…</div>;
  return <Outlet />;
}

export default function MonitoringLayout() {
  return (
    <MonitoringProvider>
      <div className="mon-page">
        <ControlBar />
        <nav className="mon-tabs">
          {MONITORING_SECTIONS.map((s) => (
            <NavLink key={s.key} to={s.path} className="mon-tab">
              {s.label}
            </NavLink>
          ))}
        </nav>
        <Body />
      </div>
    </MonitoringProvider>
  );
}