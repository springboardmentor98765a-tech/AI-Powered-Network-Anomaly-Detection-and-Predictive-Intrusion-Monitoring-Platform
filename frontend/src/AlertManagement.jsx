import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import "./AlertManagement.css";

const API = "http://127.0.0.1:8000";
const SEVERITIES = ["Medium", "High", "Critical"];
const STATUSES = ["New", "Acknowledged", "Under Investigation", "Escalated", "Resolved", "Closed"];
const headersFor = (token, json = false) => ({
  Authorization: `Bearer ${token}`,
  ...(json ? { "Content-Type": "application/json" } : {}),
});

const INCIDENT_STAGES = [
  { key: "open", title: "Open", subtitle: "Awaiting triage or acknowledgement", color: "open", statuses: ["New", "Acknowledged"] },
  { key: "progress", title: "In Progress", subtitle: "Investigation and response underway", color: "progress", statuses: ["Under Investigation", "Escalated"] },
  { key: "closed", title: "Closed", subtitle: "Resolved and documented", color: "closed", statuses: ["Resolved", "Closed"] },
];

function stageFor(status) {
  if (["Resolved", "Closed"].includes(status)) return "closed";
  if (["Under Investigation", "Escalated"].includes(status)) return "progress";
  return "open";
}

function incidentCode(id) {
  return `INC-${String(id || "").slice(0, 8).toUpperCase()}`;
}

export default function AlertManagement({ token, roleId }) {
  const canManageIncidents = roleId === 1 || roleId === 2;
  const isAdmin = roleId === 1;
  const isViewer = roleId === 3;

  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [notifications, setNotifications] = useState([]);
  const [assignees, setAssignees] = useState([]);
  const [analytics, setAnalytics] = useState({ total: 0, critical: 0, high: 0, medium: 0, open: 0, resolved: 0 });
  const [preferences, setPreferences] = useState({ sound_enabled: true, email_enabled: true, digest_enabled: false });
  const [tab, setTab] = useState("alerts");
  const [severity, setSeverity] = useState("All");
  const [status, setStatus] = useState("All");
  const [selected, setSelected] = useState(null);
  const [note, setNote] = useState("");
  const [resolution, setResolution] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [demo, setDemo] = useState({
    title: "Repeated connection activity",
    description: "Multiple repeated connections detected during the monitoring window. Analyst review is required.",
    category: "Repeated connection pattern",
    risk_score: 58,
    source_ip: "192.0.2.45",
    destination_ip: "198.51.100.20",
    evidence: ["34 packets observed in one flow", "Repeated destination port 443"],
  });

  const seenIds = useRef(new Set());
  const audioReady = useRef(false);

  const playTone = useCallback((level) => {
    if (!preferences.sound_enabled || !audioReady.current) return;
    try {
      const AudioContextClass = window.AudioContext || window.webkitAudioContext;
      const context = new AudioContextClass();
      const oscillator = context.createOscillator();
      const gain = context.createGain();
      oscillator.connect(gain);
      gain.connect(context.destination);
      oscillator.type = "sine";
      oscillator.frequency.value = level === "Critical" ? 980 : level === "High" ? 720 : 480;
      gain.gain.setValueAtTime(0.0001, context.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.12, context.currentTime + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, context.currentTime + 0.28);
      oscillator.start();
      oscillator.stop(context.currentTime + 0.3);
      oscillator.onended = () => context.close();
    } catch {
      // Audio is optional; browser autoplay restrictions must not block alert loading.
    }
  }, [preferences.sound_enabled]);

  const load = useCallback(async (silent = false) => {
    if (!silent) setBusy(true);
    try {
      const urls = ["/alerts", "/notifications", "/alerts/analytics", "/notifications/preferences"];
      if (canManageIncidents) urls.splice(1, 0, "/incidents");
      const responses = await Promise.all(urls.map((url) => fetch(`${API}${url}`, { headers: headersFor(token) })));
      for (const response of responses) {
        if (!response.ok) {
          const body = await response.json().catch(() => ({}));
          throw new Error(body.detail || `Unable to load ${response.url}`);
        }
      }
      const payloads = await Promise.all(responses.map((response) => response.json()));
      let index = 0;
      const nextAlerts = payloads[index++];
      const nextIncidents = canManageIncidents ? payloads[index++] : [];
      const nextNotifications = payloads[index++];
      const nextAnalytics = payloads[index++];
      const nextPreferences = payloads[index++];

      setAlerts(nextAlerts);
      setIncidents(nextIncidents);
      setNotifications(nextNotifications);
      setAnalytics(nextAnalytics);
      setPreferences(nextPreferences);
      setSelected((previous) => previous ? (nextAlerts.find((item) => item.id === previous.id) || previous) : previous);

      if (isAdmin) {
        const assigneeResponse = await fetch(`${API}/alerts/assignees`, { headers: headersFor(token) });
        if (assigneeResponse.ok) setAssignees(await assigneeResponse.json());
      }

      const fresh = nextAlerts.filter((item) => !seenIds.current.has(item.id));
      if (seenIds.current.size && fresh.length) playTone(fresh[0].severity);
      nextAlerts.forEach((item) => seenIds.current.add(item.id));
      setError("");
    } catch (loadError) {
      setError(loadError.message || "Could not connect to the alert service.");
    } finally {
      if (!silent) setBusy(false);
    }
  }, [token, playTone, canManageIncidents, isAdmin]);

  useEffect(() => {
    load();
    const intervalId = window.setInterval(() => load(true), 10000);
    return () => window.clearInterval(intervalId);
  }, [load]);

  useEffect(() => {
    if (!token || !("WebSocket" in window)) return undefined;
    const socket = new WebSocket(`ws://127.0.0.1:8000/alerts/ws?token=${encodeURIComponent(token)}`);
    socket.onmessage = () => load(true);
    return () => socket.close();
  }, [token, load]);

  const request = async (url, method = "GET", body) => {
    const response = await fetch(`${API}${url}`, {
      method,
      headers: headersFor(token, body !== undefined),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || "Request failed");
    return data;
  };

  const act = async (callback) => {
    try {
      setBusy(true);
      await callback();
      await load(true);
    } catch (actionError) {
      setError(actionError.message || "The requested action could not be completed.");
    } finally {
      setBusy(false);
    }
  };

  const filteredAlerts = useMemo(() => alerts.filter((alert) =>
    (severity === "All" || alert.severity === severity) &&
    (status === "All" || alert.status === status)), [alerts, severity, status]);

  const incidentGroups = useMemo(() => INCIDENT_STAGES.map((stage) => ({
    ...stage,
    items: incidents.filter((incident) => stage.statuses.includes(incident.status)),
  })), [incidents]);

  const currentIncident = selected && canManageIncidents
    ? incidents.find((incident) => incident.alert_id === selected.id)
    : null;

  const createAlert = (event) => {
    event.preventDefault();
    act(async () => {
      await request("/alerts/ingest", "POST", { ...demo, risk_score: Number(demo.risk_score) });
      setTab("alerts");
    });
  };

  const updatePreference = (key, value) => act(async () => {
    const saved = await request("/notifications/preferences", "PATCH", { ...preferences, [key]: value });
    setPreferences(saved);
  });

  const openIncident = (incident) => {
    setSelected(incident.alert);
    setResolution(incident.resolution_summary || "");
    setTab("detail");
  };

  const updateIncidentStatus = (incidentId, nextStatus) => act(() => request(`/incidents/${incidentId}`, "PATCH", { status: nextStatus }));

  return (
    <section className="am-page" onClickCapture={() => { audioReady.current = true; }}>
      <div className="am-heading">
        <div>
          <span className="am-kicker">MODULE 05 · SECURITY OPERATIONS CENTER</span>
          <h2>Alert &amp; Incident Management</h2>
          <p>Detect, prioritize, investigate and document security events from one operational workspace.</p>
        </div>
        <button className="am-refresh" onClick={() => { audioReady.current = true; load(); }} disabled={busy}>↻ Refresh</button>
      </div>

      {error && <div className="am-error" role="alert">{error}</div>}

      <div className="am-stats">
        <div className="am-stat-total"><span>Total alerts</span><strong>{analytics.total}</strong><small>Correlated detections</small></div>
        <div className="am-stat-critical"><span>Critical</span><strong>{analytics.critical}</strong><small>Immediate attention</small></div>
        <div className="am-stat-high"><span>High</span><strong>{analytics.high}</strong><small>Priority investigation</small></div>
        <div className="am-stat-medium"><span>Medium</span><strong>{analytics.medium}</strong><small>Monitor and review</small></div>
        <div className="am-stat-open"><span>Open incidents</span><strong>{analytics.open}</strong><small>Awaiting closure</small></div>
        <div className="am-stat-closed"><span>Resolved / closed</span><strong>{analytics.resolved}</strong><small>Response completed</small></div>
      </div>

      <div className="am-tabs" role="tablist" aria-label="Alert management sections">
        <button className={tab === "alerts" ? "active" : ""} onClick={() => setTab("alerts")}>Alert queue <span>{alerts.length}</span></button>
        {canManageIncidents && <button className={tab === "incidents" ? "active" : ""} onClick={() => setTab("incidents")}>Incident management <span>{incidents.length}</span></button>}
        <button className={tab === "notifications" ? "active" : ""} onClick={() => setTab("notifications")}>Notifications <span>{notifications.filter((item) => !item.is_read).length}</span></button>
        <button className={tab === "settings" ? "active" : ""} onClick={() => setTab("settings")}>Notification settings</button>
        {!isViewer && <button className={`am-create-tab ${tab === "create" ? "active" : ""}`} onClick={() => setTab("create")}>＋ Create test alert</button>}
      </div>

      {tab === "alerts" && (
        <>
          <div className="am-section-intro"><div><span className="am-section-eyebrow">LIVE TRIAGE</span><h3>Security alert queue</h3><p>Prioritized detections with severity, risk score and source context.</p></div><span className="am-live-pill"><i /> AUTO-REFRESH · 10 SEC</span></div>
          <div className="am-filters">
            <label>Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)}><option>All</option>{SEVERITIES.map((item) => <option key={item}>{item}</option>)}</select></label>
            <label>Status<select value={status} onChange={(event) => setStatus(event.target.value)}><option>All</option>{STATUSES.map((item) => <option key={item}>{item}</option>)}</select></label>
            <span>Related observations are correlated to reduce duplicate alert noise.</span>
          </div>
          <div className="am-alert-list">
            {filteredAlerts.map((alert) => (
              <article className={`am-alert-card sev-${alert.severity.toLowerCase()}`} key={alert.id}>
                <div className="am-alert-main">
                  <div className="am-card-title"><span className={`am-severity sev-${alert.severity.toLowerCase()}`}>{alert.severity}</span><strong>{alert.title}</strong><span className="am-risk">Risk {Math.round(alert.risk_score)}/100</span></div>
                  <p>{alert.description}</p>
                  <div className="am-risk-track"><span className={`risk-fill ${alert.severity.toLowerCase()}`} style={{ width: `${Math.max(0, Math.min(100, Number(alert.risk_score) || 0))}%` }} /></div>
                  <div className="am-meta"><span>{alert.category}</span><span>Source: {alert.source_ip || "Unknown"}</span><span>Destination: {alert.destination_ip || "Unknown"}</span><span>{alert.occurrences} occurrence(s)</span><span className="am-status-chip">{alert.status}</span></div>
                </div>
                <button className="am-outline" onClick={() => { setSelected(alert); setTab("detail"); }}>Investigate alert →</button>
              </article>
            ))}
            {!filteredAlerts.length && <div className="am-empty"><strong>No alerts match these filters.</strong><span>New detections will appear here automatically.</span></div>}
          </div>
        </>
      )}

      {tab === "incidents" && canManageIncidents && (
        <div className="am-incident-board">
          <div className="am-section-intro"><div><span className="am-section-eyebrow">RESPONSE WORKFLOW</span><h3>Incident management board</h3><p>Track each incident from initial triage through investigation to closure.</p></div><span className="am-board-total">{incidents.length} total incidents</span></div>
          <div className="am-stage-grid">
            {incidentGroups.map((stage) => (
              <section className={`am-stage-column ${stage.color}`} key={stage.key}>
                <header className="am-stage-header"><div><span className="am-stage-marker" /><div><h4>{stage.title}</h4><p>{stage.subtitle}</p></div></div><strong>{stage.items.length}</strong></header>
                <div className="am-stage-cards">
                  {stage.items.map((incident) => (
                    <article className="am-incident-card" key={incident.id}>
                      <div className="am-incident-card-top"><span>{incidentCode(incident.id)}</span><span className={`am-severity sev-${(incident.alert?.severity || "medium").toLowerCase()}`}>{incident.alert?.severity || "Medium"}</span></div>
                      <button className="am-incident-title" onClick={() => openIncident(incident)}>{incident.alert?.title || "Untitled security incident"}</button>
                      <div className="am-incident-meta"><span>Risk score</span><strong>{Math.round(incident.alert?.risk_score || 0)}/100</strong></div>
                      <div className="am-incident-meta"><span>Assigned analyst</span><strong>{incident.alert?.assigned_name || "Unassigned"}</strong></div>
                      <div className="am-incident-meta"><span>Created</span><strong>{incident.created_at ? new Date(incident.created_at).toLocaleDateString() : "—"}</strong></div>
                      <div className="am-incident-actions">
                        <button onClick={() => openIncident(incident)}>View case</button>
                        <select aria-label={`Update status for ${incidentCode(incident.id)}`} value={incident.status} disabled={busy} onChange={(event) => updateIncidentStatus(incident.id, event.target.value)}>
                          {STATUSES.map((item) => <option key={item} value={item}>{item}</option>)}
                        </select>
                      </div>
                    </article>
                  ))}
                  {!stage.items.length && <div className="am-stage-empty">No incidents in this stage.</div>}
                </div>
              </section>
            ))}
          </div>
          <p className="am-board-footnote">Open = New / Acknowledged · In Progress = Under Investigation / Escalated · Closed = Resolved / Closed.</p>
        </div>
      )}

      {tab === "detail" && selected && (
        <div className="am-detail">
          <button className="am-back" onClick={() => setTab(canManageIncidents ? "incidents" : "alerts")}>← Back</button>
          <div className="am-detail-head"><div><span className={`am-severity sev-${selected.severity.toLowerCase()}`}>{selected.severity}</span><h3>{selected.title}</h3><p>{selected.description}</p></div><strong>Risk {Math.round(selected.risk_score)}/100</strong></div>
          <div className="am-detail-grid">{[["Source address", selected.source_ip], ["Destination address", selected.destination_ip], ["Occurrences", selected.occurrences], ["Assigned analyst", selected.assigned_name || "Unassigned"], ["Alert status", selected.status], ["Last observed", selected.last_seen ? new Date(selected.last_seen).toLocaleString() : "—"]].map(([label, value]) => <div key={label}><span>{label}</span><b>{value || "Unknown"}</b></div>)}</div>
          <h4>Detection evidence · Attack storyline</h4>
          <ul className="am-evidence">{(selected.evidence || []).map((item, index) => <li key={index}>{item}</li>)}</ul>

          {!isViewer && <div className="am-actions">
            <button onClick={() => act(() => request(`/alerts/${selected.id}/acknowledge`, "PATCH"))}>Acknowledge</button>
            <button className="am-escalate" onClick={() => act(() => request(`/alerts/${selected.id}/escalate`, "PATCH"))}>Escalate to Critical</button>
            <label>Update status<select defaultValue={selected.status} onChange={(event) => act(() => request(`/alerts/${selected.id}`, "PATCH", { status: event.target.value }))}>{STATUSES.map((item) => <option key={item}>{item}</option>)}</select></label>
            {isAdmin && <label>Assign analyst<select value={selected.assigned_to || ""} onChange={(event) => act(() => request(`/alerts/${selected.id}`, "PATCH", { assigned_to: Number(event.target.value) }))}><option value="" disabled>Select analyst</option>{assignees.map((user) => <option value={user.id} key={user.id}>{user.full_name}</option>)}</select></label>}
          </div>}

          {currentIncident && <>
            <div className="am-case-heading"><h4>Incident case · {incidentCode(currentIncident.id)}</h4><span>{currentIncident.status}</span></div>
            <h4>Action history</h4>
            <div className="am-notes">{(currentIncident.events || []).map((event) => <p key={event.id}><span>{new Date(event.created_at).toLocaleString()}</span><b>{event.action}</b>{event.details ? ` — ${event.details}` : ""}</p>)}</div>
            <h4>Investigation notes</h4>
            <div className="am-notes">{currentIncident.notes?.map((item) => <p key={item.id}><span>{new Date(item.created_at).toLocaleString()}</span>{item.note}</p>)}</div>
            {!isViewer && <form className="am-note-form" onSubmit={(event) => { event.preventDefault(); act(async () => { await request(`/incidents/${currentIncident.id}/notes`, "POST", { note }); setNote(""); }); }}><textarea value={note} onChange={(event) => setNote(event.target.value)} placeholder="Add investigation note, evidence or response action..." required /><button disabled={!note.trim() || busy}>Add note</button></form>}
            <label className="am-resolution">Resolution summary<textarea value={resolution || currentIncident.resolution_summary || ""} onChange={(event) => setResolution(event.target.value)} placeholder="Document actions taken, outcome and lessons learned" disabled={isViewer} /></label>
            {!isViewer && <button className="am-resolve-button" disabled={busy || !resolution.trim()} onClick={() => act(() => request(`/incidents/${currentIncident.id}`, "PATCH", { resolution_summary: resolution, status: "Resolved" }))}>Save resolution &amp; mark resolved</button>}
          </>}
        </div>
      )}

      {tab === "notifications" && <div className="am-notification-list">
        <div className="am-section-intro"><div><span className="am-section-eyebrow">PERSONAL SECURITY FEED</span><h3>Notifications</h3><p>Alerts and response updates delivered to your account.</p></div></div>
        {notifications.map((notification) => <article className={!notification.is_read ? "unread" : ""} key={notification.id}><span className={`am-severity sev-${notification.severity.toLowerCase()}`}>{notification.severity}</span><div><strong>{notification.title}</strong><p>{notification.message}</p><small>{new Date(notification.created_at).toLocaleString()}</small></div>{!notification.is_read && <button onClick={() => act(() => request(`/notifications/${notification.id}/read`, "PATCH"))}>Mark read</button>}</article>)}
        {!notifications.length && <div className="am-empty"><strong>You're all caught up.</strong><span>New security notifications will appear here.</span></div>}
      </div>}

      {tab === "settings" && <div className="am-settings">
        <div className="am-section-intro"><div><span className="am-section-eyebrow">DELIVERY CONTROL</span><h3>Notification preferences</h3><p>Choose how NetShield AI informs you about security activity.</p></div></div>
        <div className="am-preference-grid">
          <label className="am-preference-card sound"><span className="am-preference-icon">♫</span><span className="am-preference-copy"><strong>Alert sounds</strong><small>Play a distinct tone for new Medium, High and Critical alerts.</small></span><input type="checkbox" checked={preferences.sound_enabled} onChange={(event) => updatePreference("sound_enabled", event.target.checked)} /></label>
          <label className="am-preference-card email"><span className="am-preference-icon">✉</span><span className="am-preference-copy"><strong>Email notifications</strong><small>Send High and Critical alerts when SMTP is configured.</small></span><input type="checkbox" checked={preferences.email_enabled} onChange={(event) => updatePreference("email_enabled", event.target.checked)} /></label>
          <label className="am-preference-card digest"><span className="am-preference-icon">▤</span><span className="am-preference-copy"><strong>Medium-severity digest</strong><small>Save your preference for a future scheduled digest email.</small></span><input type="checkbox" checked={preferences.digest_enabled} onChange={(event) => updatePreference("digest_enabled", event.target.checked)} /></label>
        </div>
        <div className="am-channel-panel"><div><span className="am-channel-dot available" /><strong>In-app notifications</strong><small>Available · delivered to your NetShield notification feed</small></div><div><span className="am-channel-dot available" /><strong>Alert sound</strong><small>{preferences.sound_enabled ? "Enabled for this account" : "Disabled for this account"}</small></div><div><span className={`am-channel-dot ${preferences.email_enabled ? "configured" : "unavailable"}`} /><strong>Email</strong><small>{preferences.email_enabled ? "Preference enabled · SMTP configuration required" : "Disabled for this account"}</small></div><div><span className="am-channel-dot unavailable" /><strong>SMS / Browser push</strong><small>Not connected · no messages are sent through these channels</small></div></div>
        <div className="am-severity-guide"><h4>Severity delivery policy</h4><div><span className="am-severity sev-critical">CRITICAL</span><p>Immediate in-app notification and urgent sound. Email when SMTP is configured.</p></div><div><span className="am-severity sev-high">HIGH</span><p>In-app notification and medium-priority sound. Email when SMTP is configured.</p></div><div><span className="am-severity sev-medium">MEDIUM</span><p>In-app notification and subtle sound. Digest scheduler is not configured.</p></div></div>
      </div>}

      {tab === "create" && !isViewer && <form className="am-create-form" onSubmit={createAlert}>
        <div className="am-section-intro"><div><span className="am-section-eyebrow">DEMO / MANUAL INGESTION</span><h3>Create a test alert</h3><p>Use a controlled test event to demonstrate severity classification and incident creation.</p></div></div>
        <label>Alert title<input value={demo.title} onChange={(event) => setDemo({ ...demo, title: event.target.value })} required /></label>
        <label>Description<textarea value={demo.description} onChange={(event) => setDemo({ ...demo, description: event.target.value })} required /></label>
        <div className="am-form-row"><label>Category<input value={demo.category} onChange={(event) => setDemo({ ...demo, category: event.target.value })} /></label><label>Risk score (0–100)<input type="number" min="0" max="100" value={demo.risk_score} onChange={(event) => setDemo({ ...demo, risk_score: event.target.value })} /></label></div>
        <div className="am-score-preview"><span>Predicted severity</span><strong className={Number(demo.risk_score) >= 75 ? "critical" : Number(demo.risk_score) >= 50 ? "high" : "medium"}>{Number(demo.risk_score) >= 75 ? "CRITICAL" : Number(demo.risk_score) >= 50 ? "HIGH" : "MEDIUM"}</strong><small>0–49 Medium · 50–74 High · 75–100 Critical</small></div>
        <div className="am-form-row"><label>Source IP<input value={demo.source_ip} onChange={(event) => setDemo({ ...demo, source_ip: event.target.value })} /></label><label>Destination IP<input value={demo.destination_ip} onChange={(event) => setDemo({ ...demo, destination_ip: event.target.value })} /></label></div>
        <label>Evidence (one item per line)<textarea value={demo.evidence.join("\n")} onChange={(event) => setDemo({ ...demo, evidence: event.target.value.split("\n").filter(Boolean) })} /></label>
        <button disabled={busy}>Create alert &amp; incident</button>
      </form>}

      <div className="am-sla"><strong>Response priority guidance</strong><span><b>Critical (75–100):</b> immediate triage · 15-minute operational target</span><span><b>High (50–74):</b> prompt investigation · 1-hour operational target</span><span><b>Medium (0–49):</b> monitor and review · 1-business-day operational target</span><small>Targets are operational guidance; an external SLA countdown is not enforced in this version.</small></div>
    </section>
  );
}
