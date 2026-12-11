import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, Bell, Check, ChevronRight, Clock3, Mail, MessageSquare, RefreshCw, ShieldAlert } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import api, { getApiError } from "../services/api";
import "./AlertManagementPage.css";
import "./AlertManagementDemo.css";

const date = (value) => value ? new Date(value).toLocaleString() : "—";

export default function AlertManagementPage() {
  const { user } = useAuth();
  const roles = user?.roles || [];
  const canManage = roles.includes("Administrator") || roles.includes("Team Lead / Supervisor");
  const [alerts, setAlerts] = useState([]);
  const [summary, setSummary] = useState(null);
  const [preferences, setPreferences] = useState(null);
  const [selected, setSelected] = useState(null);
  const [filter, setFilter] = useState("ACTIVE");
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [demoSending, setDemoSending] = useState(false);
  const [demoMessage, setDemoMessage] = useState("");
  const [activeTab, setActiveTab] = useState("alerts");

  const load = useCallback(async () => {
    try {
      const [list, counts, prefs] = await Promise.all([
        api.get("/alerts", { params: { limit: 250 } }),
        api.get("/alerts/summary"),
        api.get("/alerts/preferences"),
      ]);
      setAlerts(list.data);
      setSummary(counts.data);
      setPreferences({ ...prefs.data, alert_channel: "EMAIL" });
      setSelected((current) => {
        const refreshed = current && list.data.find((item) => item.id === current.id);
        return refreshed ? { ...refreshed, notes: current.notes } : current || list.data[0] || null;
      });
      setError("");
    } catch (err) { setError(getApiError(err)); }
  }, []);

  useEffect(() => { load(); const timer = window.setInterval(load, 30000); return () => window.clearInterval(timer); }, [load]);

  const visibleAlerts = useMemo(() => filter === "ACTIVE" ? alerts.filter((item) => item.status !== "COMPLETED") : alerts.filter((item) => item.status === filter), [alerts, filter]);

  const openAlert = async (alert) => {
    setSelected(alert);
    try { const response = await api.get(`/alerts/${alert.id}`); setSelected(response.data); }
    catch (err) { setError(getApiError(err)); }
  };

  const changeStatus = async (status) => {
    if (!selected) return;
    setBusy(true);
    try { const response = await api.patch(`/alerts/${selected.id}/status`, { status }); setSelected(response.data); await load(); }
    catch (err) { setError(getApiError(err)); }
    finally { setBusy(false); }
  };

  const addNote = async (event) => {
    event.preventDefault();
    if (!selected || !note.trim()) return;
    setBusy(true);
    try { const response = await api.post(`/alerts/${selected.id}/notes`, { note }); setSelected(response.data); setNote(""); await load(); }
    catch (err) { setError(getApiError(err)); }
    finally { setBusy(false); }
  };

  const savePreferences = async (event) => {
    event.preventDefault();
    setBusy(true); setSaved(false);
    try { const response = await api.put("/alerts/preferences", { ...preferences, alert_channel: "EMAIL" }); setPreferences({ ...response.data, alert_channel: "EMAIL" }); setSaved(true); }
    catch (err) { setError(getApiError(err)); }
    finally { setBusy(false); }
  };

  const sendDemoEmail = async () => {
    setDemoSending(true); setDemoMessage("");
    try {
      const response = await api.post("/alerts/demo-email");
      setDemoMessage(response.data.message);
      await load();
      const detail = await api.get(`/alerts/${response.data.alert_id}`);
      setSelected(detail.data);
    } catch (err) { setError(getApiError(err)); }
    finally { setDemoSending(false); }
  };

  return <main className="alert-page">
    <header className="alert-heading">
      <div><p className="alert-eyebrow">SECURITY OPERATIONS / MODULE 5</p><h1>Alert Management</h1><p>Live model driven alerts, incident response and offline notification preferences.</p></div>
      <button className="alert-refresh" onClick={load}><RefreshCw size={16} /> Refresh</button>
    </header>
    {error && <div className="alert-error">{error}</div>}

    <nav className="module5-tabs" aria-label="Alert Management sections">
      {[
        ["alerts", "Real-time Alerts"],
        ["priority", "Alert Prioritization"],
        ["incidents", "Incident Management"],
        ["notifications", "Security Notifications"],
      ].map(([id, label]) => <button key={id} className={activeTab === id ? "active" : ""} onClick={() => setActiveTab(id)}>{label}</button>)}
    </nav>

    {activeTab === "alerts" && <>
    <section className="alert-stats">
      <article><span><Bell size={17} /></span><small>ALL INCIDENTS</small><strong>{summary?.total ?? "—"}</strong></article>
      <article className="high"><span><ShieldAlert size={17} /></span><small>HIGH PRIORITY ACTIVE</small><strong>{summary?.active_by_priority?.HIGH ?? "—"}</strong></article>
      <article className="medium"><span><Activity size={17} /></span><small>IN PROGRESS</small><strong>{summary?.in_progress ?? "—"}</strong></article>
      <article className="done"><span><Check size={17} /></span><small>COMPLETED</small><strong>{summary?.completed ?? "—"}</strong></article>
    </section>

    <section className="alert-section">
      <div className="alert-section-heading"><div><h2>Latest threat alerts</h2><p>Live incidents come from Module 4. Use the labelled demo to present the email flow.</p></div><div className="realtime-actions"><span className="live-delivery"><Clock3 size={14} /> Refreshes automatically</span>{roles.includes("Administrator") && <button className="demo-email-button" onClick={sendDemoEmail} disabled={demoSending}>{demoSending ? "Sending…" : "Send one demo email"}</button>}</div></div>
      {demoMessage && <div className="demo-email-result">{demoMessage} The sample incident is clearly labelled DEMO and is not live traffic.</div>}
      <div className="realtime-alert-list">
        {alerts.length ? alerts.slice(0, 12).map((item) => <button key={item.id} onClick={() => { setActiveTab("incidents"); openAlert(item); }}>
          <span className={`alert-priority ${item.priority.toLowerCase()}`}>{item.priority}</span><span className="realtime-copy"><strong>{item.title}</strong><small>{item.source_ip || "Unknown"} → {item.destination_ip || "Unknown"} · {date(item.last_seen)}</small></span><b>{item.risk_score}<small>/100</small></b><ChevronRight size={16} />
        </button>) : <div className="alert-empty"><Bell size={24} /><strong>No predicted threat alerts yet</strong><span>Train the Module 4 model and capture live traffic. An alert is saved when a scored flow has a risk score above zero.</span></div>}
      </div>
    </section>
    </>}

    {activeTab === "priority" && <>
      <section className="alert-stats">
        <article><span><Activity size={17} /></span><small>LOW · 1–39</small><strong>{summary?.active_by_priority?.LOW ?? "—"}</strong></article>
        <article className="medium"><span><Activity size={17} /></span><small>MEDIUM · 40–69</small><strong>{summary?.active_by_priority?.MEDIUM ?? "—"}</strong></article>
        <article className="high"><span><ShieldAlert size={17} /></span><small>HIGH · 70–100</small><strong>{summary?.active_by_priority?.HIGH ?? "—"}</strong></article>
        <article className="done"><span><Check size={17} /></span><small>CRITICAL REVIEW · 95+</small><strong>{alerts.filter((item) => item.status !== "COMPLETED" && item.risk_score >= 95).length}</strong></article>
      </section>
      <section className="alert-section priority-explainer"><h2>How alert priority is calculated</h2><p><code>Risk score = round(attack probability × 100)</code>. The score comes from the trained Module 4 model. Priority is assigned from the score; a high score is a review signal, not proof of an intrusion.</p><div className="priority-bands"><article><span className="alert-priority low">LOW</span><strong>1–39</strong><small>Monitor and review if the pattern repeats.</small></article><article><span className="alert-priority medium">MEDIUM</span><strong>40–69</strong><small>Review the flow and associated activity.</small></article><article><span className="alert-priority high">HIGH</span><strong>70–100</strong><small>Prioritize investigation.</small></article></div>{alerts.some((item) => item.risk_score >= 95) && <div className="alert-warning">For scores of 95/100 or above, check account passwords and access-point security.</div>}</section>
      <section className="alert-section"><div className="alert-section-heading"><div><h2>Alerts ranked by risk</h2><p>Highest risk scores appear first.</p></div></div><div className="realtime-alert-list">{alerts.length ? alerts.slice(0, 20).map((item) => <button key={item.id} onClick={() => { setActiveTab("incidents"); openAlert(item); }}><span className={`alert-priority ${item.priority.toLowerCase()}`}>{item.priority}</span><span className="realtime-copy"><strong>{item.title}</strong><small>{item.source_ip || "Unknown"} → {item.destination_ip || "Unknown"}</small></span><b>{item.risk_score}<small>/100</small></b><ChevronRight size={16} /></button>) : <div className="alert-empty"><ShieldAlert size={24} /><strong>No scored alerts to prioritize</strong></div>}</div></section>
    </>}

    {activeTab === "incidents" && <section className="alert-section">
      <div className="alert-section-heading"><div><h2>Incident queue</h2><p>Risk scores come directly from the Module 4 prediction model.</p></div>
        <select value={filter} onChange={(event) => setFilter(event.target.value)} aria-label="Filter incidents"><option value="ACTIVE">Active incidents</option><option value="OPEN">Open</option><option value="IN_PROGRESS">In progress</option><option value="COMPLETED">Completed</option></select>
      </div>
      <div className="alert-workspace">
        <div className="alert-list">
          {visibleAlerts.length ? visibleAlerts.map((item) => <button key={item.id} className={`alert-row ${selected?.id === item.id ? "selected" : ""}`} onClick={() => openAlert(item)}>
            <span className={`alert-priority ${item.priority.toLowerCase()}`}>{item.priority}</span><span className="alert-row-copy"><strong>{item.title}</strong><small>{item.source_ip || "Unknown"} → {item.destination_ip || "Unknown"}</small><small>{date(item.last_seen)}</small></span><b>{item.risk_score}<small>/100</small></b><ChevronRight size={16} />
          </button>) : <div className="alert-empty"><ShieldAlert size={25} /><strong>No incidents in this view</strong><span>New alerts appear when the trained prediction model scores captured network flows.</span></div>}
        </div>
        {selected ? <article className="alert-detail">
          <div className="detail-top"><span className={`alert-priority ${selected.priority.toLowerCase()}`}>{selected.priority} PRIORITY</span><span className={`incident-status ${selected.status.toLowerCase()}`}>{selected.status.replace("_", " ")}</span></div>
          <h3>{selected.title}</h3><p className="detail-reason">{selected.reason}</p>
          <div className="detail-score"><strong>{selected.risk_score}<small>/100</small></strong><span>Attack probability score<br /><small>Formula: round(probability × 100)</small></span></div>
          <div className="detail-grid"><div><small>SOURCE IP</small><strong>{selected.source_ip || "—"}{selected.source_port ? `:${selected.source_port}` : ""}</strong></div><div><small>DESTINATION IP</small><strong>{selected.destination_ip || "—"}{selected.destination_port ? `:${selected.destination_port}` : ""}</strong></div><div><small>PROTOCOL</small><strong>{selected.protocol || "—"}</strong></div><div><small>PACKETS / BYTES</small><strong>{selected.packet_count} / {selected.total_bytes}</strong></div><div><small>FIRST SEEN</small><strong>{date(selected.first_seen)}</strong></div><div><small>LAST SEEN · OCCURRENCES</small><strong>{date(selected.last_seen)} · {selected.occurrence_count}</strong></div></div>
          {selected.risk_score >= 95 && <div className="alert-warning">High risk (95/100+): check account passwords and access point security immediately.</div>}
          <div className="delivery-status"><strong>Notification delivery</strong>{(selected.delivery || []).length ? selected.delivery.map((item, index) => <span key={index}>{item.channel === "EMAIL" ? <Mail size={14} /> : <MessageSquare size={14} />}{item.channel} · {item.status} ({item.count})</span>) : <span>Queued when notification preferences are enabled.</span>}</div>
          {canManage && <div className="incident-actions"><label>Update incident status<select disabled={busy} value={selected.status} onChange={(event) => changeStatus(event.target.value)}><option value="OPEN">Open</option><option value="IN_PROGRESS">In progress</option><option value="COMPLETED">Completed</option></select></label></div>}
          <div className="incident-notes"><h4>Incident notes</h4>{selected.notes?.length ? selected.notes.map((item) => <div className="incident-note" key={item.id}><p>{item.note}</p><small>{item.author} · {date(item.created_at)}</small></div>) : <p className="no-notes">No investigation notes added yet.</p>}{canManage && <form onSubmit={addNote}><textarea value={note} onChange={(event) => setNote(event.target.value)} maxLength={2000} placeholder="Record investigation findings…" /><button disabled={busy || !note.trim()}>Add note</button></form>}</div>
        </article> : <div className="alert-detail alert-no-selection"><ShieldAlert size={22} /><span>Select an incident to review its evidence and history.</span></div>}
      </div>
    </section>}

    {activeTab === "notifications" && <section className="alert-section preference-section">
      <div className="alert-section-heading"><div><h2>Security notifications</h2><p>Choose where offline threat alerts should reach you.</p></div><span className="live-delivery"><Clock3 size={14} /> Background model monitoring</span></div>
      {preferences && <form className="preference-form" onSubmit={savePreferences}>
        <label className="preference-toggle"><input type="checkbox" checked={preferences.alerts_enabled} onChange={(event) => setPreferences({ ...preferences, alerts_enabled: event.target.checked })} /><span><strong>Enable email alerts</strong><small>Only HIGH priority threats are emailed; lower priorities stay in the app.</small></span></label>
        <label>Email destination<input value={preferences.email} readOnly /><small>Managed through your account profile.</small></label>
        <div className="provider-status"><span className={preferences.providers.email_configured ? "configured" : "unconfigured"}><Mail size={15} /> Email {preferences.providers.email_configured ? "configured" : "needs SMTP setup"}</span></div>
        <div className="email-policy-note">New high-priority threats found during one scan are combined into one email for each opted-in user.</div>
        <div className="preference-submit"><button disabled={busy}>Save notification settings</button>{saved && <span>Saved</span>}</div>
      </form>}
      <p className="alert-footnote">Delivery requires SMTP credentials in the backend environment. Alert records store incident evidence and delivery state, never provider secrets or a copy of your destination address.</p>
    </section>}
  </main>;
}
