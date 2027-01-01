import { readApiResponse } from "./apiResponse";
import React, { useState, useEffect, useCallback } from "react";

const API =
  import.meta.env.VITE_API_URL || "http://localhost:8000";

const NEXT_STATUS = {
  NEW: "ACKNOWLEDGED",
  ACKNOWLEDGED: "INVESTIGATING",
  INVESTIGATING: "RESOLVED"
};

const STATUS_LABELS = {
  NEW: "Acknowledge",
  ACKNOWLEDGED: "Start Investigation",
  INVESTIGATING: "Resolve"
};

const panel = {
  background: "#111827",
  border: "1px solid #263449",
  borderRadius: "12px",
  padding: "20px",
  marginBottom: "20px"
};

const control = {
  background: "#0f172a",
  color: "#ffffff",
  border: "1px solid #334155",
  borderRadius: "6px",
  padding: "10px 14px"
};

const button = {
  ...control,
  background: "#2563eb",
  cursor: "pointer"
};

async function apiRequest(path, method = "GET", body) {
  const response = await fetch(`${API}${path}`, {
    method,
    credentials: "include",
    headers: {
      "Content-Type": "application/json"
    },
    ...(body !== undefined
      ? { body: JSON.stringify(body) }
      : {})
  });

  const data = await readApiResponse(response);

  if (!response.ok) {
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : JSON.stringify(data.detail || "Request failed.")
    );
  }

  return data;
}

export default function ManagedAlerts({ user }) {
  const [summary, setSummary] = useState(null);
  const [records, setRecords] = useState([]);
  const [analysts, setAnalysts] = useState([]);
  const [analystError, setAnalystError] = useState("");
  const [selected, setSelected] = useState(null);
  const [history, setHistory] = useState([]);
  const [events,setEvents]=useState(null);

  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [source, setSource] = useState("");

  const [risk, setRisk] = useState("");
  const [priority, setPriority] = useState("");
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const [assignedTo, setAssignedTo] = useState("");
  const [newSeverity, setNewSeverity] = useState("");
  const [reason, setReason] = useState("");
  const [notes, setNotes] = useState("");

  const isSupervisor = [
    "SOC_TEAM",
    "ADMINISTRATOR"
  ].includes(user?.role);

  const isOperator = [
    "SECURITY_ANALYST",
    "SOC_TEAM",
    "ADMINISTRATOR"
  ].includes(user?.role);

  const canInvestigate =
    isSupervisor ||
    (
      user?.role === "SECURITY_ANALYST" &&
      selected?.assigned_to === user?.id
    );

  const isResolved = selected?.status === "RESOLVED";

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: "10"
      });

      if (risk) params.set("risk_level", risk);
      if (priority) params.set("priority", priority);
      if (status) params.set("status", status);
      if (severity) params.set("severity", severity);
      if (source) params.set("source", source);

      const [summaryData, listData] = await Promise.all([
        apiRequest("/alerts/managed/summary"),
        apiRequest(`/alerts/managed?${params}`)
      ]);

      setSummary(summaryData);
      setRecords(listData.records || []);
      setTotalPages(listData.total_pages || 0);

    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [page, status, severity, source, risk, priority]);

  useEffect(() => {
    loadAlerts();
    const timer=setInterval(()=>{if(!busy && !selected) loadAlerts()},10000);
    return ()=>clearInterval(timer);
  }, [loadAlerts, busy, selected]);

  const loadAnalysts = useCallback(async () => {
    if (!isSupervisor) return;
    setAnalystError("");
    try {
      const users = await apiRequest("/alerts/managed/analysts");
      setAnalysts(users);
    } catch (err) {
      setAnalysts([]);
      setAnalystError(err.message);
    }
  }, [isSupervisor]);

  useEffect(() => { loadAnalysts(); }, [loadAnalysts]);

  async function openAlert(id) {
    setBusy(true);
    setError("");
    setMessage("");

    try {
      const [alert, auditHistory] = await Promise.all([
        apiRequest(`/alerts/managed/${id}`),
        apiRequest(`/alerts/managed/${id}/history`)
      ]);

      setSelected(alert);
      setHistory(auditHistory);
      setEvents(null);
      if(isOperator) { try { setEvents(await apiRequest(`/alerts/managed/${id}/events`)); } catch(err) { setEvents({error:err.message}); } }

      setAssignedTo(alert.assigned_to || "");
      setNewSeverity(alert.severity);
      setNotes("");
      setReason("");

    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function performAction(path, method, body) {
    if (!selected || busy) return;

    const alertId = selected.id;

    setBusy(true);
    setError("");
    setMessage("");

    try {
      await apiRequest(
        `/alerts/managed/${alertId}/${path}`,
        method,
        body
      );

      await openAlert(alertId);
      await loadAlerts();

      setMessage("Alert updated successfully.");

    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function changeStatus() {
    const next = NEXT_STATUS[selected.status];

    if (!next) return;

    if (next === "RESOLVED" && !notes.trim()) {
      setError("Enter resolution notes before resolving.");
      return;
    }

    performAction("status", "PATCH", {
      status: next,
      notes: notes.trim() || null
    });
  }

  const severityColors = {
    LOW: "#22c55e",
    MEDIUM: "#f59e0b",
    HIGH: "#f97316",
    CRITICAL: "#ef4444"
  };

  const statusColors = {
    NEW: "#ef4444",
    ACKNOWLEDGED: "#38bdf8",
    INVESTIGATING: "#f59e0b",
    RESOLVED: "#22c55e"
  };

  const formatDate = value =>
    value ? new Date(value).toLocaleString() : "—";

  return (
    <div style={{ color: "#e2e8f0" }}>

      <h2>Operational Alert Management</h2>

      <p style={{ color: "#94a3b8" }}>
        Manage, investigate and resolve security alerts.
      </p>

      {!isOperator && (
        <div style={panel}>
          Enterprise Access — Read Only
        </div>
      )}

      {error && (
        <p style={{ color: "#ef4444" }}>
          {error}
        </p>
      )}

      {message && (
        <p style={{ color: "#22c55e" }}>
          {message}
        </p>
      )}

      {/* SUMMARY CARDS */}

      <div style={{
        display: "grid",
        gridTemplateColumns:
          "repeat(auto-fit, minmax(140px, 1fr))",
        gap: "15px"
      }}>
        {[
          ["Total Alerts", summary?.total_managed_alerts],
          ["New", summary?.status_distribution?.NEW],
          [
            "Acknowledged",
            summary?.status_distribution?.ACKNOWLEDGED
          ],
          [
            "Investigating",
            summary?.status_distribution?.INVESTIGATING
          ],
          ["Resolved", summary?.status_distribution?.RESOLVED]
        ].map(([title, value]) => (
          <div key={title} style={panel}>
            <p style={{ color: "#94a3b8" }}>{title}</p>
            <h2>{value ?? "—"}</h2>
          </div>
        ))}
      </div>

      {/* FILTERS */}

      <div style={panel}>

        <div style={{
          display: "flex",
          gap: "12px",
          flexWrap: "wrap",
          marginBottom: "20px"
        }}>

<select aria-label="Risk level" style={{background:'#0f172a',color:'white',padding:10}} value={risk} onChange={e=>{setRisk(e.target.value);setPage(1)}}><option value="">All risk levels</option>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v=><option key={v}>{v}</option>)}</select>
<select aria-label="Priority" style={{background:'#0f172a',color:'white',padding:10}} value={priority} onChange={e=>{setPriority(e.target.value);setPage(1)}}><option value="">All priorities</option>{['P1','P2','P3','P4'].map(v=><option key={v}>{v}</option>)}</select>
          <select
            style={control}
            value={status}
            onChange={e => {
              setStatus(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Statuses</option>
            {Object.keys(statusColors).map(item => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>

          <select
            style={control}
            value={severity}
            onChange={e => {
              setSeverity(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Severities</option>
            {Object.keys(severityColors).map(item => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>

          <select
            style={control}
            value={source}
            onChange={e => {
              setSource(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Sources</option>
            <option value="HISTORICAL">Historical</option>
          </select>

          <button
            style={button}
            onClick={loadAlerts}
            disabled={loading || busy}
          >
            Refresh
          </button>

        </div>

        {/* ALERT TABLE */}

        {loading ? (
          <p>Loading managed alerts...</p>
        ) : records.length === 0 ? (
          <p>No managed alerts found.</p>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table style={{
              width: "100%",
              borderCollapse: "collapse",
              textAlign: "left"
            }}>

              <thead>
                <tr style={{ color: "#94a3b8" }}>
                  {[
                    "ID",
                    "Attack Type",
                    "Source",
                    "Severity",
                    "Risk / Priority",
                    "Events",
                    "Status",
                    "Assigned To",
                    "Action"
                  ].map(title => (
                    <th key={title} style={{ padding: "12px" }}>
                      {title}
                    </th>
                  ))}
                </tr>
              </thead>

              <tbody>
                {records.map(alert => (
                  <tr key={alert.id} style={{
                    borderBottom: "1px solid #263449"
                  }}>

                    <td style={{ padding: "12px" }}>
                      #{alert.id}
                    </td>

                    <td style={{ padding: "12px" }}>
                      {alert.attack_type}
                    </td>

                    <td style={{ padding: "12px" }}>
                      {alert.source}
                    </td>

                    <td style={{
                      padding: "12px",
                      color: severityColors[alert.severity]
                    }}>
                      {alert.severity}
                    </td>

                    <td style={{padding:12,color:severityColors[alert.risk_level] || '#94a3b8'}}>{alert.risk_score ?? '—'} / {alert.risk_level || 'UNASSESSED'} / {alert.priority || '—'}</td>
                    <td style={{padding:12}}>{alert.occurrence_count ?? 1}</td>
                    <td style={{
                      padding: "12px",
                      color: statusColors[alert.status]
                    }}>
                      {alert.status}
                    </td>

                    <td style={{ padding: "12px" }}>
                      {analysts.find(
                        a => a.id === alert.assigned_to
                      )?.full_name ||
                        alert.assigned_to ||
                        "Unassigned"}
                    </td>

                    <td style={{ padding: "12px" }}>
                      <button
                        style={button}
                        disabled={busy}
                        onClick={() => openAlert(alert.id)}
                      >
                        View Details
                      </button>
                    </td>

                  </tr>
                ))}
              </tbody>

            </table>
          </div>
        )}

        {/* PAGINATION */}

        <div style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginTop: "20px"
        }}>

          <button
            style={control}
            disabled={page <= 1 || loading}
            onClick={() => setPage(p => p - 1)}
          >
            Previous
          </button>

          <span>
            Page {totalPages ? page : 0} of {totalPages}
          </span>

          <button
            style={control}
            disabled={page >= totalPages || loading}
            onClick={() => setPage(p => p + 1)}
          >
            Next
          </button>

        </div>
      </div>

      {/* ALERT DETAILS */}

      {selected && (
        <div style={panel}>

          <div style={{
            display: "flex",
            justifyContent: "space-between"
          }}>
            <h2>Alert #{selected.id}</h2>

            <button
              style={control}
              disabled={busy}
              onClick={() => setSelected(null)}
            >
              Close
            </button>
          </div>

          <p>Attack Type: {selected.attack_type}</p>
          <p>Source: {selected.source}</p>
          <p>Severity: {selected.severity}</p><p>Risk: {selected.risk_score ?? '—'} / {selected.risk_level || 'UNASSESSED'} | Priority: {selected.priority || '—'}</p><p>Response due: {formatDate(selected.response_due_at)} | Occurrences: {selected.occurrence_count ?? 1}</p>
          <h3>Correlated detection events</h3>{events?.error && <p>{events.error}</p>}{events && !events.error && <p>{events.total_events} recorded events (latest 20)</p>}{events?.records?.map(e=><p key={e.event_id}>{formatDate(e.created_at)} — {e.event_type} — {e.risk_score} / {e.priority}</p>)}
          <p>Status: {selected.status}</p>
          <p>Protocol: {selected.protocol || "—"}</p>
          <p>Source IP: {selected.source_ip || "Unavailable"}</p>

          <p>
            Destination IP:
            {" "}{selected.destination_ip || "Unavailable"}
          </p>

          <p>Created: {formatDate(selected.created_at)}</p>
          <p>Assigned To: {selected.assigned_to || "Unassigned"}</p>
          <p>{selected.description}</p>

          {selected.resolution_notes && (
            <p>
              Resolution Notes: {selected.resolution_notes}
            </p>
          )}

          {/* ASSIGNMENT */}

          {isSupervisor && !isResolved && (
            <div style={panel}>
              <h3>Assign Alert</h3>
              {analystError && <p role="alert" style={{color:"#f87171"}}>{analystError}. Check your current login session.</p>}
              {!analystError && analysts.length === 0 && <p>No eligible analysts loaded.</p>}
              <button style={control} onClick={loadAnalysts} type="button">Reload analysts</button>

              <select
                style={control}
                value={assignedTo}
                onChange={e => setAssignedTo(e.target.value)}
              >
                <option value="">Select Analyst</option>

                {analysts.map(analyst => (
                  <option key={analyst.id} value={analyst.id}>
                    {analyst.employee_code || `#${analyst.id}`} — {analyst.full_name} — {analyst.role}
                  </option>
                ))}
              </select>

              <button
                style={{ ...button, marginLeft: "10px" }}
                disabled={busy || !assignedTo}
                onClick={() => performAction(
                  "assignment",
                  "PATCH",
                  { assigned_to: Number(assignedTo) }
                )}
              >
                Assign
              </button>
            </div>
          )}

          {/* SEVERITY UPDATE */}

          {isSupervisor && !isResolved && (
            <div style={panel}>
              <h3>Update Severity</h3>

              <select
                style={control}
                value={newSeverity}
                onChange={e => setNewSeverity(e.target.value)}
              >
                {Object.keys(severityColors).map(item => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>

              <input
                style={{ ...control, margin: "10px" }}
                placeholder="Reason for severity change"
                value={reason}
                maxLength={1000}
                onChange={e => setReason(e.target.value)}
              />

              <button
                style={button}
                disabled={
                  busy ||
                  !reason.trim() ||
                  newSeverity === selected.severity
                }
                onClick={() => performAction(
                  "severity",
                  "PATCH",
                  {
                    severity: newSeverity,
                    reason: reason.trim()
                  }
                )}
              >
                Update Severity
              </button>
            </div>
          )}

          {/* INVESTIGATION NOTES AND STATUS */}

          {isOperator && !isResolved && (
            <div style={panel}>

              <h3>Investigation Actions</h3>

              {canInvestigate && (
                <>
                  <textarea
                    style={{
                      ...control,
                      width: "100%",
                      boxSizing: "border-box",
                      minHeight: "100px",
                      marginBottom: "12px"
                    }}
                    placeholder="Enter investigation or resolution notes"
                    value={notes}
                    maxLength={2000}
                    onChange={e => setNotes(e.target.value)}
                  />

                  <button
                    style={control}
                    disabled={busy || !notes.trim()}
                    onClick={() => performAction(
                      "notes",
                      "POST",
                      { notes: notes.trim() }
                    )}
                  >
                    Add Note
                  </button>
                </>
              )}

              {NEXT_STATUS[selected.status] &&
                (
                  selected.status === "NEW" ||
                  canInvestigate
                ) && (
                  <button
                    style={{ ...button, marginLeft: "10px" }}
                    disabled={busy}
                    onClick={changeStatus}
                  >
                    {STATUS_LABELS[selected.status]}
                  </button>
              )}

            </div>
          )}

          {isResolved && (
            <p style={{ color: "#22c55e" }}>
              This alert is resolved. Its lifecycle is complete.
            </p>
          )}

          {/* AUDIT HISTORY */}

          <div style={panel}>

            <h3>Alert History</h3>

            {history.length === 0 && (
              <p>No history available.</p>
            )}

            {history.map(item => (
              <div key={item.id} style={{
                padding: "12px",
                borderBottom: "1px solid #334155"
              }}>

                <strong style={{ color: "#38bdf8" }}>
                  {item.action}
                </strong>

                <p>{formatDate(item.created_at)}</p>

                {item.new_status && (
                  <p>
                    {item.previous_status || "—"}
                    {" → "}
                    {item.new_status}
                  </p>
                )}

                {item.new_value && (
                  <p>
                    {item.previous_value || "—"}
                    {" → "}
                    {item.new_value}
                  </p>
                )}

                {item.notes && <p>{item.notes}</p>}

                <small>
                  Performed by User #{item.performed_by ?? "System"}
                </small>

              </div>
            ))}

          </div>
        </div>
      )}

    </div>
  );
}