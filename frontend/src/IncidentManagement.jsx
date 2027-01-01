import { readApiResponse } from "./apiResponse";
import React, { useEffect, useState, useCallback } from "react";
import "./IncidentManagement.css";

const API_URL =
    import.meta.env.VITE_API_URL || "http://localhost:8000";

const STATUSES = [
    "OPEN",
    "INVESTIGATING",
    "CONTAINED",
    "RESOLVED",
    "CLOSED"
];

const SEVERITIES = [
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL"
];

const NEXT_STATUS = {
    OPEN: "INVESTIGATING",
    INVESTIGATING: "CONTAINED",
    CONTAINED: "RESOLVED",
    RESOLVED: "CLOSED"
};

const EMPTY_FORM = {
    title: "",
    description: "",
    severity: "MEDIUM",
    assigned_to: "",
    alert_ids: ""
};

async function apiRequest(path, options = {}) {

    const response = await fetch(`${API_URL}${path}`, {
        ...options,
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
            ...options.headers
        }
    });

    const data = await readApiResponse(response);

    if (!response.ok) {
        throw new Error(
            typeof data.detail === "string"
                ? data.detail
                : JSON.stringify(data.detail || data)
        );
    }

    return data;
}

function formatDate(value) {
    return value
        ? new Date(value).toLocaleString()
        : "—";
}

export default function IncidentManagement({ user }) {

    const isSupervisor = [
        "SOC_TEAM",
        "ADMINISTRATOR"
    ].includes(user?.role);

    const [summary, setSummary] = useState({});
    const [incidents, setIncidents] = useState([]);
    const [investigators, setInvestigators] = useState([]);

    const [statusFilter, setStatusFilter] = useState("");
    const [severityFilter, setSeverityFilter] = useState("");

  const [risk, setRisk] = useState("");
  const [priority, setPriority] = useState("");
    const [page, setPage] = useState(1);
    const [totalPages, setTotalPages] = useState(1);

    const [loading, setLoading] = useState(true);
    const [busy, setBusy] = useState(false);

    const [error, setError] = useState("");
    const [success, setSuccess] = useState("");

    const [showCreate, setShowCreate] = useState(false);
    const [form, setForm] = useState({ ...EMPTY_FORM });

    const [selected, setSelected] = useState(null);
    const [history, setHistory] = useState([]);
    const [linkedAlerts, setLinkedAlerts] = useState([]);

    const [notes, setNotes] = useState("");
    const [assignee, setAssignee] = useState("");
    const [alertId, setAlertId] = useState("");

    const canInvestigate =
        isSupervisor ||
        (
            user?.role === "SECURITY_ANALYST" &&
            selected?.assigned_to === user?.id
        );

    const isClosed = selected?.status === "CLOSED";

    const isFinal = [
        "RESOLVED",
        "CLOSED"
    ].includes(selected?.status);

    const nextStatus = NEXT_STATUS[selected?.status];

    const canChangeStatus =
        canInvestigate &&
        nextStatus &&
        (
            isSupervisor ||
            !["RESOLVED", "CLOSED"].includes(nextStatus)
        );

    const loadData = useCallback(async () => {

        setLoading(true);

        try {

            const params = new URLSearchParams({
                page: String(page),
                page_size: "10"
            });

      if (risk) params.set("risk_level", risk);
      if (priority) params.set("priority", priority);
            if (statusFilter) {
                params.set("status", statusFilter);
            }

            if (severityFilter) {
                params.set("severity", severityFilter);
            }

            const [summaryData, incidentData] =
                await Promise.all([
                    apiRequest("/incidents/summary"),
                    apiRequest(`/incidents?${params}`)
                ]);

            setSummary(summaryData);
            setIncidents(incidentData.records || []);
            setTotalPages(incidentData.total_pages || 1);

            if (isSupervisor) {
                const people = await apiRequest(
                    "/incidents/investigators"
                );

                setInvestigators(people);
            }

        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }

    }, [page, statusFilter, severityFilter, isSupervisor, risk, priority]);

    useEffect(() => {
        loadData();
        const timer=setInterval(()=>{if(!busy && !selected && !showCreate) loadData()},10000);
        return ()=>clearInterval(timer);
    }, [loadData, busy, selected, showCreate]);

    async function openIncident(id) {

        setError("");

        try {

            const [details, audit, alerts] =
                await Promise.all([
                    apiRequest(`/incidents/${id}`),
                    apiRequest(`/incidents/${id}/history`),
                    apiRequest(`/incidents/${id}/alerts`)
                ]);

            setSelected(details);
            setHistory(audit);
            setLinkedAlerts(alerts);

            setAssignee(
                details.assigned_to
                    ? String(details.assigned_to)
                    : ""
            );

            setNotes("");
            setAlertId("");

        } catch (err) {
            setError(err.message);
        }
    }

    async function createIncident(event) {

        event.preventDefault();

        setBusy(true);
        setError("");
        setSuccess("");

        try {

            const ids = form.alert_ids
                .split(",")
                .map(value => value.trim())
                .filter(Boolean)
                .map(Number);

            if (ids.some(id =>
                !Number.isInteger(id) || id <= 0
            )) {
                throw new Error(
                    "Enter valid positive alert IDs."
                );
            }

            const created = await apiRequest("/incidents", {
                method: "POST",
                body: JSON.stringify({
                    title: form.title,
                    description: form.description,
                    severity: form.severity,
                    assigned_to: form.assigned_to
                        ? Number(form.assigned_to)
                        : null,
                    alert_ids: ids
                })
            });

            setShowCreate(false);
            setForm({ ...EMPTY_FORM });

            setSuccess("Incident created successfully.");

            setPage(1);
            await loadData();
            await openIncident(created.id);

        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    }

    async function performAction(path, method, body, message) {

        setBusy(true);
        setError("");
        setSuccess("");

        try {

            await apiRequest(path, {
                method,
                body: JSON.stringify(body)
            });

            setSuccess(message);

            await openIncident(selected.id);
            await loadData();

        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    }

    function updateStatus() {

        if (!canChangeStatus) return;

        if (
            ["CONTAINED", "RESOLVED"].includes(nextStatus) &&
            !notes.trim()
        ) {
            setError(
                "Enter containment or resolution notes first."
            );
            return;
        }

        if (!window.confirm(
            `Change incident status to ${nextStatus}?`
        )) return;

        performAction(
            `/incidents/${selected.id}/status`,
            "PATCH",
            {
                status: nextStatus,
                notes: notes.trim() || null
            },
            "Incident status updated successfully."
        );
    }

    function investigatorName(id) {

        if (!id) return "Unassigned";

        const person = investigators.find(
            item => item.id === id
        );

        return person?.full_name || `User #${id}`;
    }

    return (

        <div className="im-page">

            <div className="im-header">

                <div>
                    <h1>Incident Management</h1>
                    <p>
                        Investigate, manage and resolve security incidents.
                    </p>
                </div>

                <div className="im-actions">

                    <button onClick={loadData}>
                        Refresh
                    </button>

                    {isSupervisor && (
                        <button
                            className="im-primary"
                            onClick={() => setShowCreate(true)}
                        >
                            + Create Incident
                        </button>
                    )}

                </div>

            </div>

            <div className="im-access">
                Access Level: {user?.role?.replaceAll("_", " ")}
                {user?.role === "ENTERPRISE" && " — Read Only"}
                {user?.role === "SECURITY_ANALYST" &&
                    " — Assigned Incidents Only"}
            </div>

            {error && (
                <div className="im-error">{error}</div>
            )}

            {success && (
                <div className="im-success">{success}</div>
            )}

            <div className="im-cards">

                <div className="im-card">
                    <span>Total Incidents</span>
                    <strong>
                        {summary.total_incidents || 0}
                    </strong>
                </div>

                {STATUSES.map(status => (

                    <div className="im-card" key={status}>

                        <span>{status}</span>

                        <strong>
                            {summary.status_distribution?.[status] || 0}
                        </strong>

                    </div>

                ))}

            </div>

            <div className="im-panel">

                <div className="im-toolbar">

                    <h2>Security Incidents</h2>

<select aria-label="Risk level" style={{background:'#0f172a',color:'white',padding:10}} value={risk} onChange={e=>{setRisk(e.target.value);setPage(1)}}><option value="">All risk levels</option>{['LOW','MEDIUM','HIGH','CRITICAL'].map(v=><option key={v}>{v}</option>)}</select>
<select aria-label="Priority" style={{background:'#0f172a',color:'white',padding:10}} value={priority} onChange={e=>{setPriority(e.target.value);setPage(1)}}><option value="">All priorities</option>{['P1','P2','P3','P4'].map(v=><option key={v}>{v}</option>)}</select>
                    <select
                        value={statusFilter}
                        onChange={e => {
                            setStatusFilter(e.target.value);
                            setPage(1);
                        }}
                    >
                        <option value="">All Statuses</option>

                        {STATUSES.map(status => (
                            <option key={status}>
                                {status}
                            </option>
                        ))}

                    </select>

                    <select
                        value={severityFilter}
                        onChange={e => {
                            setSeverityFilter(e.target.value);
                            setPage(1);
                        }}
                    >
                        <option value="">All Severities</option>

                        {SEVERITIES.map(severity => (
                            <option key={severity}>
                                {severity}
                            </option>
                        ))}

                    </select>

                </div>

                <div className="im-table-wrapper">

                    <table className="im-table">

                        <thead>
                            <tr>
                                <th>Incident ID</th>
                                <th>Title</th>
                                <th>Severity</th><th>Risk / Priority</th>
                                <th>Status</th>
                                <th>Assigned To</th>
                                <th>Created At</th>
                                <th>Action</th>
                            </tr>
                        </thead>

                        <tbody>

                            {incidents.map(incident => (

                                <tr key={incident.id}>

                                    <td>INC-{incident.id}</td>

                                    <td>{incident.title}</td>

                                    <td>
                                        <span className={
                                            `im-badge im-${incident.severity.toLowerCase()}`
                                        }>
                                            {incident.severity}
                                        </span>
                                    </td>

                                    <td><span className={`im-badge im-${(incident.risk_level || "").toLowerCase()}`}>{incident.risk_score ?? "—"} / {incident.risk_level || "UNASSESSED"} / {incident.priority || "—"}</span></td>
                                    <td>
                                        <span className="im-badge">
                                            {incident.status}
                                        </span>
                                    </td>

                                    <td>
                                        {investigatorName(
                                            incident.assigned_to
                                        )}
                                    </td>

                                    <td>
                                        {formatDate(incident.created_at)}
                                    </td>

                                    <td>
                                        <button onClick={() =>
                                            openIncident(incident.id)
                                        }>
                                            View Details
                                        </button>
                                    </td>

                                </tr>

                            ))}

                            {!incidents.length && (
                                <tr>
                                    <td colSpan="8">
                                        {loading
                                            ? "Loading incidents..."
                                            : "No incidents found."}
                                    </td>
                                </tr>
                            )}

                        </tbody>

                    </table>

                </div>

                <div className="im-pagination">

                    <button
                        disabled={page <= 1 || loading}
                        onClick={() => setPage(page - 1)}
                    >
                        Previous
                    </button>

                    <span>Page {page} of {totalPages}</span>

                    <button
                        disabled={page >= totalPages || loading}
                        onClick={() => setPage(page + 1)}
                    >
                        Next
                    </button>

                </div>

            </div>

            {showCreate && (

                <div className="im-overlay">

                    <div className="im-modal">

                        <div className="im-header">
                            <h2>Create Security Incident</h2>

                            <button
                                disabled={busy}
                                onClick={() => setShowCreate(false)}
                            >
                                Close
                            </button>
                        </div>

                        {error && (
                            <div className="im-error">{error}</div>
                        )}

                        <form
                            className="im-form"
                            onSubmit={createIncident}
                        >

                            <label>Incident Title</label>

                            <input
                                required
                                minLength={3}
                                maxLength={200}
                                value={form.title}
                                onChange={e => setForm({
                                    ...form,
                                    title: e.target.value
                                })}
                            />

                            <label>Description</label>

                            <textarea
                                required
                                minLength={5}
                                maxLength={5000}
                                value={form.description}
                                onChange={e => setForm({
                                    ...form,
                                    description: e.target.value
                                })}
                            />

                            <label>Severity</label>

                            <select
                                value={form.severity}
                                onChange={e => setForm({
                                    ...form,
                                    severity: e.target.value
                                })}
                            >

                                {SEVERITIES.map(severity => (
                                    <option key={severity}>
                                        {severity}
                                    </option>
                                ))}

                            </select>

                            <label>Assign Investigator</label>

                            <select
                                value={form.assigned_to}
                                onChange={e => setForm({
                                    ...form,
                                    assigned_to: e.target.value
                                })}
                            >

                                <option value="">Unassigned</option>

                                {investigators.map(person => (
                                    <option
                                        key={person.id}
                                        value={person.id}
                                    >
                                        {person.full_name} — {person.role}
                                    </option>
                                ))}

                            </select>

                            <label>Linked Alert IDs (Optional)</label>

                            <input
                                placeholder="Example: 1, 2, 3"
                                value={form.alert_ids}
                                onChange={e => setForm({
                                    ...form,
                                    alert_ids: e.target.value
                                })}
                            />

                            <button
                                className="im-primary"
                                disabled={busy}
                                type="submit"
                            >
                                {busy ? "Creating..." : "Create Incident"}
                            </button>

                        </form>

                    </div>

                </div>

            )}

            {selected && !showCreate && (

                <div className="im-overlay">

                    <div className="im-modal im-wide">

                        <div className="im-header">

                            <h2>Incident INC-{selected.id}</h2>

                            <button
                                disabled={busy}
                                onClick={() => setSelected(null)}
                            >
                                Close
                            </button>

                        </div>

                        {error && (
                            <div className="im-error">{error}</div>
                        )}

                        {success && (
                            <div className="im-success">{success}</div>
                        )}

                        <h2>{selected.title}</h2>

                        <p>{selected.description}</p>

                        <div className="im-detail-grid"><div><span>Calculated risk</span><strong>{selected.risk_score ?? '—'} / {selected.risk_level || 'UNASSESSED'}</strong></div><div><span>Security priority</span><strong>{selected.priority || '—'}</strong></div><div><span>Response due</span><strong>{formatDate(selected.response_due_at)}</strong></div><div><span>Escalation</span><strong>{selected.escalation_reason || 'None recorded'}</strong></div>

                            <div>
                                <span>Severity</span>
                                <strong>{selected.severity}</strong>
                            </div>

                            <div>
                                <span>Status</span>
                                <strong>{selected.status}</strong>
                            </div>

                            <div>
                                <span>Investigator</span>
                                <strong>
                                    {investigatorName(selected.assigned_to)}
                                </strong>
                            </div>

                            <div>
                                <span>Created</span>
                                <strong>
                                    {formatDate(selected.created_at)}
                                </strong>
                            </div>

                            <div>
                                <span>Contained</span>
                                <strong>
                                    {formatDate(selected.contained_at)}
                                </strong>
                            </div>

                            <div>
                                <span>Resolved</span>
                                <strong>
                                    {formatDate(selected.resolved_at)}
                                </strong>
                            </div>

                        </div>

                        {selected.resolution_notes && (
                            <div className="im-section">
                                <h3>Resolution Notes</h3>
                                <p>{selected.resolution_notes}</p>
                            </div>
                        )}

                        {isSupervisor && !isFinal && (

                            <div className="im-section">

                                <h3>Assign Investigator</h3>

                                <div className="im-actions">

                                    <select
                                        value={assignee}
                                        onChange={e =>
                                            setAssignee(e.target.value)
                                        }
                                    >

                                        <option value="">
                                            Select Investigator
                                        </option>

                                        {investigators.map(person => (
                                            <option
                                                key={person.id}
                                                value={person.id}
                                            >
                                                {person.full_name}
                                            </option>
                                        ))}

                                    </select>

                                    <button
                                        disabled={busy || !assignee}
                                        onClick={() => performAction(
                                            `/incidents/${selected.id}/assignment`,
                                            "PATCH",
                                            {
                                                assigned_to: Number(assignee)
                                            },
                                            "Investigator assigned."
                                        )}
                                    >
                                        Assign
                                    </button>

                                </div>

                            </div>

                        )}

                        {canInvestigate && !isClosed && (

                            <div className="im-section">

                                <h3>Investigation Notes</h3>

                                <textarea
                                    placeholder="Enter investigation findings..."
                                    maxLength={2000}
                                    value={notes}
                                    onChange={e => setNotes(e.target.value)}
                                />

                                <div className="im-actions">

                                    <button
                                        disabled={busy || !notes.trim()}
                                        onClick={() => performAction(
                                            `/incidents/${selected.id}/notes`,
                                            "POST",
                                            { notes },
                                            "Investigation note added."
                                        )}
                                    >
                                        Add Note
                                    </button>

                                    {canChangeStatus && (
                                        <button
                                            className="im-primary"
                                            disabled={busy}
                                            onClick={updateStatus}
                                        >
                                            Move to {nextStatus}
                                        </button>
                                    )}

                                </div>

                            </div>

                        )}

                        <div className="im-section">

                            <h3>Linked Security Alerts</h3>

                            {linkedAlerts.length === 0 && (
                                <p>No linked alerts.</p>
                            )}

                            {linkedAlerts.map(alert => (

                                <div
                                    className="im-history-item"
                                    key={alert.id}
                                >
                                    Alert #{alert.alert_id}
                                    {" — "}
                                    Linked {formatDate(alert.linked_at)}
                                </div>

                            ))}

                            {isSupervisor && !isFinal && (

                                <div className="im-actions">

                                    <input
                                        type="number"
                                        min="1"
                                        placeholder="Alert ID"
                                        value={alertId}
                                        onChange={e =>
                                            setAlertId(e.target.value)
                                        }
                                    />

                                    <button
                                        disabled={
                                            busy ||
                                            !Number.isInteger(Number(alertId)) ||
                                            Number(alertId) <= 0
                                        }
                                        onClick={() => performAction(
                                            `/incidents/${selected.id}/alerts`,
                                            "POST",
                                            { alert_id: Number(alertId) },
                                            "Alert linked successfully."
                                        )}
                                    >
                                        Link Alert
                                    </button>

                                </div>

                            )}

                        </div>

                        <div className="im-section">

                            <h3>Incident Audit History</h3>

                            {history.map(item => (

                                <div
                                    className="im-history-item"
                                    key={item.id}
                                >

                                    <strong>{item.action}</strong>

                                    <small>
                                        {formatDate(item.created_at)}
                                        {" · User #"}
                                        {item.performed_by}
                                    </small>

                                    {item.new_status && (
                                        <p>
                                            {item.previous_status || "—"}
                                            {" → "}
                                            {item.new_status}
                                        </p>
                                    )}

                                    {item.new_value && (
                                        <p>
                                            Value: {item.new_value}
                                        </p>
                                    )}

                                    {item.notes && <p>{item.notes}</p>}

                                </div>

                            ))}

                        </div>

                    </div>

                </div>

            )}

        </div>
    );
}