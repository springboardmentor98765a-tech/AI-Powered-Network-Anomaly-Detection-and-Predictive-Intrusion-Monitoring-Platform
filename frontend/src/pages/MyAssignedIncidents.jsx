import { useCallback, useEffect, useState } from "react";
import api from "../api/api";

const STATUS_OPTIONS = ["Open", "Investigating", "Resolved", "Closed"];

export default function MyAssignedIncidents() {
  const [incidents, setIncidents] = useState([]);
  const [drafts, setDrafts] = useState({});
  const [activities, setActivities] = useState({});
  const [expandedActivity, setExpandedActivity] = useState(null);
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await api.get("/alerts/incidents/my-assigned");
      const rows = Array.isArray(response.data) ? response.data : [];
      setIncidents(rows);
      setDrafts((previous) => {
        const next = { ...previous };
        rows.forEach((incident) => {
          if (!next[incident.id]) {
            next[incident.id] = {
              status: incident.status || "Open",
              investigation_notes: incident.investigation_notes || "",
              resolution_notes: incident.resolution_notes || "",
            };
          }
        });
        return next;
      });
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          "Could not load your assigned incidents. Please try again."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const updateDraft = (incidentId, field, value) => {
    setDrafts((previous) => ({
      ...previous,
      [incidentId]: {
        ...previous[incidentId],
        [field]: value,
      },
    }));
  };

  const saveIncident = async (incident) => {
    const draft = drafts[incident.id];
    if (!draft) return;

    setSavingId(incident.id);
    setError("");
    setMessage("");
    try {
      const response = await api.patch(
        `/alerts/incidents/${incident.id}`,
        {
          status: draft.status,
          investigation_notes: draft.investigation_notes,
          resolution_notes: draft.resolution_notes,
        }
      );
      setMessage(response.data?.message || "Incident updated successfully.");
      await loadIncidents();
      if (expandedActivity === incident.id) {
        await loadActivity(incident.id);
      }
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          "Could not update this incident. Please try again."
      );
    } finally {
      setSavingId(null);
    }
  };

  const loadActivity = async (incidentId) => {
    try {
      const response = await api.get(
        `/alerts/incidents/${incidentId}/activity`
      );
      setActivities((previous) => ({
        ...previous,
        [incidentId]: Array.isArray(response.data) ? response.data : [],
      }));
    } catch (err) {
      setError(
        err.response?.data?.detail || "Could not load incident activity."
      );
    }
  };

  const toggleActivity = async (incidentId) => {
    if (expandedActivity === incidentId) {
      setExpandedActivity(null);
      return;
    }
    setExpandedActivity(incidentId);
    await loadActivity(incidentId);
  };

  const severityColor = (severity) => {
    if (severity === "Critical") return "#F87171";
    if (severity === "High") return "#FB923C";
    if (severity === "Medium") return "#FACC15";
    return "#4ADE80";
  };

  const inputStyle = {
    width: "100%",
    boxSizing: "border-box",
    padding: "10px 12px",
    borderRadius: 7,
    border: "1px solid #29466F",
    background: "#081A36",
    color: "#EAF2FF",
    fontSize: 14,
  };

  if (loading) {
    return <div style={styles.page}><p style={styles.muted}>Loading your assigned incidents...</p></div>;
  }

  return (
    <div style={styles.page}>
      <div style={styles.headingRow}>
        <div>
          <h1 style={styles.heading}>My Assigned Incidents</h1>
          <p style={styles.muted}>
            Investigate and update the incidents assigned to your account.
          </p>
        </div>
        <button style={styles.secondaryButton} onClick={loadIncidents}>
          Refresh
        </button>
      </div>

      {error && <div style={styles.error}>{error}</div>}
      {message && <div style={styles.success}>{message}</div>}

      <div style={styles.summary}>
        <strong>{incidents.length}</strong>
        <span> incident{incidents.length === 1 ? "" : "s"} assigned to you</span>
      </div>

      {incidents.length === 0 ? (
        <div style={styles.empty}>
          <h3>No assigned incidents</h3>
          <p>Incidents assigned to you by an Administrator will appear here.</p>
        </div>
      ) : (
        <div style={styles.list}>
          {incidents.map((incident) => {
            const draft = drafts[incident.id] || {};
            return (
              <section key={incident.id} style={styles.card}>
                <div style={styles.cardHeader}>
                  <div>
                    <div style={styles.eyebrow}>INCIDENT #{incident.id}</div>
                    <h2 style={styles.title}>{incident.title}</h2>
                    <div style={styles.meta}>
                      Alert #{incident.alert_id} · Created{" "}
                      {incident.created_at
                        ? new Date(incident.created_at).toLocaleString()
                        : "—"}
                    </div>
                  </div>
                  <div style={styles.badges}>
                    <span
                      style={{
                        ...styles.badge,
                        color: severityColor(incident.severity),
                        borderColor: severityColor(incident.severity),
                      }}
                    >
                      {incident.severity || "Unknown"}
                    </span>
                    <span style={styles.statusBadge}>{incident.status}</span>
                  </div>
                </div>

                {incident.description && (
                  <p style={styles.description}>{incident.description}</p>
                )}

                <div style={styles.slaRow}>
                  <span>SLA: <strong>{incident.sla_status || "Not available"}</strong></span>
                  <span>
                    Response due:{" "}
                    {incident.response_due_at
                      ? new Date(incident.response_due_at).toLocaleString()
                      : "—"}
                  </span>
                  <span>
                    Resolution due:{" "}
                    {incident.resolution_due_at
                      ? new Date(incident.resolution_due_at).toLocaleString()
                      : "—"}
                  </span>
                </div>

                <div style={styles.formGrid}>
                  <label style={styles.label}>
                    Incident status
                    <select
                      style={inputStyle}
                      value={draft.status || incident.status}
                      onChange={(event) =>
                        updateDraft(incident.id, "status", event.target.value)
                      }
                    >
                      {STATUS_OPTIONS.map((status) => (
                        <option key={status} value={status}>{status}</option>
                      ))}
                    </select>
                  </label>

                  <label style={styles.label}>
                    Investigation notes
                    <textarea
                      style={{ ...inputStyle, minHeight: 105, resize: "vertical" }}
                      value={draft.investigation_notes ?? ""}
                      onChange={(event) =>
                        updateDraft(
                          incident.id,
                          "investigation_notes",
                          event.target.value
                        )
                      }
                      placeholder="Record investigation findings..."
                    />
                  </label>

                  <label style={styles.label}>
                    Resolution notes
                    <textarea
                      style={{ ...inputStyle, minHeight: 105, resize: "vertical" }}
                      value={draft.resolution_notes ?? ""}
                      onChange={(event) =>
                        updateDraft(
                          incident.id,
                          "resolution_notes",
                          event.target.value
                        )
                      }
                      placeholder="Describe the resolution and actions taken..."
                    />
                  </label>
                </div>

                <div style={styles.actions}>
                  <button
                    style={styles.primaryButton}
                    disabled={savingId === incident.id}
                    onClick={() => saveIncident(incident)}
                  >
                    {savingId === incident.id ? "Saving..." : "Save Investigation"}
                  </button>
                  <button
                    style={styles.secondaryButton}
                    onClick={() => toggleActivity(incident.id)}
                  >
                    {expandedActivity === incident.id
                      ? "Hide Activity"
                      : "View Activity"}
                  </button>
                </div>

                {expandedActivity === incident.id && (
                  <div style={styles.activityBox}>
                    <h3 style={styles.activityHeading}>Activity Timeline</h3>
                    {(activities[incident.id] || []).length === 0 ? (
                      <p style={styles.muted}>No activity recorded yet.</p>
                    ) : (
                      (activities[incident.id] || []).map((activity) => (
                        <div key={activity.id} style={styles.activityItem}>
                          <strong>{activity.action}</strong>
                          <div style={styles.muted}>
                            {activity.user_name || "System"} ·{" "}
                            {activity.created_at
                              ? new Date(activity.created_at).toLocaleString()
                              : ""}
                          </div>
                          {activity.details && <p>{activity.details}</p>}
                        </div>
                      ))
                    )}
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}

const styles = {
  page: { color: "#EAF2FF", paddingBottom: 30 },
  headingRow: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: 16, marginBottom: 22 },
  heading: { margin: "0 0 7px", fontSize: 27, color: "#FFFFFF" },
  muted: { color: "#9DB2D1", fontSize: 13, lineHeight: 1.5 },
  summary: { background: "#0D2045", border: "1px solid #1B3A68", borderRadius: 9, padding: 15, marginBottom: 18, color: "#AFC4E5" },
  empty: { textAlign: "center", padding: 45, background: "#0D2045", border: "1px solid #1B3A68", borderRadius: 10 },
  list: { display: "grid", gap: 18 },
  card: { background: "#0A1B39", border: "1px solid #1B3A68", borderRadius: 11, padding: 20 },
  cardHeader: { display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 15 },
  eyebrow: { color: "#65A9FF", fontSize: 11, fontWeight: 700, letterSpacing: 1, marginBottom: 7 },
  title: { margin: "0 0 7px", fontSize: 19, color: "#FFFFFF" },
  meta: { color: "#8FA8CB", fontSize: 12 },
  badges: { display: "flex", flexWrap: "wrap", gap: 7 },
  badge: { border: "1px solid", borderRadius: 20, padding: "5px 9px", fontSize: 11, fontWeight: 700 },
  statusBadge: { border: "1px solid #365782", borderRadius: 20, padding: "5px 9px", color: "#B9D4F7", fontSize: 11 },
  description: { color: "#C5D5EA", fontSize: 13, lineHeight: 1.6, marginTop: 16 },
  slaRow: { display: "flex", flexWrap: "wrap", gap: 18, color: "#9DB2D1", fontSize: 12, padding: "13px 0", margin: "8px 0 14px", borderTop: "1px solid #1B3566", borderBottom: "1px solid #1B3566" },
  formGrid: { display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 14 },
  label: { display: "flex", flexDirection: "column", gap: 8, color: "#BBD0EC", fontSize: 13, fontWeight: 600 },
  actions: { display: "flex", flexWrap: "wrap", gap: 10, marginTop: 17 },
  primaryButton: { border: 0, borderRadius: 7, background: "#1677E8", color: "#FFFFFF", padding: "10px 16px", fontWeight: 700, cursor: "pointer" },
  secondaryButton: { border: "1px solid #31527F", borderRadius: 7, background: "#102B50", color: "#D8E8FF", padding: "10px 14px", cursor: "pointer" },
  error: { background: "#401C2A", border: "1px solid #8E3448", color: "#FFB4C0", padding: 12, borderRadius: 7, marginBottom: 14 },
  success: { background: "#12382F", border: "1px solid #26765D", color: "#A8F0D2", padding: 12, borderRadius: 7, marginBottom: 14 },
  activityBox: { borderTop: "1px solid #24416B", marginTop: 18, paddingTop: 15 },
  activityHeading: { fontSize: 15, margin: "0 0 12px", color: "#FFFFFF" },
  activityItem: { borderLeft: "2px solid #287FE0", padding: "2px 0 10px 12px", marginBottom: 9, color: "#D7E6FA", fontSize: 13 },
};

