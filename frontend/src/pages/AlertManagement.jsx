
import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import api from "../api/api";
import "./AlertManagement.css";

const getArray = (data, key) => {
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.[key])) return data[key];
  if (Array.isArray(data?.items)) return data.items;
  return [];
};

function AlertManagement({ initialTab = "alerts" }) {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState(initialTab);
  useEffect(() => setActiveTab(initialTab), [initialTab]);

  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [assignees, setAssignees] = useState([]);
  const [summary, setSummary] = useState({});

  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);

  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const [savingIncident, setSavingIncident] = useState(null);
  const [assigningIncident, setAssigningIncident] = useState(null);

  // INCIDENT COMMENTS
  const [expandedIncidentId, setExpandedIncidentId] = useState(null);
  const [commentsByIncident, setCommentsByIncident] = useState({});
  const [commentDrafts, setCommentDrafts] = useState({});
  const [loadingComments, setLoadingComments] = useState(null);
  const [submittingComment, setSubmittingComment] = useState(null);

  // INCIDENT ACTIVITY TIMELINE
  const [expandedActivityId, setExpandedActivityId] = useState(null);
  const [activitiesByIncident, setActivitiesByIncident] = useState({});
  const [loadingActivity, setLoadingActivity] = useState(null);

  // SLA DASHBOARD
  const [slaFilter, setSlaFilter] = useState("All");

  // REPORT DOWNLOADS
  const [reportIncidentId, setReportIncidentId] = useState("");
  const [downloadingReport, setDownloadingReport] = useState("");

  // ==========================================
  // LOAD ALERTS, INCIDENTS AND SUMMARY
  // ==========================================

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [alertsRes, summaryRes, incidentsRes] = await Promise.all([
        api.get("/alerts/"),
        api.get("/alerts/summary"),
        api.get("/alerts/incidents"),
      ]);

      setAlerts(getArray(alertsRes.data, "alerts"));
      setSummary(summaryRes.data || {});
      setIncidents(getArray(incidentsRes.data, "incidents"));

      try {
        const assigneesRes = await api.get("/alerts/assignees");
        setAssignees(getArray(assigneesRes.data, "users"));
      } catch {
        setAssignees([]);
      }
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          "Unable to load alert management data."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // ==========================================
  // REPORT DOWNLOAD FUNCTIONS
  // ==========================================

  const downloadReport = async (endpoint, filename, reportType) => {
    setDownloadingReport(reportType);
    setMessage("");
    setError("");

    try {
      const response = await api.get(endpoint, {
        responseType: "blob",
      });

      const blob = new Blob([response.data], {
        type: response.headers["content-type"] || "application/octet-stream",
      });

      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");

      link.href = url;
      link.download = filename;

      document.body.appendChild(link);
      link.click();
      link.remove();

      window.setTimeout(() => {
        window.URL.revokeObjectURL(url);
      }, 1000);

      setMessage(`${filename} downloaded successfully.`);
    } catch (err) {
      let errorMessage = "Unable to download the report.";

      if (err.response?.data instanceof Blob) {
        try {
          const errorText = await err.response.data.text();
          const errorData = JSON.parse(errorText);
          errorMessage = errorData.detail || errorMessage;
        } catch {
          // Keep the default error message.
        }
      } else {
        errorMessage =
          err.response?.data?.detail || errorMessage;
      }

      setError(errorMessage);
    } finally {
      setDownloadingReport("");
    }
  };

  const downloadIncidentPdf = () => {
    const incidentId = reportIncidentId.trim();

    if (!incidentId || !/^\d+$/.test(incidentId)) {
      setError("Please enter a valid numeric incident ID.");
      setMessage("");
      return;
    }

    downloadReport(
      `/reports/incidents/${incidentId}/pdf`,
      `incident_${incidentId}_report.pdf`,
      "incident-pdf"
    );
  };

  const downloadAlertsCsv = () => {
    downloadReport(
      "/reports/alerts.csv",
      "security_alerts_report.csv",
      "alerts-csv"
    );
  };

  const downloadIncidentsCsv = () => {
    downloadReport(
      "/reports/incidents.csv",
      "security_incidents_report.csv",
      "incidents-csv"
    );
  };

  // ==========================================
  // GENERATE ALERTS
  // ==========================================

  const generateAlerts = async () => {
    setGenerating(true);
    setMessage("");
    setError("");

    try {
      await api.post("/alerts/generate", null, {
        params: { hours: 1, limit: 10000 },
      });

      setMessage("Alert generation completed successfully.");
      await loadData();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to generate alerts.");
    } finally {
      setGenerating(false);
    }
  };

  // ==========================================
  // CREATE INCIDENT
  // ==========================================

  const createIncident = async (alertId) => {
    setMessage("");
    setError("");

    try {
      await api.post(`/alerts/${alertId}/incident`);
      setMessage("Incident created successfully.");
      await loadData();
    } catch (err) {
      setError(err.response?.data?.detail || "Unable to create incident.");
    }
  };

  // ==========================================
  // UPDATE ALERT STATUS
  // ==========================================

  const updateAlertStatus = async (alertId, status) => {
    setMessage("");
    setError("");

    try {
      await api.patch(`/alerts/${alertId}/status`, null, {
        params: { status },
      });

      setMessage("Alert status updated.");
      await loadData();
    } catch (err) {
      setError(err.response?.data?.detail || "Unable to update alert status.");
    }
  };

  // ==========================================
  // ASSIGN OR REASSIGN INCIDENT
  // ==========================================

  const assignIncident = async (incidentId, assignedTo) => {
    if (!assignedTo) return;

    setAssigningIncident(incidentId);
    setMessage("");
    setError("");

    try {
      await api.post(`/alerts/incidents/${incidentId}/assign`, {
        assigned_to: Number(assignedTo),
      });

      setMessage("Incident assigned successfully.");
      await loadData();

      if (expandedActivityId === incidentId) {
        await loadIncidentActivity(incidentId);
      }
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          "Unable to assign incident. Only administrators can assign incidents."
      );
    } finally {
      setAssigningIncident(null);
    }
  };

  // ==========================================
  // UPDATE INCIDENT
  // ==========================================

  const updateIncident = async (incidentId, updates) => {
    setSavingIncident(incidentId);
    setMessage("");
    setError("");

    try {
      await api.patch(`/alerts/incidents/${incidentId}`, updates);

      setMessage("Incident updated successfully.");
      await loadData();

      if (expandedActivityId === incidentId) {
        await loadIncidentActivity(incidentId);
      }
    } catch (err) {
      setError(err.response?.data?.detail || "Unable to update incident.");
    } finally {
      setSavingIncident(null);
    }
  };

  // ==========================================
  // LOAD INCIDENT COMMENTS
  // ==========================================

  const loadIncidentComments = async (incidentId) => {
    setLoadingComments(incidentId);

    try {
      const response = await api.get(
        `/alerts/incidents/${incidentId}/comments`
      );

      setCommentsByIncident((previous) => ({
        ...previous,
        [incidentId]: getArray(response.data, "comments"),
      }));
    } catch (err) {
      setError(
        err.response?.data?.detail || "Unable to load incident comments."
      );
    } finally {
      setLoadingComments(null);
    }
  };

  // ==========================================
  // OPEN OR CLOSE COMMENTS
  // ==========================================

  const toggleComments = async (incidentId) => {
    setMessage("");
    setError("");

    if (expandedIncidentId === incidentId) {
      setExpandedIncidentId(null);
      return;
    }

    setExpandedIncidentId(incidentId);
    await loadIncidentComments(incidentId);
  };

  // ==========================================
  // ADD INCIDENT COMMENT
  // ==========================================

  const addIncidentComment = async (incidentId) => {
    const comment = (commentDrafts[incidentId] || "").trim();

    if (!comment) {
      setError("Please enter a comment before submitting.");
      return;
    }

    setSubmittingComment(incidentId);
    setMessage("");
    setError("");

    try {
      await api.post(
        `/alerts/incidents/${incidentId}/comments`,
        { comment }
      );

      setCommentDrafts((previous) => ({
        ...previous,
        [incidentId]: "",
      }));

      setMessage("Investigation comment added successfully.");
      await loadIncidentComments(incidentId);

      if (expandedActivityId === incidentId) {
        await loadIncidentActivity(incidentId);
      }
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          "Unable to add investigation comment."
      );
    } finally {
      setSubmittingComment(null);
    }
  };

  // ==========================================
  // LOAD INCIDENT ACTIVITY
  // ==========================================

  const loadIncidentActivity = async (incidentId) => {
    setLoadingActivity(incidentId);

    try {
      const response = await api.get(
        `/alerts/incidents/${incidentId}/activity`
      );

      setActivitiesByIncident((previous) => ({
        ...previous,
        [incidentId]: getArray(response.data, "activities"),
      }));
    } catch (err) {
      setError(
        err.response?.data?.detail || "Unable to load incident activity."
      );
    } finally {
      setLoadingActivity(null);
    }
  };

  // ==========================================
  // OPEN OR CLOSE ACTIVITY TIMELINE
  // ==========================================

  const toggleActivity = async (incidentId) => {
    setMessage("");
    setError("");

    if (expandedActivityId === incidentId) {
      setExpandedActivityId(null);
      return;
    }

    setExpandedActivityId(incidentId);
    await loadIncidentActivity(incidentId);
  };

  // ==========================================
  // SEVERITY AND STATUS STYLES
  // ==========================================

  const getSeverityClass = (severity) => {
    return `severity-badge severity-${String(
      severity || "low"
    ).toLowerCase()}`;
  };

  const getStatusClass = (status) => {
    return `status-badge status-${String(status || "new")
      .toLowerCase()
      .replace(/\s+/g, "-")}`;
  };

  // ==========================================
  // DATE FORMATTING
  // ==========================================

  const formatDate = (date) => {
    if (!date) return "-";

    const parsedDate = new Date(date);
    if (Number.isNaN(parsedDate.getTime())) return "-";

    return parsedDate.toLocaleString();
  };

  // ==========================================
  // SLA DASHBOARD HELPERS
  // ==========================================

  const getSlaCounts = () => ({
    total: incidents.length,
    within: incidents.filter((item) => item.sla_status === "Within SLA").length,
    atRisk: incidents.filter((item) => item.sla_status === "At Risk").length,
    breached: incidents.filter((item) => item.sla_status === "Breached").length,
    completed: incidents.filter((item) => item.sla_status === "Completed").length,
    notConfigured: incidents.filter(
      (item) => item.sla_status === "Not Configured"
    ).length,
  });

  const getSlaClass = (status) => {
    return `sla-badge sla-${String(status || "unknown")
      .toLowerCase()
      .replace(/\s+/g, "-")}`;
  };

  const formatTimeRemaining = (incident) => {
    if (incident.sla_status === "Not Configured") return "Not configured";
    if (incident.sla_status === "Completed") return "Completed";

    const deadline = incident.first_response_at
      ? incident.resolution_due_at
      : incident.response_due_at;

    if (!deadline) return "-";

    const difference = new Date(deadline).getTime() - Date.now();

    if (difference <= 0) {
      const overdueMinutes = Math.ceil(Math.abs(difference) / 60000);

      if (overdueMinutes >= 60) {
        return `Overdue ${Math.floor(overdueMinutes / 60)}h ${
          overdueMinutes % 60
        }m`;
      }

      return `Overdue ${overdueMinutes}m`;
    }

    const totalMinutes = Math.ceil(difference / 60000);

    if (totalMinutes >= 1440) {
      return `${Math.floor(totalMinutes / 1440)}d ${
        Math.floor((totalMinutes % 1440) / 60)
      }h`;
    }

    if (totalMinutes >= 60) {
      return `${Math.floor(totalMinutes / 60)}h ${totalMinutes % 60}m`;
    }

    return `${totalMinutes}m remaining`;
  };

  const slaCounts = getSlaCounts();

  const filteredSlaIncidents = incidents.filter((incident) => {
    if (slaFilter === "All") return true;
    return incident.severity === slaFilter;
  });

  // ==========================================
  // LOADING SCREEN
  // ==========================================

  if (loading) {
    return (
      <div className="alert-management">
        <p>Loading alert management...</p>
      </div>
    );
  }

  // ==========================================
  // MAIN DASHBOARD
  // ==========================================

  return (
    <div className="alert-management">
      <div className="page-header">
        <div>
          <h1>Alert Management</h1>
          <p>Monitor security alerts and manage security incidents.</p>
        </div>

        <button
          className="primary-btn"
          onClick={generateAlerts}
          disabled={generating}
        >
          {generating ? "Generating..." : "Generate Alerts"}
        </button>
      </div>

      {message && <div className="success-message">{message}</div>}
      {error && <div className="error-message">{error}</div>}

      {/* ALERT SUMMARY CARDS */}

      <div className="stats-grid">
        <div className="stat-card">
          <h3>Total Alerts</h3>
          <p>{summary.total_alerts ?? alerts.length}</p>
        </div>

        <div className="stat-card">
          <h3>Critical</h3>
          <p>{summary.critical_alerts ?? 0}</p>
        </div>

        <div className="stat-card">
          <h3>High</h3>
          <p>{summary.high_alerts ?? 0}</p>
        </div>

        <div className="stat-card">
          <h3>Medium</h3>
          <p>{summary.medium_alerts ?? 0}</p>
        </div>

        <div className="stat-card">
          <h3>Low</h3>
          <p>{summary.low_alerts ?? 0}</p>
        </div>
      </div>

      {/* DASHBOARD TABS */}

      <div className="tabs">
        <button
          type="button"
          className={activeTab === "alerts" ? "tab-btn active" : "tab-btn"}
          onClick={() => { setActiveTab("alerts"); navigate("/alert-management/security-alerts"); }}
        >
          Security Alerts
        </button>

        <button
          type="button"
          className={activeTab === "incidents" ? "tab-btn active" : "tab-btn"}
          onClick={() => { setActiveTab("incidents"); navigate("/alert-management/incidents"); }}
        >
          Incident Management
        </button>

        <button
          type="button"
          className={activeTab === "sla" ? "tab-btn active" : "tab-btn"}
          onClick={() => { setActiveTab("sla"); navigate("/alert-management/sla"); }}
        >
          SLA Dashboard
        </button>

        <button
          type="button"
          className={activeTab === "reports" ? "tab-btn active" : "tab-btn"}
          onClick={() => { setActiveTab("reports"); navigate("/alert-management/reports"); }}
        >
          Security Reports
        </button>
      </div>

      {/* SECURITY ALERTS TAB */}

      {activeTab === "alerts" && (
        <section className="table-section">
          <h2>Security Alerts</h2>

          {alerts.length === 0 ? (
            <div className="empty-state">No security alerts found.</div>
          ) : (
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Source IP</th>
                    <th>Destination IP</th>
                    <th>Severity</th>
                    <th>Risk Score</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>

                <tbody>
                  {alerts.map((alert) => (
                    <tr key={alert.id}>
                      <td>{alert.id}</td>
                      <td>{alert.title || "Security Alert"}</td>
                      <td>{alert.source_ip || "-"}</td>
                      <td>{alert.destination_ip || "-"}</td>
                      <td>
                        <span className={getSeverityClass(alert.severity)}>
                          {alert.severity || "Low"}
                        </span>
                      </td>
                      <td>{alert.risk_score ?? "-"}</td>
                      <td>
                        <span className={getStatusClass(alert.status)}>
                          {alert.status || "New"}
                        </span>
                      </td>
                      <td>
                        <div className="action-buttons">
                          <select
                            value={alert.status || "New"}
                            onChange={(e) =>
                              updateAlertStatus(alert.id, e.target.value)
                            }
                          >
                            <option value="New">New</option>
                            <option value="Acknowledged">Acknowledged</option>
                            <option value="Resolved">Resolved</option>
                          </select>

                          <button
                            className="secondary-btn"
                            onClick={() => createIncident(alert.id)}
                          >
                            Create Incident
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* INCIDENT MANAGEMENT TAB */}

      {activeTab === "incidents" && (
        <section className="table-section">
          <h2>Incident Management</h2>

          {incidents.length === 0 ? (
            <div className="empty-state">No incidents found.</div>
          ) : (
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Assigned To</th>
                    <th>Status</th>
                    <th>Investigation Notes</th>
                    <th>Action</th>
                  </tr>
                </thead>

                <tbody>
                  {incidents.map((incident) => (
                    <React.Fragment key={incident.id}>
                      <tr>
                        <td>{incident.id}</td>
                        <td>{incident.title || "-"}</td>

                        <td>
                          <select
                            value={incident.assigned_to ?? ""}
                            disabled={assigningIncident === incident.id}
                            onChange={(e) =>
                              assignIncident(incident.id, e.target.value)
                            }
                          >
                            <option value="" disabled>
                              Select an assignee
                            </option>

                            {assignees.map((person) => (
                              <option key={person.id} value={person.id}>
                                {person.name || person.username}
                              </option>
                            ))}
                          </select>

                          {assigningIncident === incident.id && (
                            <small>Assigning...</small>
                          )}
                        </td>

                        <td>
                          <select
                            value={incident.status || "Open"}
                            onChange={(e) =>
                              updateIncident(incident.id, {
                                status: e.target.value,
                              })
                            }
                          >
                            <option value="Open">Open</option>
                            <option value="Investigating">Investigating</option>
                            <option value="Resolved">Resolved</option>
                            <option value="Closed">Closed</option>
                          </select>
                        </td>

                        <td>
                          <textarea
                            rows="2"
                            defaultValue={incident.investigation_notes || ""}
                            id={`notes-${incident.id}`}
                            placeholder="Enter investigation notes"
                          />
                        </td>

                        <td>
                          <div className="incident-actions">
                            <button
                              className="primary-btn"
                              disabled={savingIncident === incident.id}
                              onClick={() => {
                                const notes = document.getElementById(
                                  `notes-${incident.id}`
                                )?.value;

                                updateIncident(incident.id, {
                                  investigation_notes: notes || "",
                                });
                              }}
                            >
                              {savingIncident === incident.id
                                ? "Saving..."
                                : "Save Notes"}
                            </button>

                            <button
                              className="secondary-btn"
                              onClick={() => toggleComments(incident.id)}
                            >
                              {expandedIncidentId === incident.id
                                ? "Hide Comments"
                                : "View Comments"}
                            </button>

                            <button
                              className="secondary-btn"
                              onClick={() => toggleActivity(incident.id)}
                            >
                              {expandedActivityId === incident.id
                                ? "Hide Activity"
                                : "Activity Timeline"}
                            </button>
                          </div>
                        </td>
                      </tr>

                      {/* INCIDENT COMMENTS */}

                      {expandedIncidentId === incident.id && (
                        <tr>
                          <td colSpan="6">
                            <div className="incident-comments">
                              <h3>
                                Investigation Discussion — Incident #{incident.id}
                              </h3>

                              {loadingComments === incident.id ? (
                                <p>Loading comments...</p>
                              ) : (
                                <div className="comment-list">
                                  {(commentsByIncident[incident.id] || []).length ===
                                  0 ? (
                                    <p className="empty-state">
                                      No comments yet. Start the investigation
                                      discussion.
                                    </p>
                                  ) : (
                                    commentsByIncident[incident.id].map(
                                      (comment) => (
                                        <div
                                          className="comment-card"
                                          key={comment.id}
                                        >
                                          <div className="comment-header">
                                            <strong>
                                              {comment.user_name || "Unknown User"}
                                            </strong>
                                            <span>
                                              {formatDate(comment.created_at)}
                                            </span>
                                          </div>
                                          <p>{comment.comment}</p>
                                        </div>
                                      )
                                    )
                                  )}
                                </div>
                              )}

                              <div className="add-comment">
                                <label>Add Investigation Comment</label>

                                <textarea
                                  rows="3"
                                  maxLength="5000"
                                  placeholder="Write an investigation update..."
                                  value={commentDrafts[incident.id] || ""}
                                  onChange={(e) =>
                                    setCommentDrafts((previous) => ({
                                      ...previous,
                                      [incident.id]: e.target.value,
                                    }))
                                  }
                                />

                                <div className="comment-footer">
                                  <span>
                                    {(commentDrafts[incident.id] || "").length}/5000
                                    characters
                                  </span>

                                  <button
                                    className="save-btn"
                                    disabled={
                                      submittingComment === incident.id ||
                                      !(commentDrafts[incident.id] || "").trim()
                                    }
                                    onClick={() =>
                                      addIncidentComment(incident.id)
                                    }
                                  >
                                    {submittingComment === incident.id
                                      ? "Posting..."
                                      : "Post Comment"}
                                  </button>
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}

                      {/* INCIDENT ACTIVITY TIMELINE */}

                      {expandedActivityId === incident.id && (
                        <tr>
                          <td colSpan="6">
                            <div className="incident-comments">
                              <h3>
                                Activity Timeline — Incident #{incident.id}
                              </h3>

                              {loadingActivity === incident.id ? (
                                <p>Loading activity...</p>
                              ) : (
                                <div className="activity-timeline">
                                  {(activitiesByIncident[incident.id] || [])
                                    .length === 0 ? (
                                    <p className="empty-state">
                                      No activity recorded yet.
                                    </p>
                                  ) : (
                                    activitiesByIncident[incident.id].map(
                                      (activity) => (
                                        <div
                                          className="activity-item"
                                          key={activity.id}
                                        >
                                          <div className="activity-dot" />
                                          <div className="activity-content">
                                            <div className="activity-header">
                                              <strong>{activity.action}</strong>
                                              <span>
                                                {formatDate(activity.created_at)}
                                              </span>
                                            </div>
                                            <p>
                                              {activity.details ||
                                                "No additional details."}
                                            </p>
                                            <small>
                                              By: {activity.user_name || "System"}
                                            </small>
                                          </div>
                                        </div>
                                      )
                                    )
                                  )}
                                </div>
                              )}

                              <button
                                className="secondary-btn"
                                onClick={() =>
                                  loadIncidentActivity(incident.id)
                                }
                              >
                                Refresh Timeline
                              </button>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* SLA DASHBOARD TAB */}

      {activeTab === "sla" && (
        <section className="table-section sla-dashboard">
          <div className="sla-heading">
            <div>
              <h2>Service Level Agreement Dashboard</h2>
              <p>Monitor incident response and resolution deadlines.</p>
            </div>

            <button className="secondary-btn" onClick={loadData}>
              Refresh SLA Data
            </button>
          </div>

          <div className="sla-stats-grid">
            <div className="sla-stat-card">
              <h3>Total Incidents</h3>
              <p>{slaCounts.total}</p>
            </div>

            <div className="sla-stat-card sla-within-card">
              <h3>Within SLA</h3>
              <p>{slaCounts.within}</p>
            </div>

            <div className="sla-stat-card sla-risk-card">
              <h3>At Risk</h3>
              <p>{slaCounts.atRisk}</p>
            </div>

            <div className="sla-stat-card sla-breached-card">
              <h3>Breached</h3>
              <p>{slaCounts.breached}</p>
            </div>

            <div className="sla-stat-card sla-completed-card">
              <h3>Completed</h3>
              <p>{slaCounts.completed}</p>
            </div>
          </div>

          {slaCounts.notConfigured > 0 && (
            <div className="sla-info-message">
              {slaCounts.notConfigured} existing incident(s) do not have SLA
              deadlines configured.
            </div>
          )}

          <div className="sla-filter">
            <label htmlFor="sla-severity-filter">Filter by severity:</label>

            <select
              id="sla-severity-filter"
              value={slaFilter}
              onChange={(e) => setSlaFilter(e.target.value)}
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          {filteredSlaIncidents.length === 0 ? (
            <div className="empty-state">
              No incidents found for this filter.
            </div>
          ) : (
            <div className="table-container">
              <table className="sla-table">
                <thead>
                  <tr>
                    <th>Incident ID</th>
                    <th>Incident Title</th>
                    <th>Severity</th>
                    <th>Incident Status</th>
                    <th>Response Deadline</th>
                    <th>Resolution Deadline</th>
                    <th>Time Remaining</th>
                    <th>SLA Status</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredSlaIncidents.map((incident) => (
                    <tr key={incident.id}>
                      <td>#{incident.id}</td>
                      <td>{incident.title || "-"}</td>
                      <td>
                        <span className={getSeverityClass(incident.severity)}>
                          {incident.severity || "-"}
                        </span>
                      </td>
                      <td>
                        <span className={getStatusClass(incident.status)}>
                          {incident.status}
                        </span>
                      </td>
                      <td>{formatDate(incident.response_due_at)}</td>
                      <td>{formatDate(incident.resolution_due_at)}</td>
                      <td>{formatTimeRemaining(incident)}</td>
                      <td>
                        <span className={getSlaClass(incident.sla_status)}>
                          {incident.sla_status || "Unknown"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* SECURITY REPORTS TAB */}

      {activeTab === "reports" && (
        <section className="table-section">
          <h2>Security Reports</h2>
          <p>
            Download incident PDF reports and export alert and incident
            information as CSV files.
          </p>

          <div className="stats-grid">
            <div className="stat-card">
              <h3>Available Alerts</h3>
              <p>{alerts.length}</p>
            </div>

            <div className="stat-card">
              <h3>Available Incidents</h3>
              <p>{incidents.length}</p>
            </div>
          </div>

          <div className="table-container">
            <div style={{ padding: "20px" }}>
              <h3>Individual Incident PDF</h3>
              <p>
                Enter an incident ID to download its detailed PDF report,
                including investigation information and SLA details.
              </p>

              <div
                style={{
                  display: "flex",
                  gap: "12px",
                  flexWrap: "wrap",
                  alignItems: "center",
                  marginTop: "15px",
                }}
              >
                <input
                  type="number"
                  min="1"
                  placeholder="Enter Incident ID"
                  value={reportIncidentId}
                  onChange={(e) => setReportIncidentId(e.target.value)}
                  style={{
                    padding: "10px",
                    minWidth: "200px",
                    border: "1px solid #ccc",
                    borderRadius: "6px",
                  }}
                />

                <button
                  className="primary-btn"
                  onClick={downloadIncidentPdf}
                  disabled={downloadingReport !== ""}
                >
                  {downloadingReport === "incident-pdf"
                    ? "Downloading..."
                    : "Download Incident PDF"}
                </button>
              </div>
            </div>

            <hr />

            <div style={{ padding: "20px" }}>
              <h3>Export Security Alerts</h3>
              <p>
                Download the security alerts data in CSV format.
              </p>

              <button
                className="secondary-btn"
                onClick={downloadAlertsCsv}
                disabled={downloadingReport !== ""}
                style={{ marginTop: "12px" }}
              >
                {downloadingReport === "alerts-csv"
                  ? "Downloading..."
                  : "Download Alerts CSV"}
              </button>
            </div>

            <hr />

            <div style={{ padding: "20px" }}>
              <h3>Export Security Incidents</h3>
              <p>
                Download incident records with assignment, investigation,
                resolution and SLA information in CSV format.
              </p>

              <button
                className="secondary-btn"
                onClick={downloadIncidentsCsv}
                disabled={downloadingReport !== ""}
                style={{ marginTop: "12px" }}
              >
                {downloadingReport === "incidents-csv"
                  ? "Downloading..."
                  : "Download Incidents CSV"}
              </button>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}

export default AlertManagement;
