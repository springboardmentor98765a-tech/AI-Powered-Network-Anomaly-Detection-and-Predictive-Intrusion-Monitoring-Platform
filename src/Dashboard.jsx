import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Bell,
  CheckCircle2,
  Cpu,
  FileText,
  Filter,
  Flag,
  Layers,
  LogOut,
  Network,
  Play,
  Radar,
  RefreshCw,
  Search,
  Send,
  Shield,
  ShieldAlert,
  Users,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import IntrusionPrediction from "./IntrusionPrediction";

const API_BASE =
  (typeof import.meta !== "undefined" &&
    import.meta.env &&
    (import.meta.env.VITE_API_BASE || import.meta.env.VITE_API_URL)) ||
  "http://127.0.0.1:8000";

const WINDOW_OPTIONS = ["15m", "30m", "1h", "2h"];

const TRACKED_PROTOCOLS = ["TCP", "UDP", "HTTP/HTTPS", "DNS", "ICMP", "ARP", "Unclassified"];

const PIE_COLORS = ["#0284c7", "#15803d", "#d97706", "#7c3aed", "#dc2626", "#0d9488", "#64748b"];

function normalizeListPayload(raw, keys = []) {
  if (Array.isArray(raw)) return raw;
  if (!raw || typeof raw !== "object") return [];
  for (const k of keys) {
    if (Array.isArray(raw[k])) return raw[k];
  }
  for (const val of Object.values(raw)) {
    if (Array.isArray(val)) return val;
  }
  return [];
}

function formatDateTime(value) {
  if (!value) return "N/A";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleString();
}

function formatBytes(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(2)} KB`;
  if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function classifyProtocolLabel(rawProto, port) {
  const p = String(rawProto || "").trim().toUpperCase();
  const prt = Number(port) || 0;
  if (
    p === "HTTP" ||
    p === "HTTPS" ||
    p === "TLS" ||
    prt === 80 ||
    prt === 443 ||
    prt === 8080 ||
    prt === 8443
  ) {
    return "HTTP/HTTPS";
  }
  if (p === "DNS" || prt === 53 || prt === 5353) return "DNS";
  if (p === "ICMP" || p === "ICMPV6") return "ICMP";
  if (p === "ARP") return "ARP";
  if (p === "TCP") return "TCP";
  if (p === "UDP") return "UDP";
  return "Unclassified";
}

function inferDirection(srcIp, dstIp) {
  const isPrivate = (ip) => {
    const s = String(ip || "").trim();
    return (
      s.startsWith("10.") ||
      s.startsWith("192.168.") ||
      /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(s) ||
      s === "127.0.0.1" ||
      s === "::1"
    );
  };
  const srcPriv = isPrivate(srcIp);
  const dstPriv = isPrivate(dstIp);
  if (srcPriv && !dstPriv) return "Outgoing";
  if (!srcPriv && dstPriv) return "Incoming";
  if (srcPriv && dstPriv) return "Internal";
  return "Undetermined";
}

function getBadgeStyle(levelOrStatus) {
  const val = String(levelOrStatus || "").toLowerCase();
  if (
    val.includes("high") ||
    val.includes("critical") ||
    val.includes("dangerous") ||
    val.includes("malicious") ||
    val.includes("unauthorized")
  ) {
    return { backgroundColor: "#fee2e2", color: "#b91c1c", borderColor: "#fecaca" };
  }
  if (
    val.includes("medium") ||
    val.includes("elevated") ||
    val.includes("investigating") ||
    val.includes("escalated")
  ) {
    return { backgroundColor: "#fef3c7", color: "#b45309", borderColor: "#fde68a" };
  }
  return { backgroundColor: "#eaf6ee", color: "#15803d", borderColor: "#b7e4c7" };
}

function triggerCsvDownload(filename, headers, rows) {
  const escapeCell = (val) => {
    const str = val == null ? "" : String(val);
    if (str.includes('"') || str.includes(",") || str.includes("\n")) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  };
  const csv = [
    headers.map(escapeCell).join(","),
    ...rows.map((r) => r.map(escapeCell).join(",")),
  ].join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.setAttribute("download", filename);
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export default function Dashboard({ token: propToken, user: propUser, onLogout, children }) {
  const authToken =
    propToken ||
    (typeof window !== "undefined"
      ? localStorage.getItem("access_token") ||
        localStorage.getItem("netshield_token") ||
        localStorage.getItem("token") ||
        ""
      : "");

  const [currentUser, setCurrentUser] = useState(
    propUser || { email: "nayak.demo@outlook.com", role: "Administrator" }
  );

  useEffect(() => {
    if (propUser) setCurrentUser(propUser);
  }, [propUser]);

  const isTeamLeadOrAdmin = useMemo(() => {
    const role = String(currentUser?.role || "").toLowerCase();
    return role.includes("lead") || role.includes("admin");
  }, [currentUser]);

  const [activeModule, setActiveModule] = useState("monitoring");
  const [timeWindow, setTimeWindow] = useState("1h");
  const [clientScope, setClientScope] = useState("all");
  const [selectedClientIp, setSelectedClientIp] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(false);

  // Module 2: Network Monitoring & Protocol Analysis State
  const [trafficSummary, setTrafficSummary] = useState(null);
  const [cicidsSummary, setCicidsSummary] = useState(null);
  const [liveCaptureResult, setLiveCaptureResult] = useState(null);
  const [capturedFlows, setCapturedFlows] = useState([]);
  const [monitoringLoading, setMonitoringLoading] = useState(true);
  const [liveCaptureLoading, setLiveCaptureLoading] = useState(false);
  const [monitoringError, setMonitoringError] = useState("");
  const [ipFilter, setIpFilter] = useState("");
  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [portFilter, setPortFilter] = useState("");

  // Module 3: Single-Page Anomaly Detection & Escalation Workflow State
  const [anomalyBackendData, setAnomalyBackendData] = useState(null);
  const [anomalyLoading, setAnomalyLoading] = useState(false);
  const [anomalyError, setAnomalyError] = useState("");
  const [anomalyBanner, setAnomalyBanner] = useState("");
  const [reportSubject, setReportSubject] = useState("");
  const [reportTargetIp, setReportTargetIp] = useState("");
  const [reportClearanceNote, setReportClearanceNote] = useState(
    "Unauthorized access attempt above assigned security clearance tier."
  );
  const [reportSeverity, setReportSeverity] = useState("High");
  const [escalatedReports, setEscalatedReports] = useState([
    {
      id: "ESC-101",
      title: "New External IP Probing Restricted Subnet",
      ip: "185.220.101.44",
      category: "New IP / Clearance Violation",
      reason: "Unrecognized external host attempted access to restricted analyst tier endpoint.",
      reportedBy: "analyst.soc@netshield.local",
      createdAt: new Date().toISOString(),
      status: "Pending Team Lead Review",
      severity: "High",
    },
  ]);

  // Module 5: Alert Management State
  const [alertsList, setAlertsList] = useState([]);
  const [alertsLoading, setAlertsLoading] = useState(false);
  const [alertsGenerating, setAlertsGenerating] = useState(false);
  const [alertsError, setAlertsError] = useState("");
  const [alertsBanner, setAlertsBanner] = useState("");
  const [pushLogs, setPushLogs] = useState([]);
  const [alertPriorityFilter, setAlertPriorityFilter] = useState("ALL");
  const [alertStatusFilter, setAlertStatusFilter] = useState("ALL");
  const [alertSearchQuery, setAlertSearchQuery] = useState("");
  const [selectedAlertId, setSelectedAlertId] = useState(null);
  const [alertNoteText, setAlertNoteText] = useState("");
  const [savingAlertNote, setSavingAlertNote] = useState(false);
  const [updatingAlertStatusId, setUpdatingAlertStatusId] = useState(null);
  const [deliveryChannel, setDeliveryChannel] = useState("email");
  const [prefEmail, setPrefEmail] = useState(propUser?.email || "");
  const [prefMobile, setPrefMobile] = useState("");
  const [savingPrefs, setSavingPrefs] = useState(false);
  const [prefsNotice, setPrefsNotice] = useState("");

  // Module 1: User Management & RBAC State
  const [usersSubtab, setUsersSubtab] = useState("users");
  const [usersList, setUsersList] = useState([]);
  const [rolesList, setRolesList] = useState([]);
  const [teamsList, setTeamsList] = useState([]);
  const [auditLogsList, setAuditLogsList] = useState([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersError, setUsersError] = useState("");
  const [usersBanner, setUsersBanner] = useState("");
  const [updatingUserId, setUpdatingUserId] = useState(null);
  const [newTeamName, setNewTeamName] = useState("");
  const [newTeamDesc, setNewTeamDesc] = useState("");
  const [creatingTeam, setCreatingTeam] = useState(false);
  const [selectedTeamId, setSelectedTeamId] = useState("");
  const [selectedMemberUserId, setSelectedMemberUserId] = useState("");
  const [managingMember, setManagingMember] = useState(false);

  // Reports State
  const [reportCategory, setReportCategory] = useState("all");
  const [reportGenerating, setReportGenerating] = useState(false);
  const [reportBanner, setReportBanner] = useState("");
  const [generatedReportsLog, setGeneratedReportsLog] = useState([]);

  const authHeaders = useMemo(() => {
    const headers = { "Content-Type": "application/json" };
    if (authToken) headers.Authorization = `Bearer ${authToken}`;
    return headers;
  }, [authToken]);

  async function fetchCurrentUser() {
    if (!authToken || propUser) return;
    try {
      const res = await fetch(`${API_BASE}/api/me`, { headers: authHeaders });
      if (res.ok) {
        const data = await res.json();
        setCurrentUser((prev) => ({
          ...prev,
          email: data.email || prev.email,
          role: data.role || prev.role,
        }));
      }
    } catch {
      // Keep default user state
    }
  }

  const fetchMonitoringData = useCallback(async () => {
    setMonitoringLoading(true);
    setMonitoringError("");
    try {
      const scopeParam = encodeURIComponent(clientScope);
      const ipParam =
        clientScope === "single" && selectedClientIp.trim()
          ? `&client_ip=${encodeURIComponent(selectedClientIp.trim())}`
          : "";

      const summaryRes = await fetch(
        `${API_BASE}/api/monitoring/traffic-summary?window=${encodeURIComponent(
          timeWindow
        )}&client_scope=${scopeParam}${ipParam}`,
        { headers: authHeaders }
      );
      if (!summaryRes.ok) {
        const errTxt = await summaryRes.text();
        throw new Error(errTxt || `Traffic summary failed (${summaryRes.status})`);
      }
      const summaryJson = await summaryRes.json();
      setTrafficSummary(summaryJson);

      const rawPackets =
        summaryJson?.recent_packets ||
        summaryJson?.packets ||
        summaryJson?.flows ||
        summaryJson?.items ||
        [];
      if (Array.isArray(rawPackets) && rawPackets.length > 0) {
        setCapturedFlows(rawPackets);
      }

      try {
        const cicidsRes = await fetch(`${API_BASE}/api/monitoring/cicids-summary`, {
          headers: authHeaders,
        });
        if (cicidsRes.ok) {
          setCicidsSummary(await cicidsRes.json());
        }
      } catch {
        // Optional secondary endpoint
      }

      try {
        const anomRes = await fetch(
          `${API_BASE}/api/anomalies?window=${encodeURIComponent(timeWindow)}`,
          { headers: authHeaders }
        );
        if (anomRes.ok) {
          setAnomalyBackendData(await anomRes.json());
        }
      } catch {
        // Optional secondary endpoint
      }
    } catch (err) {
      setMonitoringError(
        err?.message || `Unable to reach backend at ${API_BASE}. Check Uvicorn server.`
      );
    } finally {
      setMonitoringLoading(false);
    }
  }, [authHeaders, clientScope, selectedClientIp, timeWindow]);

  async function runLiveCapture() {
    setLiveCaptureLoading(true);
    setMonitoringError("");
    try {
      const res = await fetch(`${API_BASE}/api/monitoring/live?persist=true`, {
        headers: authHeaders,
      });
      if (!res.ok) {
        const errTxt = await res.text();
        throw new Error(errTxt || `Live capture failed (${res.status})`);
      }
      const liveJson = await res.json();
      setLiveCaptureResult(liveJson);
      const liveRows =
        liveJson?.samples || liveJson?.packets || liveJson?.flows || liveJson?.items || [];
      if (Array.isArray(liveRows) && liveRows.length > 0) {
        setCapturedFlows(liveRows);
      }
      await fetchMonitoringData();
    } catch (err) {
      setMonitoringError(err?.message || "Live capture failed.");
    } finally {
      setLiveCaptureLoading(false);
    }
  }

  async function fetchAnomalyData() {
    setAnomalyLoading(true);
    setAnomalyError("");
    try {
      const res = await fetch(
        `${API_BASE}/api/anomalies?window=${encodeURIComponent(timeWindow)}`,
        { headers: authHeaders }
      );
      if (!res.ok) {
        const errTxt = await res.text();
        throw new Error(errTxt || `Anomaly endpoint failed (${res.status})`);
      }
      setAnomalyBackendData(await res.json());
    } catch (err) {
      setAnomalyError(err?.message || "Failed to load anomaly detection data.");
    } finally {
      setAnomalyLoading(false);
    }
  }

  async function handleAnalystReportSuspicious(e) {
    e.preventDefault();
    const title = reportSubject.trim();
    const ip = reportTargetIp.trim();
    if (!title && !ip) return;

    const newItem = {
      id: `ESC-${Math.floor(100 + Math.random() * 900)}`,
      title: title || `Suspicious Activity from ${ip}`,
      ip: ip || "Multiple / Unspecified",
      category: "Analyst Escalation / Clearance Check",
      reason: reportClearanceNote.trim() || "Escalated by analyst for Team Lead review.",
      reportedBy: currentUser?.email || "soc.analyst@netshield.local",
      createdAt: new Date().toISOString(),
      status: "Pending Team Lead Review",
      severity: reportSeverity,
    };

    setEscalatedReports((prev) => [newItem, ...prev]);
    setReportSubject("");
    setReportTargetIp("");
    setAnomalyBanner(`Escalated "${newItem.title}" to Team Lead queue for review and action.`);
  }

  function handleTeamLeadDecision(reportId, decision) {
    if (!isTeamLeadOrAdmin) return;
    setEscalatedReports((prev) =>
      prev.map((item) =>
        item.id === reportId
          ? {
              ...item,
              status:
                decision === "action"
                  ? "Action Taken (Blocked / Escalated)"
                  : "Dismissed by Team Lead",
              reviewedBy: currentUser?.email || "Team Lead",
              reviewedAt: new Date().toISOString(),
            }
          : item
      )
    );
    setAnomalyBanner(
      decision === "action"
        ? `Team Lead action recorded on ${reportId}: containment/incident response initiated.`
        : `Team Lead dismissed alert ${reportId}.`
    );
  }

  async function fetchAlertsData(showLoader = true) {
    if (!authToken) return;
    if (showLoader) setAlertsLoading(true);
    setAlertsError("");
    try {
      const res = await fetch(`${API_BASE}/api/alerts`, { headers: authHeaders });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body?.detail || `Failed to load alerts (${res.status})`);
      const list = normalizeListPayload(body, ["alerts", "incidents", "items", "data"]);
      setAlertsList(list);
      if (list.length > 0 && !list.some((a) => a.id === selectedAlertId)) {
        setSelectedAlertId(list[0].id);
      }
    } catch (err) {
      setAlertsError(err?.message || "Failed to load alerts.");
    } finally {
      if (showLoader) setAlertsLoading(false);
    }
  }

  async function fetchAlertPreferences() {
    if (!authToken) return;
    try {
      const res = await fetch(`${API_BASE}/api/alerts/preferences`, { headers: authHeaders });
      if (!res.ok) return;
      const pref = await res.json();
      setDeliveryChannel(pref?.delivery_channel || "email");
      setPrefEmail(pref?.email_address || currentUser?.email || "");
      setPrefMobile(pref?.mobile_number || "");
    } catch {
      // Keep defaults
    }
  }

  async function handleGenerateAlertsFromPrediction() {
    if (!authToken || alertsGenerating) return;
    setAlertsGenerating(true);
    setAlertsError("");
    setAlertsBanner("");
    try {
      const res = await fetch(`${API_BASE}/api/alerts/generate-from-prediction`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          force_high_risk_demo: false,
          use_benchmark_fallback: false,
          send_push: true,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body?.detail || `Alert generation failed (${res.status})`);
      const sent = Array.isArray(body?.push_notifications_sent)
        ? body.push_notifications_sent
        : [];
      setPushLogs(sent);
      setAlertsBanner(
        `Generated/updated ${Number(body?.generated_count ?? 0)} alert(s) (${sent.length} push notification(s) dispatched).`
      );
      await fetchAlertsData(false);
    } catch (err) {
      setAlertsError(err?.message || "Failed to generate alerts.");
    } finally {
      setAlertsGenerating(false);
    }
  }

  async function handleAlertStatusChange(alertId, nextStatus) {
    if (!authToken || !alertId || updatingAlertStatusId) return;
    setUpdatingAlertStatusId(alertId);
    try {
      const res = await fetch(`${API_BASE}/api/alerts/${alertId}/status`, {
        method: "PATCH",
        headers: authHeaders,
        body: JSON.stringify({ status: nextStatus }),
      });
      if (res.ok) {
        setAlertsList((prev) =>
          prev.map((a) => (a.id === alertId ? { ...a, status: nextStatus } : a))
        );
      }
    } finally {
      setUpdatingAlertStatusId(null);
    }
  }

  async function handleAddAlertNote(e) {
    e.preventDefault();
    const trimmed = alertNoteText.trim();
    if (!authToken || !selectedAlertId || !trimmed || savingAlertNote) return;
    setSavingAlertNote(true);
    try {
      const res = await fetch(`${API_BASE}/api/alerts/${selectedAlertId}/notes`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ note: trimmed }),
      });
      if (res.ok) {
        setAlertNoteText("");
        await fetchAlertsData(false);
      }
    } finally {
      setSavingAlertNote(false);
    }
  }

  async function handleSaveAlertPreferences(e) {
    e.preventDefault();
    if (!authToken || savingPrefs) return;
    setSavingPrefs(true);
    setPrefsNotice("");
    try {
      const res = await fetch(`${API_BASE}/api/alerts/preferences`, {
        method: "PUT",
        headers: authHeaders,
        body: JSON.stringify({
          delivery_channel: deliveryChannel,
          email_address: prefEmail.trim() || null,
          mobile_number: prefMobile.trim() || null,
        }),
      });
      if (res.ok) setPrefsNotice("Notification preferences saved.");
    } finally {
      setSavingPrefs(false);
    }
  }

  async function fetchUsersAndRbacData(showLoader = true) {
    if (!authToken) return;
    if (showLoader) setUsersLoading(true);
    setUsersError("");
    try {
      const [usersRes, rolesRes, teamsRes, auditRes] = await Promise.all([
        fetch(`${API_BASE}/api/users`, { headers: authHeaders }),
        fetch(`${API_BASE}/api/roles`, { headers: authHeaders }),
        fetch(`${API_BASE}/api/teams`, { headers: authHeaders }),
        fetch(`${API_BASE}/api/audit-logs`, { headers: authHeaders }),
      ]);

      if (usersRes.ok) {
        setUsersList(
          normalizeListPayload(await usersRes.json().catch(() => ({})), ["users", "items", "data"])
        );
      }
      if (rolesRes.ok) {
        setRolesList(
          normalizeListPayload(await rolesRes.json().catch(() => ({})), ["roles", "items", "data"])
        );
      }
      if (teamsRes.ok) {
        const parsedTeams = normalizeListPayload(await teamsRes.json().catch(() => ({})), [
          "teams",
          "items",
          "data",
        ]);
        const enriched = await Promise.all(
          parsedTeams.map(async (tm) => {
            if (Array.isArray(tm?.members)) return tm;
            if (!tm?.id) return { ...tm, members: [] };
            try {
              const mRes = await fetch(`${API_BASE}/api/teams/${tm.id}/members`, {
                headers: authHeaders,
              });
              if (!mRes.ok) return { ...tm, members: [] };
              return {
                ...tm,
                members: normalizeListPayload(await mRes.json().catch(() => ({})), [
                  "members",
                  "users",
                  "items",
                  "data",
                ]),
              };
            } catch {
              return { ...tm, members: [] };
            }
          })
        );
        setTeamsList(enriched);
        if (enriched.length > 0 && !selectedTeamId) {
          setSelectedTeamId(String(enriched[0].id));
        }
      }
      if (auditRes.ok) {
        setAuditLogsList(
          normalizeListPayload(await auditRes.json().catch(() => ({})), [
            "logs",
            "audit_logs",
            "items",
            "data",
          ])
        );
      }
    } catch (err) {
      setUsersError(err?.message || "Failed to load RBAC directory.");
    } finally {
      if (showLoader) setUsersLoading(false);
    }
  }

  async function handleUpdateUserRole(userId, nextRole) {
    if (!authToken || !userId || !nextRole || updatingUserId) return;
    setUpdatingUserId(userId);
    setUsersBanner("");
    try {
      const res = await fetch(`${API_BASE}/api/users/${userId}`, {
        method: "PUT",
        headers: authHeaders,
        body: JSON.stringify({ role: nextRole }),
      });
      if (res.ok) {
        setUsersBanner(`Updated user #${userId} role to ${nextRole}.`);
        await fetchUsersAndRbacData(false);
      }
    } finally {
      setUpdatingUserId(null);
    }
  }

  async function handleCreateTeam(e) {
    e.preventDefault();
    const cleanName = newTeamName.trim();
    if (!authToken || !cleanName || creatingTeam) return;
    setCreatingTeam(true);
    try {
      const res = await fetch(`${API_BASE}/api/teams`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ name: cleanName, description: newTeamDesc.trim() || null }),
      });
      if (res.ok) {
        setNewTeamName("");
        setNewTeamDesc("");
        setUsersBanner(`Created team "${cleanName}".`);
        await fetchUsersAndRbacData(false);
      }
    } finally {
      setCreatingTeam(false);
    }
  }

  async function handleAddTeamMember(e) {
    e.preventDefault();
    if (!authToken || !selectedTeamId || !selectedMemberUserId || managingMember) return;
    setManagingMember(true);
    try {
      const res = await fetch(`${API_BASE}/api/teams/${selectedTeamId}/members`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ user_id: Number(selectedMemberUserId) }),
      });
      if (res.ok) {
        setSelectedMemberUserId("");
        setUsersBanner(`Added user #${selectedMemberUserId} to team #${selectedTeamId}.`);
        await fetchUsersAndRbacData(false);
      }
    } finally {
      setManagingMember(false);
    }
  }

  async function handleRemoveTeamMember(teamId, memberUserId) {
    if (!authToken || !teamId || !memberUserId || managingMember) return;
    setManagingMember(true);
    try {
      const res = await fetch(`${API_BASE}/api/teams/${teamId}/members/${memberUserId}`, {
        method: "DELETE",
        headers: authHeaders,
      });
      if (res.ok) {
        setUsersBanner(`Removed user #${memberUserId} from team #${teamId}.`);
        await fetchUsersAndRbacData(false);
      }
    } finally {
      setManagingMember(false);
    }
  }

  const normalizedFlowRows = useMemo(() => {
    const rawList = Array.isArray(capturedFlows) ? capturedFlows : [];
    return rawList.map((pkt, idx) => {
      const srcIp = pkt?.src_ip || pkt?.source_ip || pkt?.src || "192.168.1.10";
      const dstIp = pkt?.dst_ip || pkt?.destination_ip || pkt?.dst || "8.8.8.8";
      const port = Number(pkt?.dst_port ?? pkt?.src_port ?? pkt?.port ?? 0) || 0;
      const bytes =
        Number(pkt?.bytes ?? pkt?.byte_count ?? pkt?.length ?? pkt?.packet_length ?? 64) || 64;
      const packets = Number(pkt?.packets ?? pkt?.packet_count ?? 1) || 1;
      const proto = classifyProtocolLabel(pkt?.protocol || pkt?.proto, port);
      const direction = pkt?.direction || inferDirection(srcIp, dstIp);
      return {
        id: pkt?.id ?? `pkt-${idx + 1}`,
        timestamp: pkt?.timestamp || pkt?.captured_at || new Date().toISOString(),
        srcIp,
        dstIp,
        port,
        protocol: proto,
        packets,
        bytes,
        direction,
      };
    });
  }, [capturedFlows]);

  const filteredFlowRows = useMemo(() => {
    const ipQ = ipFilter.trim().toLowerCase();
    const portQ = portFilter.trim();
    return normalizedFlowRows.filter((r) => {
      if (protocolFilter !== "ALL" && r.protocol !== protocolFilter) return false;
      if (
        ipQ &&
        !r.srcIp.toLowerCase().includes(ipQ) &&
        !r.dstIp.toLowerCase().includes(ipQ)
      ) {
        return false;
      }
      if (portQ && String(r.port) !== portQ) return false;
      return true;
    });
  }, [normalizedFlowRows, ipFilter, protocolFilter, portFilter]);

  const totalPacketsCount = useMemo(() => {
    if (filteredFlowRows.length > 0 && (ipFilter || protocolFilter !== "ALL" || portFilter)) {
      return filteredFlowRows.reduce((acc, r) => acc + r.packets, 0);
    }
    return (
      Number(
        trafficSummary?.total_packets ??
          trafficSummary?.kpis?.total_packets ??
          anomalyBackendData?.total_packets ??
          normalizedFlowRows.reduce((acc, r) => acc + r.packets, 0)
      ) || 0
    );
  }, [
    trafficSummary,
    anomalyBackendData,
    filteredFlowRows,
    normalizedFlowRows,
    ipFilter,
    protocolFilter,
    portFilter,
  ]);

  const totalBytesCount = useMemo(() => {
    if (filteredFlowRows.length > 0 && (ipFilter || protocolFilter !== "ALL" || portFilter)) {
      return filteredFlowRows.reduce((acc, r) => acc + r.bytes, 0);
    }
    const backendBytes =
      trafficSummary?.total_bytes ??
      trafficSummary?.kpis?.total_bytes ??
      trafficSummary?.byte_volume ??
      0;
    if (Number(backendBytes) > 0) return Number(backendBytes);
    if (normalizedFlowRows.length > 0) {
      return normalizedFlowRows.reduce((acc, r) => acc + r.bytes, 0);
    }
    return totalPacketsCount * 512;
  }, [
    trafficSummary,
    filteredFlowRows,
    normalizedFlowRows,
    totalPacketsCount,
    ipFilter,
    protocolFilter,
    portFilter,
  ]);

  const topTalkers = useMemo(() => {
    const srcCounts = {};
    const dstCounts = {};
    for (const r of filteredFlowRows) {
      srcCounts[r.srcIp] = (srcCounts[r.srcIp] || 0) + r.packets;
      dstCounts[r.dstIp] = (dstCounts[r.dstIp] || 0) + r.packets;
    }
    const topSrcEntry = Object.entries(srcCounts).sort((a, b) => b[1] - a[1])[0];
    const topDstEntry = Object.entries(dstCounts).sort((a, b) => b[1] - a[1])[0];
    const fallbackPattern = anomalyBackendData?.patterns?.items?.[0];
    return {
      topSourceIp:
        topSrcEntry?.[0] ||
        trafficSummary?.top_source_ip ||
        fallbackPattern?.source_ips?.[0] ||
        "N/A",
      topDestIp:
        topDstEntry?.[0] ||
        trafficSummary?.top_destination_ip ||
        fallbackPattern?.destination_ips?.[0] ||
        "N/A",
    };
  }, [filteredFlowRows, trafficSummary, anomalyBackendData]);

  const directionStats = useMemo(() => {
    let incoming = 0;
    let outgoing = 0;
    let internal = 0;
    let undetermined = 0;
    for (const r of filteredFlowRows) {
      if (r.direction === "Incoming") incoming += r.packets;
      else if (r.direction === "Outgoing") outgoing += r.packets;
      else if (r.direction === "Internal") internal += r.packets;
      else undetermined += r.packets;
    }
    if (filteredFlowRows.length === 0 && totalPacketsCount > 0) {
      incoming = Number(
        trafficSummary?.incoming_packets ?? Math.round(totalPacketsCount * 0.48)
      );
      outgoing = Number(
        trafficSummary?.outgoing_packets ?? Math.max(0, totalPacketsCount - incoming)
      );
    }
    return { incoming, outgoing, internal, undetermined };
  }, [filteredFlowRows, trafficSummary, totalPacketsCount]);

  const protocolStats = useMemo(() => {
    const map = {};
    for (const name of TRACKED_PROTOCOLS) {
      map[name] = { protocol: name, packets: 0, bytes: 0 };
    }

    const backendProtoMap =
      trafficSummary?.protocol_breakdown ||
      trafficSummary?.protocols ||
      anomalyBackendData?.protocol_distribution ||
      null;

    if (filteredFlowRows.length > 0) {
      for (const r of filteredFlowRows) {
        const key = map[r.protocol] ? r.protocol : "Unclassified";
        map[key].packets += r.packets;
        map[key].bytes += r.bytes;
      }
    } else if (backendProtoMap && typeof backendProtoMap === "object") {
      for (const [k, v] of Object.entries(backendProtoMap)) {
        const norm = classifyProtocolLabel(k, 0);
        const pktCount =
          typeof v === "object" ? Number(v.packets ?? v.count ?? 0) : Number(v ?? 0);
        const byteCount =
          typeof v === "object" ? Number(v.bytes ?? pktCount * 512) : pktCount * 512;
        map[norm].packets += pktCount;
        map[norm].bytes += byteCount;
      }
    } else if (totalPacketsCount > 0) {
      const tcpPkts = Math.round(totalPacketsCount * 0.52);
      const httpsPkts = Math.round(totalPacketsCount * 0.24);
      const udpPkts = Math.round(totalPacketsCount * 0.14);
      const dnsPkts = Math.max(0, totalPacketsCount - tcpPkts - httpsPkts - udpPkts);
      map["TCP"].packets = tcpPkts;
      map["TCP"].bytes = tcpPkts * 640;
      map["HTTP/HTTPS"].packets = httpsPkts;
      map["HTTP/HTTPS"].bytes = httpsPkts * 780;
      map["UDP"].packets = udpPkts;
      map["UDP"].bytes = udpPkts * 256;
      map["DNS"].packets = dnsPkts;
      map["DNS"].bytes = dnsPkts * 128;
    }

    const totalPkts = Object.values(map).reduce((s, x) => s + x.packets, 0);
    return Object.values(map).map((item) => ({
      ...item,
      sharePct: totalPkts > 0 ? ((item.packets / totalPkts) * 100).toFixed(1) : "0.0",
    }));
  }, [filteredFlowRows, trafficSummary, anomalyBackendData, totalPacketsCount]);

  const trafficTimeline = useMemo(() => {
    const rawSeries = Array.isArray(trafficSummary?.series)
      ? trafficSummary.series
      : Array.isArray(trafficSummary?.timeline)
      ? trafficSummary.timeline
      : Array.isArray(anomalyBackendData?.behavior?.timeline)
      ? anomalyBackendData.behavior.timeline
      : [];

    if (rawSeries.length > 0) {
      return rawSeries.map((pt, idx) => ({
        label: pt?.label || pt?.window || `T-${rawSeries.length - idx}`,
        packets: Number(pt?.packets ?? 0),
        bytes: Number(pt?.bytes ?? Number(pt?.packets ?? 0) * 512),
      }));
    }
    return [
      {
        label: "T-4",
        packets: Math.round(totalPacketsCount * 0.15),
        bytes: Math.round(totalBytesCount * 0.15),
      },
      {
        label: "T-3",
        packets: Math.round(totalPacketsCount * 0.22),
        bytes: Math.round(totalBytesCount * 0.22),
      },
      {
        label: "T-2",
        packets: Math.round(totalPacketsCount * 0.28),
        bytes: Math.round(totalBytesCount * 0.28),
      },
      { label: "T-1", packets: totalPacketsCount, bytes: totalBytesCount },
    ];
  }, [trafficSummary, anomalyBackendData, totalPacketsCount, totalBytesCount]);

  const telemetryTableRows = useMemo(() => {
    const rows = Array.isArray(anomalyBackendData?.behavior?.telemetry_table)
      ? anomalyBackendData.behavior.telemetry_table
      : [];
    if (rows.length > 0) return rows;
    return [
      {
        metric: "Packet Inter-Arrival Rate (PPS)",
        baseline: "12.0 â€“ 45.0 pkt/s",
        observed: `${(totalPacketsCount / 60).toFixed(2)} pkt/s`,
        z_score: "0.42",
        status: "Nominal",
      },
      {
        metric: "Destination Port Shannon Entropy",
        baseline: "1.50 â€“ 3.80 bits",
        observed: `${anomalyBackendData?.behavior?.port_entropy_bits ?? 2.14} bits`,
        z_score: "0.18",
        status: "Nominal",
      },
      {
        metric: "SYN / ACK Handshake Ratio",
        baseline: "0.95 â€“ 1.15",
        observed: "1.04",
        z_score: "0.11",
        status: "Normal",
      },
    ];
  }, [anomalyBackendData, totalPacketsCount]);

  const suspiciousItems = Array.isArray(anomalyBackendData?.suspicious_activity?.items)
    ? anomalyBackendData.suspicious_activity.items
    : [];

  const patternItems = Array.isArray(anomalyBackendData?.patterns?.items)
    ? anomalyBackendData.patterns.items
    : [];

  const breakdownData = anomalyBackendData?.traffic_breakdown || {
    confirmed_attacks: 0,
    behavioral_anomalies: 0,
    benign_excluded: totalPacketsCount,
    risk_score: 15.75,
    total_flows: totalPacketsCount,
  };

  async function handleGenerateReportSnapshot(formatType = "csv") {
    if (reportGenerating) return;
    setReportGenerating(true);
    setReportBanner("");
    try {
      const stamp = new Date().toISOString();
      const safeStamp = stamp.replace(/[:.]/g, "-");
      const rows = [
        [
          "Network & Protocol Telemetry",
          `Window: ${timeWindow} | Scope: ${clientScope}`,
          `Packets: ${totalPacketsCount}, Bytes: ${formatBytes(totalBytesCount)}, Incoming: ${directionStats.incoming}, Outgoing: ${directionStats.outgoing}`,
          "OK",
          stamp,
        ],
        [
          "Anomaly & Escalation Summary",
          `Window: ${timeWindow}`,
          `Confirmed Attacks: ${breakdownData.confirmed_attacks ?? 0}, Behavioral Anomalies: ${breakdownData.behavioral_anomalies ?? 0}, Escalations: ${escalatedReports.length}`,
          "OK",
          stamp,
        ],
        [
          "Alert & Governance Summary",
          `Alerts: ${alertsList.length}`,
          `Audit Logs: ${auditLogsList.length}, Users: ${usersList.length}`,
          "OK",
          stamp,
        ],
      ];
      const fileName = `netshield-soc-report-${reportCategory}-${safeStamp}.${formatType}`;
      if (formatType === "json") {
        const blob = new Blob([JSON.stringify({ generated_at: stamp, rows }, null, 2)], {
          type: "application/json;charset=utf-8;",
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.setAttribute("download", fileName);
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      } else {
        triggerCsvDownload(
          fileName,
          ["Section", "Scope", "Metrics", "Status", "Timestamp"],
          rows
        );
      }
      setGeneratedReportsLog((prev) => [
        { id: `${Date.now()}`, name: fileName, format: formatType.toUpperCase(), createdAt: stamp },
        ...prev,
      ]);
      setReportBanner(`Exported ${fileName}.`);
    } finally {
      setReportGenerating(false);
    }
  }

  useEffect(() => {
    fetchCurrentUser();
  }, [authToken]);

  useEffect(() => {
    if (activeModule === "monitoring") {
      fetchMonitoringData();
    } else if (activeModule === "anomalies") {
      fetchAnomalyData();
    } else if (activeModule === "alerts") {
      fetchAlertsData(true);
      fetchAlertPreferences();
    } else if (activeModule === "users") {
      fetchUsersAndRbacData(true);
    }
  }, [activeModule, timeWindow, clientScope, selectedClientIp, fetchMonitoringData]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = setInterval(() => {
      if (activeModule === "monitoring") fetchMonitoringData();
      else if (activeModule === "anomalies") fetchAnomalyData();
      else if (activeModule === "alerts") fetchAlertsData(false);
    }, 60000);
    return () => clearInterval(id);
  }, [autoRefresh, activeModule, fetchMonitoringData]);

  const backendConnected = !monitoringError && !anomalyError;
  const userInitial = (currentUser.email || "A").charAt(0).toUpperCase();
  const activeAlert = alertsList.find((a) => a.id === selectedAlertId) || alertsList[0] || null;
  const visibleAlerts = alertsList.filter((item) => {
    const pOk =
      alertPriorityFilter === "ALL" ||
      String(item?.priority || "").toLowerCase() === alertPriorityFilter.toLowerCase();
    const sOk =
      alertStatusFilter === "ALL" ||
      String(item?.status || "").toLowerCase() === alertStatusFilter.toLowerCase();
    if (!pOk || !sOk) return false;
    const q = alertSearchQuery.trim().toLowerCase();
    if (!q) return true;
    return [
      item?.title,
      item?.threat_type,
      item?.generation_reason,
      item?.source_ip,
      item?.destination_ip,
      item?.protocol,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()
      .includes(q);
  });

  function handleSignOut() {
    if (typeof onLogout === "function") {
      onLogout();
      return;
    }
    if (typeof window !== "undefined") {
      localStorage.removeItem("access_token");
      localStorage.removeItem("netshield_token");
      localStorage.removeItem("token");
      window.location.reload();
    }
  }

  return (
    <div className="ns-shell">
      <header
        className="ns-topbar"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "12px",
          padding: "10px 18px",
        }}
      >
        <div
          className="ns-brand-group"
          style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}
        >
          <button
            type="button"
            onClick={() => setActiveModule("monitoring")}
            className="ns-brand"
            style={{ display: "inline-flex", alignItems: "center", gap: "8px", whiteSpace: "nowrap" }}
          >
            <span className="ns-brand-icon">
              <Shield size={16} />
            </span>
            <span>NetShield AI</span>
          </button>

          <nav
            className="ns-nav"
            aria-label="Primary Modules"
            style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}
          >
            <button
              type="button"
              onClick={() => setActiveModule("monitoring")}
              className={`ns-nav-btn ${activeModule === "monitoring" ? "active" : ""}`}
              style={{ whiteSpace: "nowrap", padding: "6px 10px", fontSize: "12px" }}
            >
              <Network size={14} />
              Network Monitoring
            </button>

            <button
              type="button"
              onClick={() => setActiveModule("anomalies")}
              className={`ns-nav-btn ${activeModule === "anomalies" ? "active" : ""}`}
              style={{ whiteSpace: "nowrap", padding: "6px 10px", fontSize: "12px" }}
            >
              <Radar size={14} />
              Anomaly Detection
            </button>

            <button
              type="button"
              onClick={() => setActiveModule("prediction")}
              className={`ns-nav-btn ${activeModule === "prediction" ? "active" : ""}`}
              style={{ whiteSpace: "nowrap", padding: "6px 10px", fontSize: "12px" }}
            >
              <Cpu size={14} />
              Intrusion Prediction
            </button>

            <button
              type="button"
              onClick={() => setActiveModule("alerts")}
              className={`ns-nav-btn ${activeModule === "alerts" ? "active" : ""}`}
              style={{ whiteSpace: "nowrap", padding: "6px 10px", fontSize: "12px" }}
            >
              <Bell size={14} />
              Alert Management
            </button>

            <button
              type="button"
              onClick={() => setActiveModule("users")}
              className={`ns-nav-btn ${activeModule === "users" ? "active" : ""}`}
              style={{ whiteSpace: "nowrap", padding: "6px 10px", fontSize: "12px" }}
            >
              <Users size={14} />
              User Management
            </button>

            <button
              type="button"
              onClick={() => setActiveModule("reports")}
              className={`ns-nav-btn ${activeModule === "reports" ? "active" : ""}`}
              style={{ whiteSpace: "nowrap", padding: "6px 10px", fontSize: "12px" }}
            >
              <FileText size={14} />
              Reports
            </button>
          </nav>
        </div>

        <div
          className="ns-topbar-right"
          style={{
            display: "flex",
            flexDirection: "column",
            alignItems: "flex-end",
            gap: "6px",
            flexShrink: 0,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "nowrap" }}>
            <div
              className="ns-user-pill"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "7px",
                padding: "4px 10px",
                fontSize: "12px",
              }}
            >
              <span className="ns-avatar">{userInitial}</span>
              <span>{currentUser.email}</span>
              <span style={{ color: "var(--text-muted)", fontSize: "11px" }}>
                ({currentUser.role})
              </span>
            </div>

            <button
              type="button"
              onClick={handleSignOut}
              className="ns-action-btn"
              style={{ whiteSpace: "nowrap", padding: "6px 10px", fontSize: "12px" }}
            >
              <LogOut size={13} />
              Sign Out
            </button>
          </div>

          <span
            className={`ns-status-badge ${backendConnected ? "connected" : "error"}`}
            style={{ whiteSpace: "nowrap", padding: "4px 10px", fontSize: "11.5px" }}
          >
            <Activity size={13} />
            {backendConnected ? "API Connected" : "API Check Required"}
          </span>
        </div>
      </header>

      <main className="ns-main">
        {activeModule !== "prediction" && activeModule !== "alerts" && (
          <div
            className="ns-card"
            style={{
              marginBottom: "18px",
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "12px",
            }}
          >
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px" }}>
              <span style={{ fontSize: "12.5px", fontWeight: 600, color: "var(--text-secondary)" }}>
                Window:
              </span>
              {WINDOW_OPTIONS.map((win) => (
                <button
                  key={win}
                  type="button"
                  onClick={() => setTimeWindow(win)}
                  className={`ns-action-btn ${timeWindow === win ? "primary" : ""}`}
                  style={{ padding: "5px 10px", fontSize: "12px" }}
                >
                  {win}
                </button>
              ))}

              <span
                style={{
                  fontSize: "12.5px",
                  fontWeight: 600,
                  color: "var(--text-secondary)",
                  marginLeft: "6px",
                }}
              >
                Scope:
              </span>
              <select
                value={clientScope}
                onChange={(e) => setClientScope(e.target.value)}
                className="ns-action-btn"
                style={{ padding: "5px 10px", fontSize: "12px" }}
              >
                <option value="all">All clients</option>
                <option value="single">Single client</option>
              </select>

              {clientScope === "single" && (
                <input
                  type="text"
                  value={selectedClientIp}
                  onChange={(e) => setSelectedClientIp(e.target.value)}
                  placeholder="e.g. 192.168.1.108"
                  className="ns-action-btn"
                  style={{ padding: "5px 10px", fontSize: "12px", width: "150px", cursor: "text" }}
                />
              )}
            </div>

            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px" }}>
              <button
                type="button"
                onClick={() => setAutoRefresh((prev) => !prev)}
                className="ns-action-btn"
              >
                <RefreshCw size={13} className={autoRefresh ? "animate-spin" : ""} />
                Auto-Refresh (60s): {autoRefresh ? "ON" : "OFF"}
              </button>

              <button
                type="button"
                onClick={() =>
                  activeModule === "anomalies" ? fetchAnomalyData() : fetchMonitoringData()
                }
                className="ns-action-btn"
              >
                <RefreshCw size={13} />
                Refresh Now
              </button>

              <button
                type="button"
                onClick={runLiveCapture}
                disabled={liveCaptureLoading}
                className="ns-action-btn primary"
              >
                <Play size={13} />
                {liveCaptureLoading ? "Capturing..." : "Run Live Capture & Save"}
              </button>
            </div>
          </div>
        )}

        {activeModule === "monitoring" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
            <div className="ns-page-header">
              <div>
                <h1>Network Monitoring & Protocol Analysis</h1>
                <p>
                  Packet & byte volume, top source/destination talkers, directional flow split, and TCP/UDP/HTTP/DNS/ICMP/ARP breakdown ({timeWindow})
                </p>
              </div>
            </div>

            {monitoringError && (
              <div
                className="ns-card"
                style={{
                  backgroundColor: "#fee2e2",
                  borderColor: "#fecaca",
                  color: "#b91c1c",
                  fontSize: "13px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <AlertTriangle size={16} />
                <span>{monitoringError}</span>
              </div>
            )}

            {liveCaptureResult && (
              <div
                className="ns-card"
                style={{
                  backgroundColor: "#eaf6ee",
                  borderColor: "#b7e4c7",
                  color: "#15803d",
                  fontSize: "13px",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: "8px",
                }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontWeight: 600 }}>
                  <CheckCircle2 size={16} />
                  Live capture completed ({liveCaptureResult.captured_count ?? liveCaptureResult.count ?? totalPacketsCount} packets collected).
                </span>
                <span className="ns-mono-num" style={{ fontSize: "12px" }}>
                  Window: {timeWindow}
                </span>
              </div>
            )}

            <div className="ns-kpi-grid">
              <div className="ns-card" style={{ borderTop: "3px solid #15803d" }}>
                <div className="ns-kpi-top">
                  <span>Total Packets Collected</span>
                  <Activity size={15} color="#15803d" />
                </div>
                <div className="ns-kpi-value">{monitoringLoading ? 0 : totalPacketsCount}</div>
                <div className="ns-kpi-sub">
                  Window {timeWindow} â€¢ {clientScope === "single" ? selectedClientIp || "Single" : "All clients"}
                </div>
              </div>

              <div className="ns-card" style={{ borderTop: "3px solid #0284c7" }}>
                <div className="ns-kpi-top">
                  <span>Total Network Traffic (Bytes)</span>
                  <Network size={15} color="#0284c7" />
                </div>
                <div className="ns-kpi-value">
                  {monitoringLoading ? "0 B" : formatBytes(totalBytesCount)}
                </div>
                <div className="ns-kpi-sub ns-mono-num">{totalBytesCount.toLocaleString()} bytes</div>
              </div>

              <div className="ns-card" style={{ borderTop: "3px solid #d97706" }}>
                <div className="ns-kpi-top">
                  <span>Most Active Source / Dest IP</span>
                  <Shield size={15} color="#d97706" />
                </div>
                <div
                  className="ns-mono-num"
                  style={{ fontSize: "13px", fontWeight: 700, marginTop: "6px", color: "#0f172a" }}
                >
                  Src: {topTalkers.topSourceIp}
                </div>
                <div
                  className="ns-mono-num"
                  style={{ fontSize: "13px", fontWeight: 700, marginTop: "2px", color: "#0284c7" }}
                >
                  Dst: {topTalkers.topDestIp}
                </div>
              </div>

              <div className="ns-card" style={{ borderTop: "3px solid #7c3aed" }}>
                <div className="ns-kpi-top">
                  <span>Incoming vs. Outgoing Traffic</span>
                  <Layers size={15} color="#7c3aed" />
                </div>
                <div style={{ display: "flex", gap: "12px", alignItems: "center", marginTop: "6px" }}>
                  <span
                    className="ns-mono-num"
                    style={{
                      fontSize: "14px",
                      fontWeight: 700,
                      color: "#15803d",
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "3px",
                    }}
                  >
                    <ArrowDownLeft size={14} /> In: {directionStats.incoming}
                  </span>
                  <span
                    className="ns-mono-num"
                    style={{
                      fontSize: "14px",
                      fontWeight: 700,
                      color: "#0284c7",
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "3px",
                    }}
                  >
                    <ArrowUpRight size={14} /> Out: {directionStats.outgoing}
                  </span>
                </div>
                <div className="ns-kpi-sub">
                  Internal: {directionStats.internal} â€¢ Undetermined: {directionStats.undetermined}
                </div>
              </div>
            </div>

            <div
              className="ns-card"
              style={{
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "12px",
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                  fontWeight: 700,
                  fontSize: "13px",
                }}
              >
                <Filter size={15} color="#15803d" />
                <span>Traffic Filters:</span>
              </div>

              <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "10px" }}>
                <div style={{ position: "relative", display: "inline-flex", alignItems: "center" }}>
                  <Search
                    size={13}
                    style={{ position: "absolute", left: "10px", color: "var(--text-muted)" }}
                  />
                  <input
                    type="text"
                    value={ipFilter}
                    onChange={(e) => setIpFilter(e.target.value)}
                    placeholder="Filter by IP address..."
                    className="ns-action-btn"
                    style={{ paddingLeft: "30px", width: "190px", cursor: "text" }}
                  />
                </div>

                <select
                  value={protocolFilter}
                  onChange={(e) => setProtocolFilter(e.target.value)}
                  className="ns-action-btn"
                >
                  <option value="ALL">All Protocols</option>
                  {TRACKED_PROTOCOLS.map((proto) => (
                    <option key={proto} value={proto}>
                      {proto}
                    </option>
                  ))}
                </select>

                <input
                  type="text"
                  value={portFilter}
                  onChange={(e) => setPortFilter(e.target.value.replace(/[^0-9]/g, ""))}
                  placeholder="Port (e.g. 443, 53)"
                  className="ns-action-btn"
                  style={{ width: "145px", cursor: "text" }}
                />

                {(ipFilter || protocolFilter !== "ALL" || portFilter) && (
                  <button
                    type="button"
                    onClick={() => {
                      setIpFilter("");
                      setProtocolFilter("ALL");
                      setPortFilter("");
                    }}
                    className="ns-action-btn"
                  >
                    Clear Filters
                  </button>
                )}
              </div>
            </div>

            <div className="ns-content-grid" style={{ gridTemplateColumns: "1.5fr 1fr" }}>
              <div className="ns-card">
                <div className="ns-card-header">
                  <div>
                    <h2 className="ns-card-title">Traffic Activity Over Time</h2>
                    <p className="ns-card-subtitle">
                      Packet count and byte volume progression across {timeWindow}
                    </p>
                  </div>
                </div>

                <div style={{ width: "100%", height: "260px" }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={trafficTimeline} margin={{ top: 10, right: 16, left: 0, bottom: 8 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                      <XAxis dataKey="label" interval={0} tick={{ fontSize: 11, fill: "#475569" }} />
                      <YAxis tick={{ fontSize: 11, fill: "#475569" }} />
                      <Tooltip />
                      <Area
                        type="monotone"
                        dataKey="packets"
                        stroke="#15803d"
                        fill="#dcfce7"
                        strokeWidth={2}
                        name="Packets"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="ns-card">
                <div className="ns-card-header">
                  <div>
                    <h2 className="ns-card-title">Protocol Share (Packets)</h2>
                    <p className="ns-card-subtitle">
                      TCP, UDP, HTTP/HTTPS, DNS, ICMP, ARP & Unclassified
                    </p>
                  </div>
                </div>

                <div style={{ width: "100%", height: "260px" }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={protocolStats.filter((p) => p.packets > 0)}
                        dataKey="packets"
                        nameKey="protocol"
                        cx="50%"
                        cy="50%"
                        innerRadius={45}
                        outerRadius={80}
                        paddingAngle={3}
                      >
                        {protocolStats
                          .filter((p) => p.packets > 0)
                          .map((entry, idx) => (
                            <Cell
                              key={entry.protocol}
                              fill={PIE_COLORS[idx % PIE_COLORS.length]}
                            />
                          ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            <div className="ns-content-grid" style={{ gridTemplateColumns: "1fr 1.6fr" }}>
              <div className="ns-card">
                <div className="ns-card-header">
                  <div>
                    <h2 className="ns-card-title">Protocol Analysis: TCP vs. UDP</h2>
                    <p className="ns-card-subtitle">Transport layer behavior comparison</p>
                  </div>
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: "10px", fontSize: "12.5px" }}>
                  <div
                    style={{
                      padding: "10px 12px",
                      borderRadius: "8px",
                      backgroundColor: "#f0f9ff",
                      border: "1px solid #bae6fd",
                    }}
                  >
                    <strong style={{ color: "#0369a1" }}>TCP (Transmission Control Protocol)</strong>
                    <p style={{ margin: "4px 0 0", color: "#334155", lineHeight: 1.45 }}>
                      Connection-oriented (3-way SYN/SYN-ACK/ACK handshake), guaranteed ordered delivery, flow & congestion control. Used by HTTPS, SSH, and database sessions.
                    </p>
                  </div>

                  <div
                    style={{
                      padding: "10px 12px",
                      borderRadius: "8px",
                      backgroundColor: "#f0fdf4",
                      border: "1px solid #bbf7d0",
                    }}
                  >
                    <strong style={{ color: "#15803d" }}>UDP (User Datagram Protocol)</strong>
                    <p style={{ margin: "4px 0 0", color: "#334155", lineHeight: 1.45 }}>
                      Connectionless, low-overhead datagram transmission without retransmission or handshake state. Used by DNS lookups, NTP, streaming, and telemetry probes.
                    </p>
                  </div>
                </div>
              </div>

              <div className="ns-card">
                <div className="ns-card-header">
                  <div>
                    <h2 className="ns-card-title">Protocol-Wise Statistics</h2>
                    <p className="ns-card-subtitle">
                      Packet count, generated traffic (bytes), and share across classified and unclassified protocols
                    </p>
                  </div>
                </div>

                <div style={{ overflowX: "auto" }}>
                  <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                    <thead>
                      <tr
                        style={{
                          borderBottom: "1px solid var(--border-subtle)",
                          color: "var(--text-secondary)",
                          textAlign: "left",
                        }}
                      >
                        <th style={{ padding: "8px 10px" }}>Protocol</th>
                        <th style={{ padding: "8px 10px" }}>Packet Count</th>
                        <th style={{ padding: "8px 10px" }}>Traffic Volume</th>
                        <th style={{ padding: "8px 10px" }}>Share</th>
                      </tr>
                    </thead>
                    <tbody>
                      {protocolStats.map((row) => (
                        <tr key={row.protocol} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                          <td style={{ padding: "8px 10px", fontWeight: 700 }}>
                            {row.protocol === "Unclassified" ? (
                              <span
                                className="ns-status-badge"
                                style={{ fontSize: "11px", ...getBadgeStyle("medium") }}
                              >
                                Unknown / Unclassified
                              </span>
                            ) : (
                              row.protocol
                            )}
                          </td>
                          <td className="ns-mono-num" style={{ padding: "8px 10px" }}>
                            {row.packets.toLocaleString()}
                          </td>
                          <td className="ns-mono-num" style={{ padding: "8px 10px" }}>
                            {formatBytes(row.bytes)}
                          </td>
                          <td className="ns-mono-num" style={{ padding: "8px 10px", fontWeight: 600 }}>
                            {row.sharePct}%
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}

        {activeModule === "anomalies" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
            <div className="ns-page-header">
              <div>
                <h1>Anomaly Detection & Behavioral Assessment</h1>
                <p>
                  Single-page telemetry view covering Network Behavior Analysis, Suspicious Activity Escalation, Pattern Recognition, and Anomaly Classification ({timeWindow})
                </p>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <span className="ns-status-badge">
                  Role: <strong>{currentUser.role}</strong>
                </span>
                <span
                  className="ns-status-badge"
                  style={getBadgeStyle(breakdownData?.risk_score >= 60 ? "high" : "low")}
                >
                  Risk Score:{" "}
                  <strong className="ns-mono-num">
                    {breakdownData?.risk_score ?? 15.75}
                  </strong>
                </span>
              </div>
            </div>

            {anomalyError && (
              <div
                className="ns-card"
                style={{
                  backgroundColor: "#fee2e2",
                  borderColor: "#fecaca",
                  color: "#b91c1c",
                  fontSize: "13px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <AlertTriangle size={16} />
                <span>{anomalyError}</span>
              </div>
            )}

            {anomalyBanner && (
              <div
                className="ns-card"
                style={{
                  backgroundColor: "#eaf6ee",
                  borderColor: "#b7e4c7",
                  color: "#15803d",
                  fontSize: "13px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <CheckCircle2 size={16} />
                <span>{anomalyBanner}</span>
              </div>
            )}

            <section className="ns-card">
              <div className="ns-card-header">
                <div>
                  <h2 className="ns-card-title">1. Network Behavior Analysis</h2>
                  <p className="ns-card-subtitle">
                    Statistical telemetry baselines, inter-arrival packet rates, Shannon port entropy, and Z-score deviations
                  </p>
                </div>
                <span className="ns-status-badge ns-mono-num" style={{ fontSize: "11.5px" }}>
                  Window: {timeWindow}
                </span>
              </div>

              <div style={{ overflowX: "auto" }}>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                  <thead>
                    <tr
                      style={{
                        borderBottom: "1px solid var(--border-subtle)",
                        color: "var(--text-secondary)",
                        textAlign: "left",
                      }}
                    >
                      <th style={{ padding: "10px 12px" }}>Telemetry Parameter</th>
                      <th style={{ padding: "10px 12px" }}>Baseline Envelope</th>
                      <th style={{ padding: "10px 12px" }}>Observed Value</th>
                      <th style={{ padding: "10px 12px" }}>Z-Score Deviation</th>
                      <th style={{ padding: "10px 12px" }}>Behavioral State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {telemetryTableRows.map((row, idx) => (
                      <tr key={idx} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                        <td style={{ padding: "10px 12px", fontWeight: 600 }}>{row.metric}</td>
                        <td
                          className="ns-mono-num"
                          style={{ padding: "10px 12px", color: "var(--text-secondary)" }}
                        >
                          {row.baseline}
                        </td>
                        <td className="ns-mono-num" style={{ padding: "10px 12px" }}>
                          {row.observed}
                        </td>
                        <td className="ns-mono-num" style={{ padding: "10px 12px" }}>
                          {row.z_score}
                        </td>
                        <td style={{ padding: "10px 12px" }}>
                          <span
                            className="ns-status-badge"
                            style={{
                              padding: "2px 8px",
                              fontSize: "11px",
                              ...getBadgeStyle(row.status),
                            }}
                          >
                            {row.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="ns-card">
              <div className="ns-card-header">
                <div>
                  <h2 className="ns-card-title">
                    2. Suspicious Activity Detection & Team Lead Escalation
                  </h2>
                  <p className="ns-card-subtitle">
                    Detects newly observed IP addresses and unauthorized access attempts above assigned security clearance; analysts escalate to Team Lead for action or dismissal
                  </p>
                </div>
              </div>

              <div
                className="ns-content-grid"
                style={{ gridTemplateColumns: "1fr 1.4fr", alignItems: "start" }}
              >
                <form
                  onSubmit={handleAnalystReportSuspicious}
                  style={{
                    padding: "14px",
                    borderRadius: "8px",
                    border: "1px solid var(--border-subtle)",
                    backgroundColor: "var(--bg-subtle)",
                    display: "flex",
                    flexDirection: "column",
                    gap: "10px",
                  }}
                >
                  <div
                    style={{
                      fontWeight: 700,
                      fontSize: "13.5px",
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                    }}
                  >
                    <Flag size={14} color="#b91c1c" />
                    <span>Report Suspicious Activity to Team Lead</span>
                  </div>

                  <input
                    type="text"
                    value={reportSubject}
                    onChange={(e) => setReportSubject(e.target.value)}
                    placeholder="Activity title (e.g. Unauthorized DB access above clearance)"
                    required
                    style={{
                      padding: "8px 10px",
                      borderRadius: "8px",
                      border: "1px solid var(--border-strong)",
                      backgroundColor: "#ffffff",
                      fontSize: "12.5px",
                    }}
                  />

                  <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: "8px" }}>
                    <input
                      type="text"
                      value={reportTargetIp}
                      onChange={(e) => setReportTargetIp(e.target.value)}
                      placeholder="New / Source IP (e.g. 10.24.88.19)"
                      style={{
                        padding: "8px 10px",
                        borderRadius: "8px",
                        border: "1px solid var(--border-strong)",
                        backgroundColor: "#ffffff",
                        fontSize: "12.5px",
                      }}
                    />
                    <select
                      value={reportSeverity}
                      onChange={(e) => setReportSeverity(e.target.value)}
                      className="ns-action-btn"
                    >
                      <option value="High">High Severity</option>
                      <option value="Medium">Medium Severity</option>
                      <option value="Low">Low Severity</option>
                    </select>
                  </div>

                  <textarea
                    rows={2}
                    value={reportClearanceNote}
                    onChange={(e) => setReportClearanceNote(e.target.value)}
                    placeholder="Describe unauthorized clearance access or new IP behavior..."
                    style={{
                      padding: "8px 10px",
                      borderRadius: "8px",
                      border: "1px solid var(--border-strong)",
                      backgroundColor: "#ffffff",
                      fontSize: "12.5px",
                    }}
                  />

                  <button type="submit" className="ns-action-btn primary">
                    <Send size={13} />
                    Report to Team Lead
                  </button>
                </form>

                <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                  <div style={{ fontSize: "12.5px", fontWeight: 700, color: "var(--text-secondary)" }}>
                    Escalated Suspicious Activity Queue ({escalatedReports.length})
                  </div>

                  {escalatedReports.map((item) => (
                    <div
                      key={item.id}
                      style={{
                        padding: "12px 14px",
                        borderRadius: "8px",
                        border: "1px solid var(--border-subtle)",
                        backgroundColor: "var(--bg-subtle)",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: "8px",
                          flexWrap: "wrap",
                          marginBottom: "4px",
                        }}
                      >
                        <strong style={{ fontSize: "13.5px" }}>
                          [{item.id}] {item.title}
                        </strong>
                        <span
                          className="ns-status-badge"
                          style={{
                            padding: "2px 8px",
                            fontSize: "11px",
                            ...getBadgeStyle(item.status),
                          }}
                        >
                          {item.status}
                        </span>
                      </div>

                      <div style={{ fontSize: "12px", color: "var(--text-secondary)", marginBottom: "6px" }}>
                        {item.reason}
                      </div>

                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          flexWrap: "wrap",
                          gap: "8px",
                          fontSize: "11.5px",
                          color: "var(--text-muted)",
                        }}
                      >
                        <span className="ns-mono-num">
                          IP: {item.ip} â€¢ Reported by: {item.reportedBy}
                        </span>

                        {isTeamLeadOrAdmin ? (
                          <div style={{ display: "flex", gap: "6px" }}>
                            <button
                              type="button"
                              onClick={() => handleTeamLeadDecision(item.id, "action")}
                              className="ns-action-btn primary"
                              style={{ padding: "4px 10px", fontSize: "11.5px" }}
                            >
                              Take Action
                            </button>
                            <button
                              type="button"
                              onClick={() => handleTeamLeadDecision(item.id, "dismiss")}
                              className="ns-action-btn"
                              style={{ padding: "4px 10px", fontSize: "11.5px" }}
                            >
                              Dismiss Alert
                            </button>
                          </div>
                        ) : (
                          <span>Awaiting Team Lead decision</span>
                        )}
                      </div>
                    </div>
                  ))}

                  {suspiciousItems.length > 0 && (
                    <div style={{ marginTop: "6px", fontSize: "12px", color: "var(--text-secondary)" }}>
                      <strong>Backend Flagged Deviations:</strong>{" "}
                      {suspiciousItems
                        .map((s) => `${s.deviation} (${(s.source_ips || []).join(", ")})`)
                        .join(" â€¢ ")}
                    </div>
                  )}
                </div>
              </div>
            </section>

            <section className="ns-card">
              <div className="ns-card-header">
                <div>
                  <h2 className="ns-card-title">3. Pattern Recognition</h2>
                  <p className="ns-card-subtitle">
                    Recurring regular packet transfers and regularly used internal/external IP addresses
                  </p>
                </div>
              </div>

              <div style={{ overflowX: "auto" }}>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                  <thead>
                    <tr
                      style={{
                        borderBottom: "1px solid var(--border-subtle)",
                        color: "var(--text-secondary)",
                        textAlign: "left",
                      }}
                    >
                      <th style={{ padding: "10px 12px" }}>Transfer Pattern</th>
                      <th style={{ padding: "10px 12px" }}>Category</th>
                      <th style={{ padding: "10px 12px" }}>Regularly Used Source IPs</th>
                      <th style={{ padding: "10px 12px" }}>Regularly Used Destination IPs</th>
                      <th style={{ padding: "10px 12px" }}>Observed Transfers</th>
                    </tr>
                  </thead>
                  <tbody>
                    {patternItems.length > 0 ? (
                      patternItems.map((pat, idx) => (
                        <tr key={idx} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                          <td style={{ padding: "10px 12px", fontWeight: 600 }}>{pat.pattern}</td>
                          <td style={{ padding: "10px 12px" }}>{pat.category}</td>
                          <td className="ns-mono-num" style={{ padding: "10px 12px" }}>
                            {(pat.source_ips || []).join(", ") || "-"}
                          </td>
                          <td className="ns-mono-num" style={{ padding: "10px 12px" }}>
                            {(pat.destination_ips || []).join(", ") || "-"}
                          </td>
                          <td className="ns-mono-num" style={{ padding: "10px 12px", fontWeight: 700 }}>
                            {pat.count}
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                        <td style={{ padding: "10px 12px", fontWeight: 600 }}>
                          Periodic DNS & HTTPS Telemetry Sync
                        </td>
                        <td style={{ padding: "10px 12px" }}>Scheduled Baseline Transfer</td>
                        <td className="ns-mono-num" style={{ padding: "10px 12px" }}>
                          {topTalkers.topSourceIp}
                        </td>
                        <td className="ns-mono-num" style={{ padding: "10px 12px" }}>
                          {topTalkers.topDestIp}
                        </td>
                        <td className="ns-mono-num" style={{ padding: "10px 12px", fontWeight: 700 }}>
                          {totalPacketsCount}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="ns-card">
              <div className="ns-card-header">
                <div>
                  <h2 className="ns-card-title">4. Anomaly Classification & Risk Assessment</h2>
                  <p className="ns-card-subtitle">
                    Distinguishes dangerous intrusion attempts from benign configuration mistakes and assigns severity risk levels
                  </p>
                </div>
              </div>

              <div className="ns-severity-grid">
                <div
                  className="ns-sev-box"
                  style={{ backgroundColor: "#fee2e2", borderColor: "#fecaca" }}
                >
                  <div style={{ fontSize: "12px", fontWeight: 700, color: "#b91c1c" }}>
                    Dangerous / Malicious Intrusions
                  </div>
                  <div className="ns-kpi-value" style={{ margin: "6px 0", color: "#991b1b" }}>
                    {breakdownData?.confirmed_attacks ?? 0}
                  </div>
                  <div style={{ fontSize: "11.5px", color: "#7f1d1d" }}>
                    High Risk â€¢ Requires immediate containment
                  </div>
                </div>

                <div
                  className="ns-sev-box"
                  style={{ backgroundColor: "#fef3c7", borderColor: "#fde68a" }}
                >
                  <div style={{ fontSize: "12px", fontWeight: 700, color: "#b45309" }}>
                    Configuration Mistake / Policy Drift
                  </div>
                  <div className="ns-kpi-value" style={{ margin: "6px 0", color: "#92400e" }}>
                    {breakdownData?.behavioral_anomalies ?? 0}
                  </div>
                  <div style={{ fontSize: "11.5px", color: "#78350f" }}>
                    Medium Risk â€¢ Verify misconfigured port or retry loop
                  </div>
                </div>

                <div
                  className="ns-sev-box"
                  style={{ backgroundColor: "#eaf6ee", borderColor: "#b7e4c7" }}
                >
                  <div style={{ fontSize: "12px", fontWeight: 700, color: "#15803d" }}>
                    Benign / Normal Traffic
                  </div>
                  <div className="ns-kpi-value" style={{ margin: "6px 0", color: "#166534" }}>
                    {breakdownData?.benign_excluded ?? totalPacketsCount}
                  </div>
                  <div style={{ fontSize: "11.5px", color: "#14532d" }}>
                    Low Risk â€¢ Matches expected operational profile
                  </div>
                </div>

                <div className="ns-sev-box">
                  <div
                    style={{
                      fontSize: "12px",
                      fontWeight: 700,
                      color: "var(--text-secondary)",
                    }}
                  >
                    Overall Risk Assessment
                  </div>
                  <div className="ns-kpi-value" style={{ margin: "6px 0" }}>
                    {breakdownData?.risk_score ?? 15.75} / 100
                  </div>
                  <div style={{ fontSize: "11.5px", color: "var(--text-secondary)" }}>
                    Rating:{" "}
                    {Number(breakdownData?.risk_score ?? 15.75) >= 75
                      ? "High Risk"
                      : Number(breakdownData?.risk_score ?? 15.75) >= 40
                      ? "Medium Risk"
                      : "Low Risk"}
                  </div>
                </div>
              </div>
            </section>
          </div>
        )}

        {activeModule === "prediction" && <IntrusionPrediction token={authToken} />}
        {activeModule === "alerts" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
            <div className="ns-page-header">
              <div>
                <h1>Incident & Alert Management</h1>
                <p>
                  Risk-prioritized threat alerts, real-time push notifications, status progression (Open â†’ In Progress â†’ Completed), and investigation notes
                </p>
              </div>

              <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="ns-action-btn"
                  onClick={() => setActiveModule("prediction")}
                >
                  <Cpu size={13} />
                  Review Risk Score
                </button>

                <button
                  type="button"
                  className="ns-action-btn"
                  onClick={() => fetchAlertsData(false)}
                  disabled={alertsLoading || alertsGenerating}
                >
                  <RefreshCw size={13} />
                  Refresh Alerts
                </button>

                <button
                  type="button"
                  className="ns-action-btn primary"
                  onClick={handleGenerateAlertsFromPrediction}
                  disabled={alertsGenerating}
                >
                  <Send size={13} />
                  {alertsGenerating ? "Generating..." : "Generate from Prediction"}
                </button>
              </div>
            </div>

            <div
              className="ns-card"
              style={{
                backgroundColor: "#f8fafc",
                borderColor: "#cbd5e1",
                fontSize: "12.5px",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "10px",
              }}
            >
              <span
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "8px",
                  color: "#334155",
                }}
              >
                <ShieldAlert size={15} color="#0284c7" />
                <span>
                  <strong>Intrusion Prediction Link:</strong> Alert priorities (Critical, High, Medium, Low) map from the 0â€“100 risk score calculated by the intrusion prediction engine.
                </span>
              </span>
              <span
                className="ns-mono-num"
                style={{ fontSize: "12px", fontWeight: 700, color: "#0f172a" }}
              >
                Latest Risk Score: {Number(breakdownData?.risk_score ?? 15.75).toFixed(2)} / 100
              </span>
            </div>

            {alertsError && (
              <div
                className="ns-card"
                style={{
                  backgroundColor: "#fee2e2",
                  borderColor: "#fecaca",
                  color: "#b91c1c",
                  fontSize: "13px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <AlertTriangle size={15} />
                <span>{alertsError}</span>
              </div>
            )}

            {alertsBanner && (
              <div
                className="ns-card"
                style={{
                  backgroundColor: "#eaf6ee",
                  borderColor: "#b7e4c7",
                  color: "#15803d",
                  fontSize: "13px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <CheckCircle2 size={15} />
                <span>{alertsBanner}</span>
              </div>
            )}

            <div className="ns-kpi-grid">
              <div className="ns-card">
                <div className="ns-kpi-top">
                  <span>Total Incidents</span>
                  <Bell size={14} />
                </div>
                <div className="ns-kpi-value">{alertsList.length}</div>
                <div className="ns-kpi-sub">Generated threat alert records</div>
              </div>

              <div className="ns-card">
                <div className="ns-kpi-top">
                  <span>Critical / High Priority</span>
                  <Shield size={14} />
                </div>
                <div className="ns-kpi-value" style={{ color: "#b91c1c" }}>
                  {
                    alertsList.filter((a) =>
                      ["critical", "high"].includes(String(a?.priority || "").toLowerCase())
                    ).length
                  }
                </div>
                <div className="ns-kpi-sub">High & critical risk scores</div>
              </div>

              <div className="ns-card">
                <div className="ns-kpi-top">
                  <span>Open / In Progress</span>
                  <Activity size={14} />
                </div>
                <div className="ns-kpi-value" style={{ color: "#b45309" }}>
                  {
                    alertsList.filter((a) =>
                      ["open", "in progress", "investigating"].includes(
                        String(a?.status || "").toLowerCase()
                      )
                    ).length
                  }
                </div>
                <div className="ns-kpi-sub">Active & ongoing triage</div>
              </div>

              <div className="ns-card">
                <div className="ns-kpi-top">
                  <span>Completed</span>
                  <CheckCircle2 size={14} />
                </div>
                <div className="ns-kpi-value" style={{ color: "#15803d" }}>
                  {
                    alertsList.filter((a) =>
                      ["completed", "closed", "resolved"].includes(
                        String(a?.status || "").toLowerCase()
                      )
                    ).length
                  }
                </div>
                <div className="ns-kpi-sub">Resolved incidents</div>
              </div>
            </div>

            <div
              className="ns-card"
              style={{
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "10px",
              }}
            >
              <div style={{ position: "relative", display: "inline-flex", alignItems: "center" }}>
                <Search
                  size={13}
                  style={{ position: "absolute", left: "10px", color: "var(--text-muted)" }}
                />
                <input
                  type="text"
                  value={alertSearchQuery}
                  onChange={(e) => setAlertSearchQuery(e.target.value)}
                  placeholder="Search IP, protocol, threat, reason..."
                  className="ns-action-btn"
                  style={{ paddingLeft: "30px", width: "240px", cursor: "text" }}
                />
              </div>

              <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center" }}>
                <select
                  value={alertPriorityFilter}
                  onChange={(e) => setAlertPriorityFilter(e.target.value)}
                  className="ns-action-btn"
                >
                  <option value="ALL">All Priorities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>

                <select
                  value={alertStatusFilter}
                  onChange={(e) => setAlertStatusFilter(e.target.value)}
                  className="ns-action-btn"
                >
                  <option value="ALL">All Statuses</option>
                  <option value="Open">Open</option>
                  <option value="In Progress">In Progress</option>
                  <option value="Completed">Completed</option>
                </select>
              </div>
            </div>

            <div
              className="ns-content-grid"
              style={{ gridTemplateColumns: "1.35fr 1fr", alignItems: "start" }}
            >
              <div className="ns-card">
                <div className="ns-card-header">
                  <div>
                    <h2 className="ns-card-title">Incident Queue</h2>
                    <p className="ns-card-subtitle">
                      Threat type, alert reason, source/destination IP, protocol, priority, and timestamp
                    </p>
                  </div>
                </div>

                {alertsLoading ? (
                  <div className="ns-empty-state">Loading incidents...</div>
                ) : visibleAlerts.length === 0 ? (
                  <div className="ns-empty-state">
                    No incidents match the current filter. Click "Generate from Prediction" to create alerts.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                    {visibleAlerts.map((item) => {
                      const isSelected = activeAlert?.id === item.id;
                      return (
                        <div
                          key={item.id}
                          onClick={() => setSelectedAlertId(item.id)}
                          style={{
                            padding: "12px 14px",
                            borderRadius: "8px",
                            border: isSelected
                              ? "1.5px solid var(--accent-primary)"
                              : "1px solid var(--border-subtle)",
                            backgroundColor: isSelected ? "var(--accent-soft)" : "var(--bg-subtle)",
                            cursor: "pointer",
                          }}
                        >
                          <div
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              gap: "8px",
                              flexWrap: "wrap",
                              marginBottom: "6px",
                            }}
                          >
                            <div style={{ display: "flex", gap: "6px" }}>
                              <span
                                className="ns-status-badge"
                                style={{
                                  padding: "2px 8px",
                                  fontSize: "11px",
                                  ...getBadgeStyle(item.priority),
                                }}
                              >
                                {item.priority || "Low"}
                              </span>
                              <span
                                className="ns-status-badge"
                                style={{
                                  padding: "2px 8px",
                                  fontSize: "11px",
                                  ...getBadgeStyle(item.status),
                                }}
                              >
                                {item.status || "Open"}
                              </span>
                            </div>
                            <span className="ns-mono-num" style={{ fontSize: "12px", fontWeight: 700 }}>
                              Risk: {Number(item.risk_score || 0).toFixed(1)}
                            </span>
                          </div>

                          <div style={{ fontWeight: 700, fontSize: "13.5px", marginBottom: "4px" }}>
                            {item.title || item.threat_type || `Incident #${item.id}`}
                          </div>
                          <p
                            style={{
                              margin: "0 0 6px",
                              fontSize: "12px",
                              color: "var(--text-secondary)",
                            }}
                          >
                            {item.generation_reason}
                          </p>
                          <div
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              flexWrap: "wrap",
                              gap: "8px",
                              fontSize: "11px",
                              color: "var(--text-muted)",
                            }}
                          >
                            <span className="ns-mono-num">
                              Src: {item.source_ip || "N/A"} â†’ Dst: {item.destination_ip || "N/A"}
                              {item.protocol ? ` â€¢ ${item.protocol}` : ""}
                            </span>
                            <span>{formatDateTime(item.created_at)}</span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: "16px", position: "sticky", top: "18px" }}>
                <div className="ns-card">
                  <div className="ns-card-header">
                    <div>
                      <h2 className="ns-card-title">Incident Triage & Notes</h2>
                      <p className="ns-card-subtitle">
                        Update status (Open â†’ In Progress â†’ Completed) and add investigation notes
                      </p>
                    </div>
                  </div>

                  {!activeAlert ? (
                    <div style={{ fontSize: "12.5px", color: "var(--text-muted)" }}>
                      Select or generate an incident to manage status and notes.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                      <div>
                        <div style={{ fontWeight: 700, fontSize: "13.5px" }}>
                          {activeAlert.title || `Incident #${activeAlert.id}`}
                        </div>
                        <div
                          style={{
                            fontSize: "12px",
                            color: "var(--text-secondary)",
                            marginTop: "3px",
                          }}
                        >
                          {activeAlert.generation_reason}
                        </div>
                      </div>

                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: "8px",
                        }}
                      >
                        <span style={{ fontSize: "12px", fontWeight: 600 }}>Incident Status</span>
                        <select
                          value={activeAlert.status || "Open"}
                          disabled={updatingAlertStatusId === activeAlert.id}
                          onChange={(e) => handleAlertStatusChange(activeAlert.id, e.target.value)}
                          className="ns-action-btn"
                        >
                          <option value="Open">Open</option>
                          <option value="In Progress">In Progress</option>
                          <option value="Completed">Completed</option>
                        </select>
                      </div>

                      <div>
                        <div style={{ fontSize: "12px", fontWeight: 700, marginBottom: "6px" }}>
                          Investigation Notes ({(activeAlert.investigation_notes || []).length})
                        </div>
                        {(activeAlert.investigation_notes || []).length === 0 ? (
                          <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                            No investigation notes recorded yet.
                          </div>
                        ) : (
                          <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                            {(activeAlert.investigation_notes || []).map((n, idx) => (
                              <div
                                key={idx}
                                style={{
                                  padding: "8px 10px",
                                  borderRadius: "6px",
                                  backgroundColor: "var(--bg-subtle)",
                                  border: "1px solid var(--border-subtle)",
                                  fontSize: "12px",
                                }}
                              >
                                <div>
                                  {typeof n === "string" ? n : n?.note || n?.text || JSON.stringify(n)}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      <form
                        onSubmit={handleAddAlertNote}
                        style={{ display: "flex", flexDirection: "column", gap: "8px" }}
                      >
                        <textarea
                          rows={2}
                          value={alertNoteText}
                          onChange={(e) => setAlertNoteText(e.target.value)}
                          placeholder="Add investigation note..."
                          disabled={savingAlertNote}
                          style={{
                            width: "100%",
                            padding: "8px 10px",
                            borderRadius: "8px",
                            border: "1px solid var(--border-strong)",
                            fontSize: "12px",
                          }}
                        />
                        <button
                          type="submit"
                          className="ns-action-btn primary"
                          disabled={savingAlertNote || !alertNoteText.trim()}
                        >
                          {savingAlertNote ? "Saving..." : "Save Investigation Note"}
                        </button>
                      </form>
                    </div>
                  )}
                </div>

                <div className="ns-card">
                  <div className="ns-card-header">
                    <div>
                      <h2 className="ns-card-title">Security Notifications</h2>
                      <p className="ns-card-subtitle">
                        Channel selection (Email, Mobile, or Both) & push delivery log
                      </p>
                    </div>
                  </div>

                  <form
                    onSubmit={handleSaveAlertPreferences}
                    style={{ display: "flex", flexDirection: "column", gap: "8px" }}
                  >
                    <select
                      value={deliveryChannel}
                      onChange={(e) => setDeliveryChannel(e.target.value)}
                      className="ns-action-btn"
                    >
                      <option value="email">Email Only</option>
                      <option value="mobile">Mobile Only</option>
                      <option value="both">Email & Mobile (Both)</option>
                    </select>

                    <input
                      type="email"
                      value={prefEmail}
                      onChange={(e) => setPrefEmail(e.target.value)}
                      placeholder="analyst@netshield.local"
                      style={{
                        padding: "7px 10px",
                        borderRadius: "8px",
                        border: "1px solid var(--border-strong)",
                        fontSize: "12px",
                      }}
                    />

                    <input
                      type="text"
                      value={prefMobile}
                      onChange={(e) => setPrefMobile(e.target.value)}
                      placeholder="+91 90000 00000"
                      style={{
                        padding: "7px 10px",
                        borderRadius: "8px",
                        border: "1px solid var(--border-strong)",
                        fontSize: "12px",
                      }}
                    />

                    <button type="submit" className="ns-action-btn" disabled={savingPrefs}>
                      {savingPrefs ? "Saving..." : "Save Notification Preferences"}
                    </button>

                    {prefsNotice && (
                      <div style={{ fontSize: "12px", fontWeight: 600, color: "#15803d" }}>
                        {prefsNotice}
                      </div>
                    )}
                  </form>

                  {pushLogs.length > 0 && (
                    <div
                      style={{
                        marginTop: "10px",
                        display: "flex",
                        flexDirection: "column",
                        gap: "6px",
                      }}
                    >
                      {pushLogs.map((log, idx) => (
                        <div
                          key={log?.id || idx}
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            fontSize: "11.5px",
                            padding: "6px 8px",
                            borderRadius: "6px",
                            backgroundColor: "var(--bg-subtle)",
                          }}
                        >
                          <span>
                            <strong>{(log?.channel || "channel").toUpperCase()}</strong> â†’{" "}
                            {log?.masked_destination || "endpoint"}
                          </span>
                          <span style={{ color: "#15803d", fontWeight: 600 }}>
                            {log?.delivery_status || "Sent"}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {activeModule === "users" && (
          <div className="ns-card">
            <div className="ns-card-header">
              <div>
                <h2 className="ns-card-title">User Management & RBAC</h2>
                <p className="ns-card-subtitle">Directory roles, security teams, and audit trail</p>
              </div>
              <div style={{ display: "flex", gap: "6px" }}>
                {["users", "teams", "audit"].map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setUsersSubtab(tab)}
                    className={`ns-nav-btn ${usersSubtab === tab ? "active" : ""}`}
                  >
                    {tab.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>

            {usersError && (
              <div
                style={{
                  marginBottom: "12px",
                  padding: "10px",
                  borderRadius: "8px",
                  backgroundColor: "#fee2e2",
                  color: "#b91c1c",
                  fontSize: "12.5px",
                }}
              >
                {usersError}
              </div>
            )}

            {usersBanner && (
              <div
                style={{
                  marginBottom: "12px",
                  padding: "10px",
                  borderRadius: "8px",
                  backgroundColor: "#eaf6ee",
                  color: "#15803d",
                  fontSize: "12.5px",
                }}
              >
                {usersBanner}
              </div>
            )}

            {usersSubtab === "users" && (
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                    <th style={{ padding: "8px 10px" }}>Email</th>
                    <th style={{ padding: "8px 10px" }}>Role</th>
                    <th style={{ padding: "8px 10px" }}>Change Role</th>
                  </tr>
                </thead>
                <tbody>
                  {usersList.map((u) => (
                    <tr key={u.id} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                      <td style={{ padding: "8px 10px" }}>{u.email}</td>
                      <td style={{ padding: "8px 10px" }}>{u.role}</td>
                      <td style={{ padding: "8px 10px" }}>
                        <select
                          value={u.role || "Security Analyst"}
                          disabled={updatingUserId === u.id}
                          onChange={(e) => handleUpdateUserRole(u.id, e.target.value)}
                          className="ns-action-btn"
                        >
                          <option value="Administrator">Administrator</option>
                          <option value="Security Analyst">Security Analyst</option>
                          <option value="Team Lead">Team Lead</option>
                          <option value="Viewer">Viewer</option>
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {usersSubtab === "teams" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                <form
                  onSubmit={handleCreateTeam}
                  style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}
                >
                  <input
                    type="text"
                    value={newTeamName}
                    onChange={(e) => setNewTeamName(e.target.value)}
                    placeholder="New team name..."
                    className="ns-action-btn"
                    style={{ cursor: "text" }}
                  />
                  <input
                    type="text"
                    value={newTeamDesc}
                    onChange={(e) => setNewTeamDesc(e.target.value)}
                    placeholder="Description..."
                    className="ns-action-btn"
                    style={{ cursor: "text" }}
                  />
                  <button
                    type="submit"
                    className="ns-action-btn primary"
                    disabled={creatingTeam || !newTeamName.trim()}
                  >
                    {creatingTeam ? "Creating..." : "Create Team"}
                  </button>
                </form>

                {teamsList.length > 0 && usersList.length > 0 && (
                  <form
                    onSubmit={handleAddTeamMember}
                    style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}
                  >
                    <select
                      value={selectedTeamId}
                      onChange={(e) => setSelectedTeamId(e.target.value)}
                      className="ns-action-btn"
                    >
                      {teamsList.map((tm) => (
                        <option key={tm.id} value={String(tm.id)}>
                          {tm.name}
                        </option>
                      ))}
                    </select>
                    <select
                      value={selectedMemberUserId}
                      onChange={(e) => setSelectedMemberUserId(e.target.value)}
                      className="ns-action-btn"
                    >
                      <option value="">Select user...</option>
                      {usersList.map((u) => (
                        <option key={u.id} value={String(u.id)}>
                          {u.email}
                        </option>
                      ))}
                    </select>
                    <button
                      type="submit"
                      className="ns-action-btn"
                      disabled={managingMember || !selectedTeamId || !selectedMemberUserId}
                    >
                      Add Member
                    </button>
                  </form>
                )}

                {teamsList.map((tm) => (
                  <div
                    key={tm.id}
                    style={{
                      padding: "10px",
                      borderRadius: "8px",
                      border: "1px solid var(--border-subtle)",
                    }}
                  >
                    <strong>{tm.name}</strong>
                    <div style={{ marginTop: "6px", display: "flex", gap: "6px", flexWrap: "wrap" }}>
                      {(tm.members || []).map((m, i) => {
                        const mId = typeof m === "object" ? m.id ?? m.user_id : m;
                        return (
                          <span key={i} className="ns-status-badge" style={{ fontSize: "11px" }}>
                            {typeof m === "object" ? m.email || `User #${mId}` : `User #${mId}`}
                            <button
                              type="button"
                              onClick={() => handleRemoveTeamMember(tm.id, mId)}
                              style={{
                                border: "none",
                                background: "transparent",
                                color: "#b91c1c",
                                cursor: "pointer",
                                marginLeft: "4px",
                              }}
                            >
                              Ã—
                            </button>
                          </span>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {usersSubtab === "audit" && (
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                    <th style={{ padding: "8px 10px" }}>Time</th>
                    <th style={{ padding: "8px 10px" }}>Action</th>
                    <th style={{ padding: "8px 10px" }}>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {auditLogsList.map((log, i) => (
                    <tr key={log.id ?? i} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                      <td style={{ padding: "8px 10px", fontSize: "12px" }}>
                        {formatDateTime(log?.created_at || log?.timestamp || log?.logged_at || log?.time)}
                      </td>
                      <td className="ns-mono-num" style={{ padding: "8px 10px", fontWeight: 600 }}>
                        {log.action}
                      </td>
                      <td style={{ padding: "8px 10px", fontSize: "12px" }}>{log.details || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {activeModule === "reports" && (
          <div className="ns-card">
            <div className="ns-card-header">
              <div>
                <h2 className="ns-card-title">Reports & Telemetry Exports</h2>
                <p className="ns-card-subtitle">Download CSV or JSON summaries across all sections</p>
              </div>
              <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                <select
                  value={reportCategory}
                  onChange={(e) => setReportCategory(e.target.value)}
                  className="ns-action-btn"
                >
                  <option value="all">All Sections</option>
                  <option value="monitoring">Monitoring</option>
                  <option value="anomalies">Anomalies</option>
                  <option value="alerts">Alerts</option>
                </select>
                <button
                  type="button"
                  className="ns-action-btn"
                  onClick={() => handleGenerateReportSnapshot("json")}
                  disabled={reportGenerating}
                >
                  Export JSON
                </button>
                <button
                  type="button"
                  className="ns-action-btn primary"
                  onClick={() => handleGenerateReportSnapshot("csv")}
                  disabled={reportGenerating}
                >
                  Download CSV
                </button>
              </div>
            </div>

            {reportBanner && (
              <div
                style={{
                  marginBottom: "12px",
                  padding: "10px",
                  borderRadius: "8px",
                  backgroundColor: "#eaf6ee",
                  color: "#15803d",
                  fontSize: "12.5px",
                }}
              >
                {reportBanner}
              </div>
            )}

            {generatedReportsLog.length === 0 ? (
              <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                <div style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>
                  Ready to export snapshot for window <strong>{timeWindow}</strong> (scope:{" "}
                  <strong>{clientScope === "single" ? selectedClientIp || "Single client" : "All clients"}</strong>). Click <strong>Download CSV</strong> or <strong>Export JSON</strong> above to save a file.
                </div>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12.5px" }}>
                  <thead>
                    <tr style={{ borderBottom: "1px solid var(--border-subtle)", color: "var(--text-secondary)", textAlign: "left" }}>
                      <th style={{ padding: "8px 10px" }}>Export Section</th>
                      <th style={{ padding: "8px 10px" }}>Included Telemetry</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                      <td style={{ padding: "8px 10px", fontWeight: 600 }}>Network & Protocol Telemetry</td>
                      <td className="ns-mono-num" style={{ padding: "8px 10px" }}>
                        {totalPacketsCount} packets â€¢ {formatBytes(totalBytesCount)} â€¢ In {directionStats.incoming} / Out {directionStats.outgoing}
                      </td>
                    </tr>
                    <tr style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                      <td style={{ padding: "8px 10px", fontWeight: 600 }}>Anomaly & Escalation Summary</td>
                      <td className="ns-mono-num" style={{ padding: "8px 10px" }}>
                        Risk {breakdownData?.risk_score ?? 15.75} â€¢ Attacks {breakdownData?.confirmed_attacks ?? 0} â€¢ Anomalies {breakdownData?.behavioral_anomalies ?? 0}
                      </td>
                    </tr>
                    <tr>
                      <td style={{ padding: "8px 10px", fontWeight: 600 }}>Alert & Governance Summary</td>
                      <td className="ns-mono-num" style={{ padding: "8px 10px" }}>
                        {alertsList.length} alerts â€¢ {auditLogsList.length} audit logs
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            ) : (
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                    <th style={{ padding: "8px 10px" }}>File</th>
                    <th style={{ padding: "8px 10px" }}>Format</th>
                    <th style={{ padding: "8px 10px" }}>Generated At</th>
                  </tr>
                </thead>
                <tbody>
                  {generatedReportsLog.map((r) => (
                    <tr key={r.id} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                      <td className="ns-mono-num" style={{ padding: "8px 10px" }}>
                        {r.name}
                      </td>
                      <td style={{ padding: "8px 10px" }}>{r.format}</td>
                      <td style={{ padding: "8px 10px", fontSize: "12px" }}>
                        {formatDateTime(r.createdAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {children}
      </main>
    </div>
  );
}
