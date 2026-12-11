import React, { useEffect, useState } from "react";
import {
    AlertOctagon,
    Bell,
    CheckCircle2,
    Flame,
    RefreshCw,
    Send,
    ShieldCheck,
} from "lucide-react";
import api from "../api/axios";
import Sidebar from "../components/sidebar";

type ActiveTab = "realtime" | "prioritization" | "incidents" | "notifications";

interface SecurityAlertRow {
    id: number;
    title: string;
    source_ip: string;
    target_ip: string;
    protocol: string;
    port: number;
    category: string;
    severity: string;
    priority_score: number;
    priority_tier: string;
    alert_status: string;
    incident_id: string | null;
    assigned_owner: string | null;
    playbook_note: string | null;
    notification_channel: string;
    notification_sent: boolean;
    created_at: string;
}

interface AlertNotificationLog {
    id: number;
    alert_id: number;
    title: string;
    severity: string;
    priority_tier: string;
    channel: string;
    recipient_group: string;
    status: string;
    dispatched_at: string;
}

interface AlertOverviewResponse {
    alerts: SecurityAlertRow[];
    prioritized_alerts: SecurityAlertRow[];
    incidents: SecurityAlertRow[];
    notifications: AlertNotificationLog[];
}

export default function AlertManagement() {
    const [activeTab, setActiveTab] = useState<ActiveTab>("realtime");
    const [data, setData] = useState<AlertOverviewResponse | null>(null);
    const [loading, setLoading] = useState(false);
    const [liveStream, setLiveStream] = useState(true);
    const [severityFilter, setSeverityFilter] = useState<string>("ALL");
    const [channelInput, setChannelInput] = useState("SOC Console + Slack Webhook");
    const [customScores, setCustomScores] = useState<Record<number, number>>({});
    const [playbookInput, setPlaybookInput] = useState<Record<number, string>>({});
    const [feedback, setFeedback] = useState<string | null>(null);
    const [errorMsg, setErrorMsg] = useState<string | null>(null);

    const loadOverview = async (forceSync = false, silent = false) => {
        if (!silent) setLoading(true);
        if (!silent) setErrorMsg(null);
        try {
            const res = await api.get<AlertOverviewResponse>("/alerts/overview", {
                params: forceSync ? { sync: true } : undefined,
            });
            setData(res.data);
        } catch (err: any) {
            if (!silent) {
                setErrorMsg(err.response?.data?.detail || "Failed to load alert management data.");
            }
        } finally {
            if (!silent) setLoading(false);
        }
    };

    useEffect(() => {
        loadOverview(false, false);
    }, []);

    useEffect(() => {
        if (!liveStream) return;
        const timer = setInterval(() => {
            loadOverview(false, true);
        }, 10000);
        return () => clearInterval(timer);
    }, [liveStream]);

    const triggerAction = async (
        alertId: number,
        action: string,
        extra: { priority_score?: number; channel?: string; playbook_note?: string } = {}
    ) => {
        setFeedback(null);
        setErrorMsg(null);
        try {
            await api.post(`/alerts/${alertId}/action`, {
                action,
                ...extra,
            });
            setFeedback(`Alert #${alertId} updated (${action}).`);
            loadOverview(false, true);
        } catch (err: any) {
            setErrorMsg(err.response?.data?.detail || "Failed to update alert.");
        }
    };

    const severityBadge = (sev: string) => {
        if (sev === "Critical") return "bg-danger/15 text-danger border border-danger/30";
        if (sev === "High") return "bg-warning/15 text-warning border border-warning/30";
        if (sev === "Medium") return "bg-primary/15 text-primary border border-primary/30";
        return "bg-success/15 text-success border border-success/30";
    };

    const statusBadge = (st: string) => {
        if (st === "RESOLVED" || st === "CONTAINED") {
            return "bg-success/15 text-success border border-success/30";
        }
        if (st === "ACKNOWLEDGED") {
            return "bg-primary/15 text-primary border border-primary/30";
        }
        return "bg-warning/15 text-warning border border-warning/30";
    };

    const alerts = data?.alerts || [];
    const prioritizedAlerts = data?.prioritized_alerts || [];
    const incidents = data?.incidents || [];
    const notifications = data?.notifications || [];

    const filteredAlerts = alerts.filter((a) =>
        severityFilter === "ALL" ? true : a.severity === severityFilter
    );

    const criticalCount = alerts.filter((a) => a.severity === "Critical").length;
    const highCount = alerts.filter((a) => a.severity === "High").length;
    const mediumCount = alerts.filter((a) => a.severity === "Medium").length;
    const lowCount = alerts.filter((a) => a.severity === "Low").length;
    const p1Count = alerts.filter((a) => a.priority_tier === "P1").length;
    const activeIncidentCount = incidents.filter((i) => i.alert_status !== "RESOLVED").length;
    const totalAlerts = Math.max(alerts.length, 1);

    const commonBarItems = [
        {
            name: "Critical",
            short: "Crit",
            valueText: `${criticalCount}`,
            pct: criticalCount ? Math.max(10, Math.round((criticalCount / totalAlerts) * 100)) : 0,
            hex: "#F43F5E",
        },
        {
            name: "High",
            short: "High",
            valueText: `${highCount}`,
            pct: highCount ? Math.max(10, Math.round((highCount / totalAlerts) * 100)) : 0,
            hex: "#F59E0B",
        },
        {
            name: "Medium",
            short: "Med",
            valueText: `${mediumCount}`,
            pct: mediumCount ? Math.max(10, Math.round((mediumCount / totalAlerts) * 100)) : 0,
            hex: "#22D3EE",
        },
        {
            name: "Low",
            short: "Low",
            valueText: `${lowCount}`,
            pct: lowCount ? Math.max(10, Math.round((lowCount / totalAlerts) * 100)) : 0,
            hex: "#10B981",
        },
        {
            name: "P1 Alerts",
            short: "P1",
            valueText: `${p1Count}`,
            pct: p1Count ? Math.max(10, Math.round((p1Count / totalAlerts) * 100)) : 0,
            hex: "#F43F5E",
        },
        {
            name: "Incidents",
            short: "Incidents",
            valueText: `${activeIncidentCount}`,
            pct: activeIncidentCount
                ? Math.max(10, Math.min(100, Math.round((activeIncidentCount / totalAlerts) * 100)))
                : 0,
            hex: "#22D3EE",
        },
    ];

    const pieSlices = [
        { label: "Critical", count: criticalCount, hex: "#F43F5E", textClass: "text-danger" },
        { label: "High", count: highCount, hex: "#F59E0B", textClass: "text-warning" },
        { label: "Medium", count: mediumCount, hex: "#22D3EE", textClass: "text-primary" },
        { label: "Low", count: lowCount, hex: "#10B981", textClass: "text-success" },
    ];
    const pieTotal = Math.max(
        pieSlices.reduce((sum, s) => sum + s.count, 0),
        1
    );
    const pieRadius = 42;
    const pieCircumference = 2 * Math.PI * pieRadius;
    let pieOffset = 0;

    const tabs: {
        id: ActiveTab;
        label: string;
        icon: React.ReactNode;
        count: number;
    }[] = [
            {
                id: "realtime",
                label: "Real-Time Threat Alerts",
                icon: <AlertOctagon size={16} />,
                count: alerts.length,
            },
            {
                id: "prioritization",
                label: "Alert Prioritization",
                icon: <Flame size={16} />,
                count: prioritizedAlerts.length,
            },
            {
                id: "incidents",
                label: "Incident Management",
                icon: <ShieldCheck size={16} />,
                count: incidents.length,
            },
            {
                id: "notifications",
                label: "Security Notifications",
                icon: <Bell size={16} />,
                count: notifications.length,
            },
        ];

    const barSvgW = 560;
    const barSvgH = 185;
    const barTop = 22;
    const barBottom = 152;
    const barPlotH = barBottom - barTop;
    const barLeft = 24;
    const barRight = 536;
    const barSlotW = (barRight - barLeft) / commonBarItems.length;

    return (
        <div className="min-h-screen bg-background text-text flex">
            <Sidebar />
            <main className="flex-1 p-8 overflow-y-auto space-y-6">
                <header className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-border">
                    <div>
                        <h1 className="text-2xl font-bold font-heading text-text-h flex items-center gap-2.5">
                            <AlertOctagon className="text-primary" size={24} /> Alert Management Module
                        </h1>
                        <p className="text-sm text-muted mt-1">
                            Real-time threat alerts, priority ranking, incident response, and security notifications
                        </p>
                    </div>

                    <div className="flex items-center gap-2.5 self-start">
                        <button
                            onClick={() => setLiveStream((prev) => !prev)}
                            className={`px-3 py-2 rounded-lg border text-xs font-mono font-semibold flex items-center gap-2 transition-colors cursor-pointer ${liveStream
                                ? "bg-success/15 border-success/30 text-success"
                                : "bg-surface border-border text-muted hover:text-text-h"
                                }`}
                        >
                            <span
                                className={`w-2 h-2 rounded-full ${liveStream ? "bg-success animate-pulse" : "bg-muted"
                                    }`}
                            />
                            {liveStream ? "Live Stream: ON" : "Live Stream: OFF"}
                        </button>

                        <button
                            onClick={() => loadOverview(true, false)}
                            className="px-4 py-2 rounded-lg bg-surface border border-border text-text-h font-semibold text-xs flex items-center gap-2 hover:bg-surface-hover transition-colors cursor-pointer"
                        >
                            <RefreshCw
                                size={15}
                                className={loading ? "animate-spin text-primary" : "text-primary"}
                            />
                            Sync Telemetry
                        </button>
                    </div>
                </header>

                <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                    <div className="lg:col-span-7 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                            <h2 className="text-base font-heading font-semibold text-text-h">
                                Common Alert Metrics (Bar Chart)
                            </h2>
                            <div className="flex items-center gap-4 text-xs font-mono">
                                <span className="flex items-center gap-1.5 text-danger">
                                    <span className="w-2.5 h-2.5 rounded-full bg-danger" /> Critical / P1
                                </span>
                                <span className="flex items-center gap-1.5 text-warning">
                                    <span className="w-2.5 h-2.5 rounded-full bg-warning" /> High
                                </span>
                                <span className="flex items-center gap-1.5 text-primary">
                                    <span className="w-2.5 h-2.5 rounded-full bg-primary" /> Med / Incidents
                                </span>
                            </div>
                        </div>

                        <svg viewBox={`0 0 ${barSvgW} ${barSvgH}`} className="w-full h-44">
                            {[0, 0.5, 1].map((ratio, idx) => {
                                const gy = barBottom - ratio * barPlotH;
                                return (
                                    <line
                                        key={idx}
                                        x1={barLeft}
                                        y1={gy}
                                        x2={barRight}
                                        y2={gy}
                                        stroke="#1E293B"
                                        strokeDasharray="3 3"
                                        strokeWidth="1"
                                    />
                                );
                            })}

                            {commonBarItems.map((item, idx) => {
                                const hPx = Math.max(6, (item.pct / 100) * barPlotH);
                                const xPos = barLeft + idx * barSlotW + barSlotW * 0.25;
                                const bWidth = Math.max(18, barSlotW * 0.5);
                                const yPos = barBottom - hPx;

                                return (
                                    <g key={item.name}>
                                        <rect x={xPos} y={yPos} width={bWidth} height={hPx} rx="4" fill={item.hex}>
                                            <title>{`${item.name}: ${item.valueText}`}</title>
                                        </rect>
                                        <text
                                            x={xPos + bWidth / 2}
                                            y={yPos - 6}
                                            textAnchor="middle"
                                            fill="#E2E8F0"
                                            fontSize="9.5"
                                            fontFamily="JetBrains Mono, monospace"
                                        >
                                            {item.valueText}
                                        </text>
                                        <text
                                            x={xPos + bWidth / 2}
                                            y={barSvgH - 8}
                                            textAnchor="middle"
                                            fill="#64748B"
                                            fontSize="9.5"
                                            fontFamily="JetBrains Mono, monospace"
                                        >
                                            {item.short}
                                        </text>
                                    </g>
                                );
                            })}
                        </svg>
                    </div>

                    <div className="lg:col-span-5 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
                        <div className="flex items-center justify-between">
                            <h2 className="text-base font-heading font-semibold text-text-h">
                                Alert Severity Split (Pie)
                            </h2>
                            <span className="text-xs font-mono text-muted">{alerts.length} alerts</span>
                        </div>

                        <div className="flex flex-col sm:flex-row items-center justify-around gap-6 my-auto py-2">
                            <div className="relative w-32 h-32 shrink-0 flex items-center justify-center">
                                <svg width="128" height="128" viewBox="0 0 112 112" className="-rotate-90">
                                    <circle
                                        cx="56"
                                        cy="56"
                                        r={pieRadius}
                                        fill="transparent"
                                        stroke="#1E293B"
                                        strokeWidth="15"
                                    />
                                    {pieSlices.map((sl) => {
                                        const segLen = (sl.count / pieTotal) * pieCircumference;
                                        const dashArray = `${segLen} ${pieCircumference}`;
                                        const dashOffset = -pieOffset;
                                        pieOffset += segLen;
                                        return (
                                            <circle
                                                key={sl.label}
                                                cx="56"
                                                cy="56"
                                                r={pieRadius}
                                                fill="transparent"
                                                stroke={sl.hex}
                                                strokeWidth="15"
                                                strokeDasharray={dashArray}
                                                strokeDashoffset={dashOffset}
                                            />
                                        );
                                    })}
                                </svg>
                                <div className="absolute text-center font-mono">
                                    <p className="text-base font-bold text-text-h">{alerts.length}</p>
                                    <p className="text-[10px] text-muted">Total</p>
                                </div>
                            </div>

                            <div className="flex-1 w-full space-y-2.5 text-xs font-mono">
                                {pieSlices.map((sl) => {
                                    const pct = Math.round((sl.count / pieTotal) * 100);
                                    return (
                                        <div key={sl.label} className="flex items-center justify-between">
                                            <span className="flex items-center gap-2 text-text-h">
                                                <span
                                                    className="w-2.5 h-2.5 rounded-full inline-block"
                                                    style={{ backgroundColor: sl.hex }}
                                                />
                                                {sl.label}
                                            </span>
                                            <span className={`font-bold ${sl.textClass}`}>
                                                {sl.count} ({pct}%)
                                            </span>
                                        </div>
                                    );
                                })}
                            </div>
                        </div>
                    </div>
                </section>

                <div
                    role="tablist"
                    aria-label="Alert Management Sub-Sections"
                    className="flex items-center gap-2 border-b border-border overflow-x-auto pb-px"
                >
                    {tabs.map((tab) => {
                        const isActive = activeTab === tab.id;
                        return (
                            <button
                                key={tab.id}
                                role="tab"
                                aria-selected={isActive}
                                onClick={() => setActiveTab(tab.id)}
                                className={`flex items-center gap-2 px-4 py-3 text-xs font-mono font-semibold border-b-2 transition-all whitespace-nowrap cursor-pointer ${isActive
                                    ? "border-primary text-primary bg-surface/80 rounded-t-lg"
                                    : "border-transparent text-muted hover:text-text-h hover:bg-surface/40 rounded-t-lg"
                                    }`}
                            >
                                <span className={isActive ? "text-primary" : "text-muted"}>{tab.icon}</span>
                                <span>{tab.label}</span>
                                <span
                                    className={`px-1.5 py-0.5 rounded text-[10px] ${isActive
                                        ? "bg-primary/15 text-primary"
                                        : "bg-background text-muted border border-border"
                                        }`}
                                >
                                    {tab.count}
                                </span>
                            </button>
                        );
                    })}
                </div>

                {feedback && (
                    <div className="p-3.5 rounded-lg bg-success/10 border border-success/30 text-success text-xs font-mono">
                        {feedback}
                    </div>
                )}
                {errorMsg && (
                    <div className="p-3.5 rounded-lg bg-danger/10 border border-danger/30 text-danger text-xs font-mono">
                        {errorMsg}
                    </div>
                )}

                {activeTab === "realtime" && (
                    <section className="bg-surface border border-border rounded-xl overflow-hidden">
                        <div className="p-5 border-b border-border flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                            <div>
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Real-Time Threat Alerts Feed
                                </h2>
                                <p className="text-xs text-muted mt-0.5">
                                    Live alerts streamed from anomaly detection, intrusion forecasting, and network flows
                                </p>
                            </div>

                            <select
                                value={severityFilter}
                                onChange={(e) => setSeverityFilter(e.target.value)}
                                className="bg-background border border-border rounded-lg px-3 py-1.5 text-xs font-mono text-text-h outline-none focus:border-primary cursor-pointer self-start sm:self-auto"
                            >
                                <option value="ALL">All Severities</option>
                                <option value="Critical">Critical</option>
                                <option value="High">High</option>
                                <option value="Medium">Medium</option>
                                <option value="Low">Low</option>
                            </select>
                        </div>

                        <div className="divide-y divide-border">
                            {filteredAlerts.map((al) => (
                                <div
                                    key={al.id}
                                    className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs"
                                >
                                    <div className="space-y-1">
                                        <div className="flex items-center gap-2 flex-wrap font-mono">
                                            <span className={`px-2 py-0.5 rounded font-bold ${severityBadge(al.severity)}`}>
                                                {al.severity}
                                            </span>
                                            <span className={`px-2 py-0.5 rounded font-bold ${statusBadge(al.alert_status)}`}>
                                                {al.alert_status}
                                            </span>
                                            <span className="text-primary font-semibold">
                                                {al.source_ip} → {al.target_ip} ({al.protocol}:{al.port})
                                            </span>
                                            <span className="text-muted">• {al.category}</span>
                                        </div>
                                        <p className="text-text-h font-medium">{al.title}</p>
                                    </div>

                                    <div className="flex items-center gap-2 shrink-0 font-mono">
                                        {al.alert_status === "ACTIVE" && (
                                            <button
                                                onClick={() => triggerAction(al.id, "ACKNOWLEDGE")}
                                                className="px-3 py-1.5 rounded-lg bg-primary/15 text-primary border border-primary/30 font-semibold hover:bg-primary/25 transition-colors cursor-pointer"
                                            >
                                                Acknowledge
                                            </button>
                                        )}
                                        {!al.incident_id && (
                                            <button
                                                onClick={() => triggerAction(al.id, "CREATE_INCIDENT")}
                                                className="px-3 py-1.5 rounded-lg bg-danger/15 text-danger border border-danger/30 font-semibold hover:bg-danger/25 transition-colors cursor-pointer"
                                            >
                                                Escalate Incident
                                            </button>
                                        )}
                                    </div>
                                </div>
                            ))}
                        </div>
                    </section>
                )}

                {activeTab === "prioritization" && (
                    <section className="bg-surface border border-border rounded-xl overflow-hidden">
                        <div className="p-5 border-b border-border flex items-center justify-between">
                            <div>
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Alert Prioritization Queue (P1 – P4)
                                </h2>
                                <p className="text-xs text-muted mt-0.5">
                                    Ranked by priority score; set custom priority scores (1–100) to reprioritize
                                </p>
                            </div>
                            <span className="text-xs font-mono text-primary">{p1Count} P1 critical</span>
                        </div>

                        <div className="overflow-x-auto">
                            <table className="w-full text-left border-collapse">
                                <thead>
                                    <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                                        <th className="p-3.5">Tier</th>
                                        <th className="p-3.5">Score</th>
                                        <th className="p-3.5">Alert</th>
                                        <th className="p-3.5">Flow</th>
                                        <th className="p-3.5">Set Priority</th>
                                    </tr>
                                </thead>
                                <tbody className="divide-y divide-border text-xs font-mono">
                                    {prioritizedAlerts.map((item) => {
                                        const nextScore = customScores[item.id] ?? 90;
                                        return (
                                            <tr key={item.id} className="hover:bg-surface-hover transition-colors">
                                                <td className="p-3.5 font-bold text-text-h">{item.priority_tier}</td>
                                                <td className="p-3.5 text-primary font-bold">{item.priority_score}/100</td>
                                                <td className="p-3.5 text-text-h font-sans font-medium">{item.title}</td>
                                                <td className="p-3.5 text-muted">
                                                    {item.source_ip} → {item.target_ip}:{item.port}
                                                </td>
                                                <td className="p-3.5">
                                                    <div className="flex items-center gap-2">
                                                        <input
                                                            type="number"
                                                            min={1}
                                                            max={100}
                                                            value={nextScore}
                                                            onChange={(e) =>
                                                                setCustomScores((prev) => ({
                                                                    ...prev,
                                                                    [item.id]: Number(e.target.value),
                                                                }))
                                                            }
                                                            className="w-16 bg-background border border-border rounded px-2 py-1 text-xs text-text-h outline-none focus:border-primary"
                                                        />
                                                        <button
                                                            onClick={() =>
                                                                triggerAction(item.id, "PRIORITIZE", { priority_score: nextScore })
                                                            }
                                                            className="px-2.5 py-1 rounded bg-warning/15 text-warning border border-warning/30 font-semibold hover:bg-warning/25 transition-colors cursor-pointer"
                                                        >
                                                            Apply
                                                        </button>
                                                    </div>
                                                </td>
                                            </tr>
                                        );
                                    })}
                                </tbody>
                            </table>
                        </div>
                    </section>
                )}

                {activeTab === "incidents" && (
                    <section className="bg-surface border border-border rounded-xl overflow-hidden">
                        <div className="p-5 border-b border-border flex items-center justify-between">
                            <div>
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Incident Management & Containment
                                </h2>
                                <p className="text-xs text-muted mt-0.5">
                                    Log playbook notes, contain active threats, and resolve incidents
                                </p>
                            </div>
                            <span className="text-xs font-mono text-muted">{incidents.length} incidents</span>
                        </div>

                        <div className="divide-y divide-border">
                            {incidents.length > 0 ? (
                                incidents.map((inc) => (
                                    <div
                                        key={inc.id}
                                        className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs"
                                    >
                                        <div className="space-y-1.5 flex-1">
                                            <div className="flex items-center gap-2 flex-wrap font-mono">
                                                <span className="text-primary font-bold">
                                                    {inc.incident_id || `INC-${inc.id}`}
                                                </span>
                                                <span className={`px-2 py-0.5 rounded font-bold ${statusBadge(inc.alert_status)}`}>
                                                    {inc.alert_status}
                                                </span>
                                                <span className="text-muted">Owner: {inc.assigned_owner || "SOC Lead"}</span>
                                            </div>
                                            <p className="text-text-h font-medium">{inc.title}</p>
                                            {inc.playbook_note && (
                                                <p className="text-muted font-mono">Playbook: {inc.playbook_note}</p>
                                            )}
                                            <input
                                                type="text"
                                                value={playbookInput[inc.id] ?? ""}
                                                onChange={(e) =>
                                                    setPlaybookInput((prev) => ({ ...prev, [inc.id]: e.target.value }))
                                                }
                                                placeholder="Add containment or investigation note..."
                                                className="mt-1 w-full max-w-md bg-background border border-border rounded-lg px-2.5 py-1.5 text-xs font-mono text-text-h outline-none focus:border-primary"
                                            />
                                        </div>

                                        <div className="flex items-center gap-2 shrink-0 font-mono">
                                            {inc.alert_status !== "CONTAINED" && inc.alert_status !== "RESOLVED" && (
                                                <button
                                                    onClick={() =>
                                                        triggerAction(inc.id, "CONTAIN", {
                                                            playbook_note: playbookInput[inc.id] || inc.playbook_note || undefined,
                                                        })
                                                    }
                                                    className="px-3 py-1.5 rounded-lg bg-warning/15 text-warning border border-warning/30 font-semibold flex items-center gap-1 hover:bg-warning/25 transition-colors cursor-pointer"
                                                >
                                                    <CheckCircle2 size={14} /> Contain
                                                </button>
                                            )}
                                            {inc.alert_status !== "RESOLVED" && (
                                                <button
                                                    onClick={() =>
                                                        triggerAction(inc.id, "RESOLVE", {
                                                            playbook_note: playbookInput[inc.id] || inc.playbook_note || undefined,
                                                        })
                                                    }
                                                    className="px-3 py-1.5 rounded-lg bg-success/15 text-success border border-success/30 font-semibold hover:bg-success/25 transition-colors cursor-pointer"
                                                >
                                                    Resolve
                                                </button>
                                            )}
                                        </div>
                                    </div>
                                ))
                            ) : (
                                <div className="p-6 text-center text-xs text-muted">
                                    No incidents opened yet. Escalate an alert from Real-Time Threat Alerts to open one.
                                </div>
                            )}
                        </div>
                    </section>
                )}

                {activeTab === "notifications" && (
                    <section className="bg-surface border border-border rounded-xl p-6 space-y-5">
                        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                            <div>
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Security Notification Dispatch & Channels
                                </h2>
                                <p className="text-xs text-muted mt-0.5">
                                    Configure alert routing channels and re-dispatch notifications to SOC responders
                                </p>
                            </div>

                            <input
                                type="text"
                                value={channelInput}
                                onChange={(e) => setChannelInput(e.target.value)}
                                placeholder="Notification channel (e.g. SOC Console + Slack + PagerDuty)"
                                className="bg-background border border-border rounded-lg px-3 py-1.5 text-xs font-mono text-text-h outline-none focus:border-primary w-full md:w-80"
                            />
                        </div>

                        <div className="divide-y divide-border border border-border rounded-xl overflow-hidden bg-background">
                            {notifications.map((n) => (
                                <div
                                    key={n.id}
                                    className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs font-mono"
                                >
                                    <div className="space-y-1">
                                        <div className="flex items-center gap-2 flex-wrap">
                                            <span className="text-primary font-bold">{n.priority_tier}</span>
                                            <span className="text-text-h font-semibold">{n.channel}</span>
                                            <span className="text-muted">→ {n.recipient_group}</span>
                                            <span className="px-2 py-0.5 rounded bg-success/15 text-success font-bold">
                                                {n.status}
                                            </span>
                                        </div>
                                        <p className="text-text font-sans">{n.title}</p>
                                    </div>

                                    <button
                                        onClick={() => triggerAction(n.alert_id, "NOTIFY", { channel: channelInput })}
                                        className="px-3 py-1.5 rounded-lg bg-primary/15 text-primary border border-primary/30 font-semibold flex items-center gap-1.5 hover:bg-primary/25 transition-colors cursor-pointer shrink-0 self-start lg:self-auto"
                                    >
                                        <Send size={13} /> Re-Notify
                                    </button>
                                </div>
                            ))}
                        </div>
                    </section>
                )}
            </main>
        </div>
    );
}