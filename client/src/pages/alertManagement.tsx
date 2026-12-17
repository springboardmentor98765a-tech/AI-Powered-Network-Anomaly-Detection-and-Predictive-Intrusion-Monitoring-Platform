import React, { useEffect, useState } from "react";
import {
    Activity,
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

type ActiveTab =
    | "realtime"
    | "prioritization"
    | "incidents"
    | "notifications"
    | "intel_trends";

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

interface AlertTrafficMetric {
    protocol: string;
    flow_count: number;
    total_bytes: number;
    flagged_flows: number;
}

interface AlertThreatIntelItem {
    id: number;
    source_ip: string;
    destination_ip: string;
    severity: string;
    status: string;
    reason: string;
    clearance_violation: string;
}

interface AlertSecurityMetricSummary {
    total_alerts: number;
    p1_alerts: number;
    acknowledged_alerts: number;
    active_incidents: number;
    resolved_incidents: number;
    mtta_minutes: number;
    mttr_minutes: number;
}

interface AlertAttackTrendPoint {
    label: string;
    attack_vector: string;
    avg_probability: number;
    alert_volume: number;
}

interface AlertContextSummary {
    traffic_analytics: AlertTrafficMetric[];
    threat_intelligence_reports: AlertThreatIntelItem[];
    security_metrics: AlertSecurityMetricSummary;
    attack_trend_monitoring: AlertAttackTrendPoint[];
}

interface AlertOverviewResponse {
    alerts: SecurityAlertRow[];
    prioritized_alerts: SecurityAlertRow[];
    incidents: SecurityAlertRow[];
    notifications: AlertNotificationLog[];
    context: AlertContextSummary;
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
        if (st === "RESOLVED" || st === "CONTAINED" || st === "ACTION_TAKEN") {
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
    const ctx = data?.context;

    const trafficAnalytics = ctx?.traffic_analytics || [];
    const threatIntelReports = ctx?.threat_intelligence_reports || [];
    const secMetrics = ctx?.security_metrics;
    const attackTrends = ctx?.attack_trend_monitoring || [];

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

    // Attack trend line geometry
    const maxTrendProb = Math.max(...attackTrends.map((t) => t.avg_probability), 100);
    const trendW = 640;
    const trendH = 185;
    const padLeft = 48;
    const padRight = 36;
    const padTop = 24;
    const padBottom = 145;
    const plotW = trendW - padLeft - padRight;
    const plotH = padBottom - padTop;
    const trendPts = attackTrends.map((pt, idx) => {
        const x =
            attackTrends.length <= 1
                ? padLeft + plotW / 2
                : padLeft + (idx / (attackTrends.length - 1)) * plotW;
        const y = padBottom - (pt.avg_probability / maxTrendProb) * plotH;
        return { x, y, ...pt };
    });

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
            {
                id: "intel_trends",
                label: "Intelligence & Trends",
                icon: <Activity size={16} />,
                count: threatIntelReports.length + trafficAnalytics.length,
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
                            Real-time alerts, prioritization, incidents, notifications, traffic analytics, threat intel & trends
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

                {/* SIDE-BY-SIDE OVERVIEW BAR & PIE CHARTS */}
                <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                    <div className="lg:col-span-7 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                            <h2 className="text-base font-heading font-semibold text-text-h">
                                Common Alert Metrics (Bar Chart)
                            </h2>
                            <div className="flex items-center gap-4 text-xs font-mono">
                                <span className="flex items-center gap-1.5 text-[#F43F5E]">
                                    <span className="w-2.5 h-2.5 rounded-full bg-[#F43F5E]" /> Critical / P1
                                </span>
                                <span className="flex items-center gap-1.5 text-[#F59E0B]">
                                    <span className="w-2.5 h-2.5 rounded-full bg-[#F59E0B]" /> High
                                </span>
                                <span className="flex items-center gap-1.5 text-[#22D3EE]">
                                    <span className="w-2.5 h-2.5 rounded-full bg-[#22D3EE]" /> Med / Incidents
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

                {/* TABS */}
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

                {/* TAB 1: REAL-TIME THREAT ALERTS */}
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

                {/* TAB 2: ALERT PRIORITIZATION */}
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

                {/* TAB 3: INCIDENT MANAGEMENT */}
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

                {/* TAB 4: SECURITY NOTIFICATIONS */}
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

                {/* TAB 5: TRAFFIC ANALYTICS, THREAT INTEL REPORTS, SECURITY METRICS & ATTACK TRENDS */}
                {activeTab === "intel_trends" && (
                    <div className="space-y-6">
                        {/* Security Metrics */}
                        <section className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono">
                            <div className="bg-surface border border-border rounded-xl p-4">
                                <p className="text-muted">Acknowledged</p>
                                <p className="text-xl font-bold text-primary mt-1">
                                    {secMetrics?.acknowledged_alerts ?? 0}
                                </p>
                            </div>
                            <div className="bg-surface border border-border rounded-xl p-4">
                                <p className="text-muted">Resolved Incidents</p>
                                <p className="text-xl font-bold text-success mt-1">
                                    {secMetrics?.resolved_incidents ?? 0}
                                </p>
                            </div>
                            <div className="bg-surface border border-border rounded-xl p-4">
                                <p className="text-muted">Avg MTTA</p>
                                <p className="text-xl font-bold text-text-h mt-1">
                                    {secMetrics?.mtta_minutes ?? 0}m
                                </p>
                            </div>
                            <div className="bg-surface border border-border rounded-xl p-4">
                                <p className="text-muted">Avg MTTR</p>
                                <p className="text-xl font-bold text-warning mt-1">
                                    {secMetrics?.mttr_minutes ?? 0}m
                                </p>
                            </div>
                        </section>

                        {/* Attack Trend Monitoring */}
                        <section className="bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 space-y-4">
                            <div className="flex flex-wrap items-center justify-between gap-3">
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Attack Trend Monitoring
                                </h2>
                                <span className="flex items-center gap-1.5 text-xs font-mono text-[#22D3EE]">
                                    <span className="w-2.5 h-2.5 rounded-full bg-[#22D3EE]" /> Avg Intrusion Probability %
                                </span>
                            </div>

                            <svg viewBox={`0 0 ${trendW} ${trendH}`} className="w-full h-44">
                                {[0, 0.5, 1].map((tick, i) => {
                                    const yLine = padBottom - tick * plotH;
                                    return (
                                        <g key={i}>
                                            <line
                                                x1={padLeft}
                                                y1={yLine}
                                                x2={trendW - padRight}
                                                y2={yLine}
                                                stroke="#1E293B"
                                                strokeDasharray="3 3"
                                                strokeWidth="1"
                                            />
                                            <text
                                                x={padLeft - 8}
                                                y={yLine + 3}
                                                textAnchor="end"
                                                fill="#64748B"
                                                fontSize="9.5"
                                                fontFamily="JetBrains Mono, monospace"
                                            >
                                                {Math.round(tick * maxTrendProb)}%
                                            </text>
                                        </g>
                                    );
                                })}

                                {trendPts.length > 1 && (
                                    <polyline
                                        fill="none"
                                        stroke="#22D3EE"
                                        strokeWidth="2.5"
                                        strokeLinejoin="round"
                                        strokeLinecap="round"
                                        points={trendPts.map((p) => `${p.x},${p.y}`).join(" ")}
                                    />
                                )}

                                {trendPts.map((pt, i) => (
                                    <g key={i}>
                                        <circle cx={pt.x} cy={pt.y} r="4" fill="#22D3EE">
                                            <title>{`${pt.attack_vector}: ${pt.avg_probability}% (${pt.alert_volume} flows)`}</title>
                                        </circle>
                                        <text
                                            x={pt.x}
                                            y={trendH - 10}
                                            textAnchor="middle"
                                            fill="#64748B"
                                            fontSize="9.5"
                                            fontFamily="JetBrains Mono, monospace"
                                        >
                                            {pt.label}
                                        </text>
                                    </g>
                                ))}
                            </svg>
                        </section>

                        {/* Traffic Analytics + Threat Intelligence Reports */}
                        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                            <div className="bg-surface border border-border rounded-xl overflow-hidden">
                                <div className="p-4 border-b border-border">
                                    <h3 className="text-sm font-heading font-semibold text-text-h">
                                        Traffic Analytics by Protocol
                                    </h3>
                                </div>
                                <div className="divide-y divide-border text-xs font-mono">
                                    {trafficAnalytics.length > 0 ? (
                                        trafficAnalytics.map((t) => (
                                            <div key={t.protocol} className="p-3.5 flex items-center justify-between">
                                                <span className="text-primary font-bold">{t.protocol}</span>
                                                <span className="text-text-h">{t.flow_count} flows</span>
                                                <span className="text-warning">{t.flagged_flows} flagged</span>
                                                <span className="text-muted">{t.total_bytes.toLocaleString()} B</span>
                                            </div>
                                        ))
                                    ) : (
                                        <div className="p-5 text-center text-muted">No traffic flow metrics yet.</div>
                                    )}
                                </div>
                            </div>

                            <div className="bg-surface border border-border rounded-xl overflow-hidden">
                                <div className="p-4 border-b border-border">
                                    <h3 className="text-sm font-heading font-semibold text-text-h">
                                        Threat Intelligence Reports
                                    </h3>
                                </div>
                                <div className="divide-y divide-border text-xs">
                                    {threatIntelReports.length > 0 ? (
                                        threatIntelReports.map((rep) => (
                                            <div key={rep.id} className="p-3.5 space-y-1">
                                                <div className="flex items-center gap-2 font-mono">
                                                    <span className="text-primary font-semibold">
                                                        {rep.source_ip} → {rep.destination_ip}
                                                    </span>
                                                    <span className={`px-2 py-0.5 rounded font-bold ${severityBadge(rep.severity)}`}>
                                                        {rep.severity}
                                                    </span>
                                                    <span className={`px-2 py-0.5 rounded font-bold ${statusBadge(rep.status)}`}>
                                                        {rep.status}
                                                    </span>
                                                </div>
                                                <p className="text-text-h">{rep.reason}</p>
                                                <p className="text-[11px] font-mono text-muted">
                                                    Clearance: {rep.clearance_violation}
                                                </p>
                                            </div>
                                        ))
                                    ) : (
                                        <div className="p-5 text-center text-muted">
                                            No threat intelligence reports submitted yet.
                                        </div>
                                    )}
                                </div>
                            </div>
                        </section>
                    </div>
                )}
            </main>
        </div>
    );
}