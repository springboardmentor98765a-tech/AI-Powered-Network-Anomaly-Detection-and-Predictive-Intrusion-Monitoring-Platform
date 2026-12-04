import React, { useEffect, useState } from "react";
import {
    Activity,
    AlertTriangle,
    CheckCircle2,
    Layers,
    RefreshCw,
    Shield,
    ShieldAlert,
    XCircle,
} from "lucide-react";
import api from "../api/axios";
import Sidebar from "../components/sidebar";

type ActiveTab = "forecast" | "escalation" | "vectors" | "mitigation";

interface IntrusionForecastRow {
    id: number;
    source_ip: string;
    target_ip: string;
    target_port: number;
    protocol: string;
    attack_vector: string;
    intrusion_probability: number;
    predicted_window: string;
    severity_tier: string;
    recommended_action: string;
    mitigation_status: string;
    forecast_rationale: string;
}

interface VectorBaselineItem {
    vector_key: string;
    attack_vector: string;
    protocol: string;
    common_port: number;
    observed_flows: number;
    avg_probability: number;
    trend_label: string;
}

interface IntrusionOverviewResponse {
    forecasts: IntrusionForecastRow[];
    escalations: IntrusionForecastRow[];
    vector_baselines: VectorBaselineItem[];
    mitigations: IntrusionForecastRow[];
}

export default function IntrusionMonitoring() {
    const [activeTab, setActiveTab] = useState<ActiveTab>("forecast");
    const [data, setData] = useState<IntrusionOverviewResponse | null>(null);
    const [loading, setLoading] = useState(false);
    const [tierFilter, setTierFilter] = useState<string>("ALL");
    const [feedback, setFeedback] = useState<string | null>(null);
    const [errorMsg, setErrorMsg] = useState<string | null>(null);

    const loadOverview = async (forceRefresh = false) => {
        setLoading(true);
        setErrorMsg(null);
        try {
            const res = await api.get<IntrusionOverviewResponse>("/intrusion/overview", {
                params: forceRefresh ? { refresh: true } : undefined,
            });
            setData(res.data);
        } catch (err: any) {
            setErrorMsg(err.response?.data?.detail || "Failed to load intrusion forecasts.");
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadOverview(false);
    }, []);

    const handleMitigationDecision = async (id: number, decision: "MITIGATE" | "IGNORE") => {
        setFeedback(null);
        setErrorMsg(null);
        try {
            await api.post(`/intrusion/forecasts/${id}/mitigate`, {
                decision,
                note:
                    decision === "MITIGATE"
                        ? "Containment playbook triggered from Predictive Intrusion Monitoring."
                        : "Marked as non-escalating after forecast review.",
            });
            setFeedback(
                decision === "MITIGATE"
                    ? `Forecast #${id} marked as MITIGATED.`
                    : `Forecast #${id} marked as IGNORED.`
            );
            loadOverview(false);
        } catch (err: any) {
            setErrorMsg(err.response?.data?.detail || "Failed to update mitigation status.");
        }
    };

    const tierBadge = (tier: string) => {
        if (tier === "CRITICAL_INTRUSION") return "bg-danger/15 text-danger border border-danger/30";
        if (tier === "ELEVATED_PROBE") return "bg-warning/15 text-warning border border-warning/30";
        return "bg-primary/15 text-primary border border-primary/30";
    };

    const statusBadge = (status: string) => {
        if (status === "MITIGATED") return "bg-success/15 text-success border border-success/30";
        if (status === "IGNORED") return "bg-muted/20 text-muted border border-border";
        return "bg-warning/15 text-warning border border-warning/30";
    };

    const forecasts = data?.forecasts || [];
    const escalations = data?.escalations || [];
    const vectorBaselines = data?.vector_baselines || [];
    const mitigations = data?.mitigations || [];

    const criticalCount = forecasts.filter((f) => f.severity_tier === "CRITICAL_INTRUSION").length;
    const elevatedCount = forecasts.filter((f) => f.severity_tier === "ELEVATED_PROBE").length;
    const watchlistCount = forecasts.filter((f) => f.severity_tier === "WATCHLIST").length;
    const mitigatedCount = forecasts.filter((f) => f.mitigation_status === "MITIGATED").length;

    const avgProb =
        forecasts.length > 0
            ? Math.round(
                forecasts.reduce((sum, f) => sum + f.intrusion_probability, 0) / forecasts.length
            )
            : 0;

    const totalItems = Math.max(forecasts.length, 1);

    const commonBarItems = [
        {
            name: "Avg Prob",
            short: "Avg %",
            valueText: `${avgProb}%`,
            pct: Math.max(8, avgProb),
            hex: "#22D3EE",
        },
        {
            name: "Critical",
            short: "Critical",
            valueText: `${criticalCount}`,
            pct: criticalCount ? Math.max(10, Math.round((criticalCount / totalItems) * 100)) : 0,
            hex: "#F43F5E",
        },
        {
            name: "Elevated",
            short: "Elevated",
            valueText: `${elevatedCount}`,
            pct: elevatedCount ? Math.max(10, Math.round((elevatedCount / totalItems) * 100)) : 0,
            hex: "#F59E0B",
        },
        {
            name: "Watchlist",
            short: "Watch",
            valueText: `${watchlistCount}`,
            pct: watchlistCount ? Math.max(10, Math.round((watchlistCount / totalItems) * 100)) : 0,
            hex: "#22D3EE",
        },
        {
            name: "Vectors",
            short: "Vectors",
            valueText: `${vectorBaselines.length}`,
            pct: vectorBaselines.length ? Math.min(100, vectorBaselines.length * 20) : 0,
            hex: "#10B981",
        },
        {
            name: "Mitigated",
            short: "Mitigated",
            valueText: `${mitigatedCount}`,
            pct: mitigatedCount ? Math.max(10, Math.round((mitigatedCount / totalItems) * 100)) : 0,
            hex: "#10B981",
        },
    ];

    const pieSlices = [
        { label: "Critical", count: criticalCount, hex: "#F43F5E", textClass: "text-danger" },
        { label: "Elevated", count: elevatedCount, hex: "#F59E0B", textClass: "text-warning" },
        { label: "Watchlist", count: watchlistCount, hex: "#22D3EE", textClass: "text-primary" },
        { label: "Mitigated", count: mitigatedCount, hex: "#10B981", textClass: "text-success" },
    ];
    const pieTotal = Math.max(
        pieSlices.reduce((sum, s) => sum + s.count, 0),
        1
    );
    const pieRadius = 42;
    const pieCircumference = 2 * Math.PI * pieRadius;
    let pieOffset = 0;

    // Tab 1 helpers
    const topForecasts = forecasts.slice(0, 7);

    // Tab 3 trend line helpers
    const topVectors = vectorBaselines.slice(0, 4);
    const maxVecProb = Math.max(...topVectors.map((v) => v.avg_probability), 100);
    const trendW = 640;
    const trendH = 190;
    const padLeft = 48;
    const padRight = 36;
    const padTop = 24;
    const padBottom = 150;
    const plotW = trendW - padLeft - padRight;
    const plotH = padBottom - padTop;
    const vecPts = topVectors.map((v, idx) => {
        const x =
            topVectors.length === 1
                ? padLeft + plotW / 2
                : padLeft + (idx / (topVectors.length - 1)) * plotW;
        const y = padBottom - (v.avg_probability / maxVecProb) * plotH;
        return { x, y, label: v.attack_vector, prob: v.avg_probability, flows: v.observed_flows };
    });

    // Tab 4 filtered list
    const filteredMitigations = mitigations.filter((m) =>
        tierFilter === "ALL" ? true : m.severity_tier === tierFilter
    );

    const tabs: {
        id: ActiveTab;
        label: string;
        icon: React.ReactNode;
        count: number;
    }[] = [
            { id: "forecast", label: "Intrusion Forecast", icon: <Activity size={16} />, count: forecasts.length },
            {
                id: "escalation",
                label: "Threat Escalation",
                icon: <ShieldAlert size={16} />,
                count: escalations.length,
            },
            {
                id: "vectors",
                label: "Attack Vector Baselines",
                icon: <Layers size={16} />,
                count: vectorBaselines.length,
            },
            {
                id: "mitigation",
                label: "Mitigation & Playbooks",
                icon: <Shield size={16} />,
                count: mitigations.length,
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
                {/* Header */}
                <header className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-border">
                    <div>
                        <h1 className="text-2xl font-bold font-heading text-text-h flex items-center gap-2.5">
                            <AlertTriangle className="text-primary" size={24} /> Predictive Intrusion Monitoring
                        </h1>
                        <p className="text-sm text-muted mt-1">
                            Side-by-side intrusion forecasting charts above, with dedicated tabs below for all four sections
                        </p>
                    </div>

                    <button
                        onClick={() => loadOverview(true)}
                        className="px-4 py-2 rounded-lg bg-surface border border-border text-text-h font-semibold text-xs flex items-center gap-2 hover:bg-surface-hover transition-colors cursor-pointer self-start"
                    >
                        <RefreshCw size={15} className={loading ? "animate-spin text-primary" : "text-primary"} />
                        Re-Forecast
                    </button>
                </header>

                {/* SIDE-BY-SIDE: COMMON INTRUSION METRICS (BAR CHART) + INTRUSION & VECTOR SPLIT (PIE) */}
                <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                    <div className="lg:col-span-7 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                            <h2 className="text-base font-heading font-semibold text-text-h">
                                Common Intrusion Metrics (Bar Chart)
                            </h2>
                            <div className="flex items-center gap-4 text-xs font-mono">
                                <span className="flex items-center gap-1.5 text-[#22D3EE]">
                                    <span className="w-2.5 h-2.5 rounded-full bg-[#22D3EE]" /> Prob / Watch
                                </span>
                                <span className="flex items-center gap-1.5 text-[#F59E0B]">
                                    <span className="w-2.5 h-2.5 rounded-full bg-[#F59E0B]" /> Elevated
                                </span>
                                <span className="flex items-center gap-1.5 text-[#F43F5E]">
                                    <span className="w-2.5 h-2.5 rounded-full bg-[#F43F5E]" /> Critical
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
                                Intrusion & Vector Split (Pie)
                            </h2>
                            <span className="text-xs font-mono text-muted">{forecasts.length} forecasts</span>
                        </div>

                        <div className="flex flex-col sm:flex-row items-center justify-around gap-6 my-auto py-2">
                            <div className="relative w-32 h-32 shrink-0 flex items-center justify-center">
                                <svg width="128" height="128" viewBox="0 0 112 112" className="-rotate-90">
                                    <circle cx="56" cy="56" r={pieRadius} fill="transparent" stroke="#1E293B" strokeWidth="15" />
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
                                    <p className="text-base font-bold text-text-h">{forecasts.length}</p>
                                    <p className="text-[10px] text-muted">Active</p>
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

                {/* TABS FOR ALL 4 SECTIONS */}
                <div
                    role="tablist"
                    aria-label="Predictive Intrusion Sections"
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

                {/* TAB 1: INTRUSION FORECAST */}
                {activeTab === "forecast" && (
                    <div className="space-y-6">
                        <section className="bg-surface border border-border rounded-xl p-6 space-y-4">
                            <div className="flex items-center justify-between">
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Predicted Intrusion Likelihood (%)
                                </h2>
                                <span className="text-xs font-mono text-primary">Top {topForecasts.length} Sources</span>
                            </div>

                            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
                                {topForecasts.map((item) => {
                                    const barColor =
                                        item.severity_tier === "CRITICAL_INTRUSION"
                                            ? "bg-danger"
                                            : item.severity_tier === "ELEVATED_PROBE"
                                                ? "bg-warning"
                                                : "bg-primary";
                                    return (
                                        <div
                                            key={item.id}
                                            className="bg-background border border-border rounded-lg p-3 flex flex-col justify-between gap-2"
                                        >
                                            <div className="h-24 flex items-end justify-center">
                                                <div
                                                    className={`w-6 rounded-t ${barColor}`}
                                                    style={{ height: `${Math.max(10, item.intrusion_probability)}%` }}
                                                    title={`${item.source_ip}: ${item.intrusion_probability}%`}
                                                />
                                            </div>
                                            <div className="text-center font-mono text-[10px]">
                                                <p className="text-text-h font-bold">{item.intrusion_probability}%</p>
                                                <p className="text-muted truncate">{item.source_ip}</p>
                                            </div>
                                        </div>
                                    );
                                })}
                            </div>
                        </section>

                        <section className="bg-surface border border-border rounded-xl overflow-hidden">
                            <div className="p-5 border-b border-border flex items-center justify-between">
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Predictive Intrusion Forecast Table
                                </h2>
                                <span className="text-xs font-mono text-muted">{forecasts.length} predictions</span>
                            </div>

                            <div className="overflow-x-auto">
                                <table className="w-full text-left border-collapse">
                                    <thead>
                                        <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                                            <th className="p-3.5">Source → Target</th>
                                            <th className="p-3.5">Attack Vector</th>
                                            <th className="p-3.5">Probability</th>
                                            <th className="p-3.5">Window</th>
                                            <th className="p-3.5">Severity</th>
                                            <th className="p-3.5">Status</th>
                                        </tr>
                                    </thead>
                                    <tbody className="divide-y divide-border text-xs font-mono">
                                        {forecasts.length > 0 ? (
                                            forecasts.map((row) => (
                                                <tr key={row.id} className="hover:bg-surface-hover transition-colors">
                                                    <td className="p-3.5 text-text-h">
                                                        {row.source_ip} <span className="text-primary">→</span> {row.target_ip}:
                                                        <span className="text-muted">{row.target_port}</span>
                                                    </td>
                                                    <td className="p-3.5 text-text-h font-sans font-medium">
                                                        {row.attack_vector}
                                                    </td>
                                                    <td className="p-3.5 text-primary font-bold">
                                                        {row.intrusion_probability}%
                                                    </td>
                                                    <td className="p-3.5 text-muted">{row.predicted_window}</td>
                                                    <td className="p-3.5">
                                                        <span
                                                            className={`px-2 py-0.5 rounded text-[10px] font-bold ${tierBadge(
                                                                row.severity_tier
                                                            )}`}
                                                        >
                                                            {row.severity_tier}
                                                        </span>
                                                    </td>
                                                    <td className="p-3.5">
                                                        <span
                                                            className={`px-2 py-0.5 rounded text-[10px] font-bold ${statusBadge(
                                                                row.mitigation_status
                                                            )}`}
                                                        >
                                                            {row.mitigation_status}
                                                        </span>
                                                    </td>
                                                </tr>
                                            ))
                                        ) : (
                                            <tr>
                                                <td colSpan={6} className="p-6 text-center text-muted">
                                                    No intrusion forecasts available yet.
                                                </td>
                                            </tr>
                                        )}
                                    </tbody>
                                </table>
                            </div>
                        </section>
                    </div>
                )}

                {/* TAB 2: THREAT ESCALATION */}
                {activeTab === "escalation" && (
                    <div className="space-y-6">
                        <section className="bg-surface border border-border rounded-xl p-6 space-y-4">
                            <h2 className="text-base font-heading font-semibold text-text-h">
                                Escalation Tier Distribution
                            </h2>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
                                <div>
                                    <div className="flex justify-between mb-1">
                                        <span className="text-danger">Critical Intrusion</span>
                                        <span className="text-text-h font-bold">{criticalCount}</span>
                                    </div>
                                    <div className="w-full h-2.5 bg-background rounded-full overflow-hidden">
                                        <div
                                            className="h-full bg-danger rounded-full"
                                            style={{ width: `${Math.min(100, (criticalCount / totalItems) * 100)}%` }}
                                        />
                                    </div>
                                </div>
                                <div>
                                    <div className="flex justify-between mb-1">
                                        <span className="text-warning">Elevated Probe</span>
                                        <span className="text-text-h font-bold">{elevatedCount}</span>
                                    </div>
                                    <div className="w-full h-2.5 bg-background rounded-full overflow-hidden">
                                        <div
                                            className="h-full bg-warning rounded-full"
                                            style={{ width: `${Math.min(100, (elevatedCount / totalItems) * 100)}%` }}
                                        />
                                    </div>
                                </div>
                            </div>
                        </section>

                        <section className="bg-surface border border-border rounded-xl overflow-hidden">
                            <div className="p-5 border-b border-border flex items-center justify-between">
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Escalated Threat Candidates
                                </h2>
                                <span className="text-xs font-mono text-muted">{escalations.length} escalated</span>
                            </div>

                            <div className="divide-y divide-border">
                                {escalations.map((esc) => (
                                    <div
                                        key={esc.id}
                                        className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs"
                                    >
                                        <div className="space-y-1">
                                            <div className="flex items-center gap-2 flex-wrap font-mono">
                                                <span
                                                    className={`px-2 py-0.5 rounded font-bold ${tierBadge(
                                                        esc.severity_tier
                                                    )}`}
                                                >
                                                    {esc.severity_tier}
                                                </span>
                                                <span className="text-primary font-semibold">
                                                    {esc.source_ip} → {esc.target_ip}:{esc.target_port}
                                                </span>
                                                <span className="text-text-h font-bold">
                                                    {esc.intrusion_probability}% ({esc.predicted_window})
                                                </span>
                                            </div>
                                            <p className="text-text-h font-medium">{esc.attack_vector}</p>
                                            <p className="text-muted">{esc.forecast_rationale}</p>
                                        </div>
                                    </div>
                                ))}
                            </div>
                        </section>
                    </div>
                )}

                {/* TAB 3: ATTACK VECTOR BASELINES */}
                {activeTab === "vectors" && (
                    <div className="space-y-6">
                        <section className="bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 space-y-4">
                            <div className="flex flex-wrap items-center justify-between gap-3">
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Attack Vector Probability Trend
                                </h2>
                                <span className="flex items-center gap-1.5 text-xs font-mono text-[#22D3EE]">
                                    <span className="w-2.5 h-2.5 rounded-full bg-[#22D3EE]" /> Avg Probability %
                                </span>
                            </div>

                            <svg viewBox={`0 0 ${trendW} ${trendH}`} className="w-full h-48">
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
                                                {Math.round(tick * maxVecProb)}%
                                            </text>
                                        </g>
                                    );
                                })}

                                {vecPts.length > 1 && (
                                    <polyline
                                        fill="none"
                                        stroke="#22D3EE"
                                        strokeWidth="2.5"
                                        strokeLinejoin="round"
                                        strokeLinecap="round"
                                        points={vecPts.map((p) => `${p.x},${p.y}`).join(" ")}
                                    />
                                )}

                                {vecPts.map((pt, i) => (
                                    <g key={i}>
                                        <circle cx={pt.x} cy={pt.y} r="4" fill="#22D3EE">
                                            <title>{`${pt.label}: ${pt.prob}% across ${pt.flows} flows`}</title>
                                        </circle>
                                        <text
                                            x={pt.x}
                                            y={trendH - 10}
                                            textAnchor="middle"
                                            fill="#64748B"
                                            fontSize="9"
                                            fontFamily="JetBrains Mono, monospace"
                                        >
                                            {pt.label.length > 18 ? `${pt.label.slice(0, 17)}…` : pt.label}
                                        </text>
                                    </g>
                                ))}
                            </svg>
                        </section>

                        <section className="bg-surface border border-border rounded-xl overflow-hidden">
                            <div className="p-5 border-b border-border flex items-center justify-between">
                                <h2 className="text-base font-heading font-semibold text-text-h">
                                    Attack Vector Baselines Table
                                </h2>
                                <span className="text-xs font-mono text-muted">
                                    {vectorBaselines.length} vectors
                                </span>
                            </div>

                            <div className="overflow-x-auto">
                                <table className="w-full text-left border-collapse">
                                    <thead>
                                        <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                                            <th className="p-3.5">Attack Vector</th>
                                            <th className="p-3.5">Proto / Port</th>
                                            <th className="p-3.5">Observed Flows</th>
                                            <th className="p-3.5">Avg Probability</th>
                                            <th className="p-3.5">Trend</th>
                                        </tr>
                                    </thead>
                                    <tbody className="divide-y divide-border text-xs font-mono">
                                        {vectorBaselines.length > 0 ? (
                                            vectorBaselines.map((vec) => (
                                                <tr key={vec.vector_key} className="hover:bg-surface-hover transition-colors">
                                                    <td className="p-3.5 text-text-h font-sans font-medium">
                                                        {vec.attack_vector}
                                                    </td>
                                                    <td className="p-3.5 text-text">
                                                        {vec.protocol}:<span className="text-muted">{vec.common_port}</span>
                                                    </td>
                                                    <td className="p-3.5 text-primary font-bold">{vec.observed_flows}</td>
                                                    <td className="p-3.5 text-warning font-bold">{vec.avg_probability}%</td>
                                                    <td className="p-3.5 text-success font-sans">{vec.trend_label}</td>
                                                </tr>
                                            ))
                                        ) : (
                                            <tr>
                                                <td colSpan={5} className="p-6 text-center text-muted">
                                                    No attack vector baselines available yet.
                                                </td>
                                            </tr>
                                        )}
                                    </tbody>
                                </table>
                            </div>
                        </section>
                    </div>
                )}

                {/* TAB 4: MITIGATION & PLAYBOOKS */}
                {activeTab === "mitigation" && (
                    <div className="space-y-6">
                        <section className="bg-surface border border-border rounded-xl overflow-hidden">
                            <div className="p-5 border-b border-border flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                                <div>
                                    <h2 className="text-base font-heading font-semibold text-text-h">
                                        Recommended Playbooks & Mitigation Actions
                                    </h2>
                                    <p className="text-xs text-muted mt-0.5">
                                        Execute containment playbooks or mark forecasts as ignored after review
                                    </p>
                                </div>

                                <select
                                    value={tierFilter}
                                    onChange={(e) => setTierFilter(e.target.value)}
                                    className="bg-background border border-border rounded-lg px-3 py-1.5 text-xs font-mono text-text-h outline-none focus:border-primary cursor-pointer self-start sm:self-auto"
                                >
                                    <option value="ALL">All Severity Tiers</option>
                                    <option value="CRITICAL_INTRUSION">Critical Intrusion</option>
                                    <option value="ELEVATED_PROBE">Elevated Probe</option>
                                    <option value="WATCHLIST">Watchlist</option>
                                </select>
                            </div>

                            <div className="divide-y divide-border">
                                {filteredMitigations.map((item) => (
                                    <div
                                        key={item.id}
                                        className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs"
                                    >
                                        <div className="space-y-1">
                                            <div className="flex items-center gap-2 flex-wrap font-mono">
                                                <span
                                                    className={`px-2 py-0.5 rounded font-bold ${tierBadge(
                                                        item.severity_tier
                                                    )}`}
                                                >
                                                    {item.severity_tier}
                                                </span>
                                                <span
                                                    className={`px-2 py-0.5 rounded font-bold ${statusBadge(
                                                        item.mitigation_status
                                                    )}`}
                                                >
                                                    {item.mitigation_status}
                                                </span>
                                                <span className="text-text-h font-semibold">
                                                    {item.source_ip} → {item.target_ip}:{item.target_port} (
                                                    {item.intrusion_probability}%)
                                                </span>
                                            </div>
                                            <p className="text-primary font-mono">{item.recommended_action}</p>
                                        </div>

                                        {item.mitigation_status === "OPEN" && (
                                            <div className="flex items-center gap-2 shrink-0 font-mono">
                                                <button
                                                    onClick={() => handleMitigationDecision(item.id, "MITIGATE")}
                                                    className="px-3 py-1.5 rounded-lg bg-success/15 text-success border border-success/30 font-semibold flex items-center gap-1 hover:bg-success/25 transition-colors cursor-pointer"
                                                >
                                                    <CheckCircle2 size={14} /> Mitigate
                                                </button>
                                                <button
                                                    onClick={() => handleMitigationDecision(item.id, "IGNORE")}
                                                    className="px-3 py-1.5 rounded-lg bg-danger/15 text-danger border border-danger/30 font-semibold flex items-center gap-1 hover:bg-danger/25 transition-colors cursor-pointer"
                                                >
                                                    <XCircle size={14} /> Ignore
                                                </button>
                                            </div>
                                        )}
                                    </div>
                                ))}
                            </div>
                        </section>
                    </div>
                )}
            </main>
        </div>
    );
}