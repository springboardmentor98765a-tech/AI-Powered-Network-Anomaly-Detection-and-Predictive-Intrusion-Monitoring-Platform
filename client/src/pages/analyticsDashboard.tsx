import React, { useCallback, useEffect, useRef, useState } from "react";
import {
    Activity,
    AlertOctagon,
    AlertTriangle,
    BarChart3,
    CheckCircle2,
    Globe,
    RefreshCw,
    ShieldAlert,
    ShieldCheck,
} from "lucide-react";
import api from "../api/axios";
import Sidebar from "../components/sidebar";

type ActiveTab = "traffic" | "threats" | "metrics" | "trends";

interface AnalyticsProtocolItem {
    protocol: string;
    flow_count: number;
    total_bytes: number;
}

interface AnalyticsHostItem {
    ip_address: string;
    role: string;
    flow_count: number;
    total_bytes: number;
    flagged_count: number;
}

interface AnalyticsDirectionItem {
    direction: string;
    flow_count: number;
    total_bytes: number;
}

interface AnalyticsCountItem {
    label: string;
    count: number;
}

interface AnalyticsSeverityCount {
    severity: string;
    count: number;
}

interface AnalyticsAttackVectorItem {
    attack_vector: string;
    count: number;
    avg_probability: number;
    max_probability: number;
}

interface AnalyticsSuspiciousSource {
    ip_address: string;
    anomaly_count: number;
    forecast_count: number;
    alert_count: number;
    max_risk_score: number;
    max_intrusion_probability: number;
}

interface AnalyticsIntrusionSummary {
    total_forecasts: number;
    critical_forecasts: number;
    elevated_forecasts: number;
    watchlist_forecasts: number;
    open_forecasts: number;
    mitigated_forecasts: number;
    ignored_forecasts: number;
    avg_probability: number;
    max_probability: number;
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

interface AnalyticsThreatIntelligence {
    total_detected_threats: number;
    critical_threats: number;
    high_risk_threats: number;
    intelligence_basis: string;
    classification_distribution: AnalyticsCountItem[];
    severity_distribution: AnalyticsSeverityCount[];
    attack_vectors: AnalyticsAttackVectorItem[];
    top_suspicious_sources: AnalyticsSuspiciousSource[];
    intrusion_summary: AnalyticsIntrusionSummary;
    reports: AlertThreatIntelItem[];
    total_reports: number;
    insights: string[];
}

interface AnalyticsSecurityMetrics {
    total_monitored_flows: number;
    normal_flows: number;
    suspicious_flows: number;
    flagged_flows: number;
    total_anomalies: number;
    dangerous_anomalies: number;
    total_forecasts: number;
    critical_forecasts: number;
    total_alerts: number;
    active_alerts: number;
    acknowledged_alerts: number;
    contained_alerts: number;
    resolved_alerts: number;
    p1_alerts: number;
    active_incidents: number;
    resolved_incidents: number;
    alert_resolution_rate_pct: number;
    anomaly_distribution: AnalyticsCountItem[];
    intrusion_distribution: AnalyticsCountItem[];
    alert_status_distribution: AnalyticsCountItem[];
}

interface AnalyticsPeriodComparison {
    previous_flows: number;
    previous_bytes: number;
    previous_flagged_flows: number;
    previous_suspicious_flows: number;
    previous_anomalies: number;
    previous_forecasts: number;
    previous_alerts: number;
    flow_change_pct: number | null;
    byte_change_pct: number | null;
    flagged_change_pct: number | null;
    suspicious_change_pct: number | null;
    anomaly_change_pct: number | null;
    forecast_change_pct: number | null;
    alert_change_pct: number | null;
}

interface AnalyticsPortItem {
    port: number;
    flow_count: number;
    flagged_count: number;
}

interface AnalyticsTimeBucket {
    bucket_label: string;
    flow_count: number;
    total_bytes: number;
    anomaly_count: number;
    suspicious_flow_count: number;
    forecast_count: number;
    alert_count: number;
}

interface AnalyticsSeverityTrendPoint {
    bucket_label: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
}

interface AnalyticsOverviewResponse {
    window: string;
    total_flows: number;
    total_bytes: number;
    flagged_flows: number;
    normal_flows: number;
    suspicious_flows: number;
    total_anomalies: number;
    dangerous_anomalies: number;
    total_forecasts: number;
    critical_forecasts: number;
    total_alerts: number;
    p1_alerts: number;
    active_incidents: number;
    protocols: AnalyticsProtocolItem[];
    top_hosts: AnalyticsHostItem[];
    top_sources: AnalyticsHostItem[];
    top_destinations: AnalyticsHostItem[];
    directions: AnalyticsDirectionItem[];
    time_series: AnalyticsTimeBucket[];
    severity_trend: AnalyticsSeverityTrendPoint[];
    top_targeted_ports: AnalyticsPortItem[];
    period_comparison: AnalyticsPeriodComparison;
    threat_intelligence: AnalyticsThreatIntelligence;
    security_metrics: AnalyticsSecurityMetrics;
}

interface ChartSeries {
    name: string;
    color: string;
    values: number[];
}

function formatBytes(bytes: number): string {
    if (!bytes || bytes <= 0) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

function MultiLineChart({
    labels,
    series,
    width = 640,
    height = 190,
}: {
    labels: string[];
    series: ChartSeries[];
    width?: number;
    height?: number;
}) {
    if (
        labels.length === 0 ||
        series.every((s) => s.values.every((v) => v === 0))
    ) {
        return (
            <div className="h-44 flex items-center justify-center text-xs font-mono text-muted">
                No telemetry recorded for this time window.
            </div>
        );
    }

    const padLeft = 48;
    const padRight = 36;
    const padTop = 24;
    const padBottom = height - 40;
    const plotW = width - padLeft - padRight;
    const plotH = padBottom - padTop;
    const maxValue = Math.max(1, ...series.flatMap((s) => s.values));

    const pointsFor = (values: number[]) =>
        values.map((val, idx) => {
            const x =
                labels.length <= 1
                    ? padLeft + plotW / 2
                    : padLeft + (idx / (labels.length - 1)) * plotW;
            const y = padBottom - (Math.max(val, 0) / maxValue) * plotH;
            return { x, y, val };
        });

    return (
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-48">
            {[0, 0.5, 1].map((tick, i) => {
                const yLine = padBottom - tick * plotH;
                return (
                    <g key={i}>
                        <line
                            x1={padLeft}
                            y1={yLine}
                            x2={width - padRight}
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
                            {Math.round(tick * maxValue)}
                        </text>
                    </g>
                );
            })}

            {series.map((s, sIdx) => {
                const pts = pointsFor(s.values);
                return (
                    <g key={sIdx}>
                        {pts.length > 1 && (
                            <polyline
                                fill="none"
                                stroke={s.color}
                                strokeWidth="2.2"
                                strokeLinejoin="round"
                                strokeLinecap="round"
                                points={pts.map((p) => `${p.x},${p.y}`).join(" ")}
                            />
                        )}
                        {pts.map((p, i) => (
                            <circle key={i} cx={p.x} cy={p.y} r="3.2" fill={s.color}>
                                <title>{`${labels[i]} — ${s.name}: ${p.val}`}</title>
                            </circle>
                        ))}
                    </g>
                );
            })}

            {labels.map((label, idx) => {
                const x =
                    labels.length <= 1
                        ? padLeft + plotW / 2
                        : padLeft + (idx / (labels.length - 1)) * plotW;
                return (
                    <text
                        key={`${label}-${idx}`}
                        x={x}
                        y={height - 12}
                        textAnchor="middle"
                        fill="#64748B"
                        fontSize="9.5"
                        fontFamily="JetBrains Mono, monospace"
                    >
                        {label}
                    </text>
                );
            })}
        </svg>
    );
}

function ChangeText({ value, previous }: { value: number | null; previous: number | string }) {
    if (value === null) {
        return (
            <span className="text-muted">
                No previous-window baseline (prev: {previous})
            </span>
        );
    }
    const sign = value > 0 ? "+" : "";
    return (
        <span className={value >= 0 ? "text-primary" : "text-muted"}>
            {sign}
            {value}% vs previous window
        </span>
    );
}

export default function AnalyticsDashboard() {
    const [activeTab, setActiveTab] = useState<ActiveTab>("traffic");
    const [windowRange, setWindowRange] = useState<string>("24h");
    const [data, setData] = useState<AnalyticsOverviewResponse | null>(null);
    const [loading, setLoading] = useState(true);
    const [liveSync, setLiveSync] = useState(true);
    const [errorMsg, setErrorMsg] = useState<string | null>(null);

    const requestSeq = useRef(0);

    const loadAnalytics = useCallback(async (range: string, silent = false) => {
        const seq = ++requestSeq.current;
        if (!silent) {
            setLoading(true);
            setErrorMsg(null);
        }
        try {
            const res = await api.get<AnalyticsOverviewResponse>("/analytics/overview", {
                params: { window: range },
            });
            if (seq !== requestSeq.current) return;
            setData(res.data);
            setErrorMsg(null);
        } catch (err: any) {
            if (seq !== requestSeq.current) return;
            setErrorMsg(
                err.response?.data?.detail || "Failed to load analytics dashboard."
            );
        } finally {
            if (seq === requestSeq.current && !silent) setLoading(false);
        }
    }, []);

    useEffect(() => {
        const timer = setTimeout(() => {
            void loadAnalytics(windowRange, false);
        }, 0);
        return () => clearTimeout(timer);
    }, [windowRange, loadAnalytics]);

    useEffect(() => {
        if (!liveSync) return;
        const timer = setInterval(() => {
            loadAnalytics(windowRange, true);
        }, 10000);
        return () => clearInterval(timer);
    }, [liveSync, windowRange, loadAnalytics]);

    const totalFlows = data?.total_flows ?? 0;
    const totalBytes = data?.total_bytes ?? 0;
    const flaggedFlows = data?.flagged_flows ?? 0;
    const normalFlows = data?.normal_flows ?? 0;
    const suspiciousFlows = data?.suspicious_flows ?? 0;
    const totalAnomalies = data?.total_anomalies ?? 0;
    const totalForecasts = data?.total_forecasts ?? 0;
    const totalAlerts = data?.total_alerts ?? 0;
    const activeIncidents = data?.active_incidents ?? 0;
    const protocols = data?.protocols ?? [];
    const topHosts = data?.top_hosts ?? [];
    const topSources = data?.top_sources ?? [];
    const topDestinations = data?.top_destinations ?? [];
    const directions = data?.directions ?? [];
    const timeSeries = data?.time_series ?? [];
    const severityTrend = data?.severity_trend ?? [];
    const topTargetedPorts = data?.top_targeted_ports ?? [];
    const comparison = data?.period_comparison;
    const threatIntel = data?.threat_intelligence;
    const securityMetrics = data?.security_metrics;
    const hasAnyData =
        totalFlows + totalAnomalies + totalForecasts + totalAlerts > 0;

    const tabs: {
        id: ActiveTab;
        label: string;
        icon: React.ReactNode;
        count: number;
    }[] = [
            {
                id: "traffic",
                label: "Traffic Analytics",
                icon: <Activity size={16} />,
                count: totalFlows,
            },
            {
                id: "threats",
                label: "Threat Intelligence Reports",
                icon: <ShieldAlert size={16} />,
                count: threatIntel?.total_detected_threats ?? 0,
            },
            {
                id: "metrics",
                label: "Security Metrics",
                icon: <AlertOctagon size={16} />,
                count: totalAlerts,
            },
            {
                id: "trends",
                label: "Attack Trend Monitoring",
                icon: <Globe size={16} />,
                count: timeSeries.filter(
                    (b) =>
                        b.flow_count + b.anomaly_count + b.forecast_count + b.alert_count > 0
                ).length,
            },
        ];

    // Overview bar chart items (existing layout)
    const maxMetricVal = Math.max(
        totalFlows,
        flaggedFlows,
        totalAnomalies,
        totalForecasts,
        totalAlerts,
        activeIncidents,
        1
    );
    const commonBarItems = [
        {
            name: "Flows",
            short: "Flows",
            valueText: `${totalFlows}`,
            pct: totalFlows ? Math.max(8, Math.round((totalFlows / maxMetricVal) * 100)) : 0,
            hex: "#22D3EE",
        },
        {
            name: "Flagged",
            short: "Flagged",
            valueText: `${flaggedFlows}`,
            pct: flaggedFlows ? Math.max(8, Math.round((flaggedFlows / maxMetricVal) * 100)) : 0,
            hex: "#F59E0B",
        },
        {
            name: "Anomalies",
            short: "Anom",
            valueText: `${totalAnomalies}`,
            pct: totalAnomalies ? Math.max(8, Math.round((totalAnomalies / maxMetricVal) * 100)) : 0,
            hex: "#F43F5E",
        },
        {
            name: "Forecasts",
            short: "Pred",
            valueText: `${totalForecasts}`,
            pct: totalForecasts ? Math.max(8, Math.round((totalForecasts / maxMetricVal) * 100)) : 0,
            hex: "#22D3EE",
        },
        {
            name: "Alerts",
            short: "Alerts",
            valueText: `${totalAlerts}`,
            pct: totalAlerts ? Math.max(8, Math.round((totalAlerts / maxMetricVal) * 100)) : 0,
            hex: "#F59E0B",
        },
        {
            name: "Incidents",
            short: "Inc",
            valueText: `${activeIncidents}`,
            pct: activeIncidents ? Math.max(8, Math.round((activeIncidents / maxMetricVal) * 100)) : 0,
            hex: "#10B981",
        },
    ];

    // Protocol donut
    const piePalette = ["#22D3EE", "#F59E0B", "#F43F5E", "#10B981"];
    const pieSlices = protocols.slice(0, 4).map((p, idx) => ({
        label: p.protocol,
        count: p.flow_count,
        hex: piePalette[idx % piePalette.length],
        textClass:
            idx === 0
                ? "text-primary"
                : idx === 1
                    ? "text-warning"
                    : idx === 2
                        ? "text-danger"
                        : "text-success",
    }));
    const pieTotal = Math.max(
        pieSlices.reduce((sum, s) => sum + s.count, 0),
        1
    );
    const pieRadius = 42;
    const pieCircumference = 2 * Math.PI * pieRadius;
    const pieSegments = pieSlices.map((sl, idx) => {
        const prevCount = pieSlices
            .slice(0, idx)
            .reduce((sum, prev) => sum + prev.count, 0);
        const segLen = (sl.count / pieTotal) * pieCircumference;
        return {
            ...sl,
            dashArray: `${segLen} ${pieCircumference}`,
            dashOffset: -((prevCount / pieTotal) * pieCircumference),
        };
    });

    const barSvgW = 560;
    const barSvgH = 185;
    const barTop = 22;
    const barBottom = 152;
    const barPlotH = barBottom - barTop;
    const barLeft = 24;
    const barRight = 536;
    const barSlotW = (barRight - barLeft) / commonBarItems.length;

    const labels = timeSeries.map((b) => b.bucket_label);
    const maxDirectionFlows = Math.max(
        ...directions.map((d) => d.flow_count),
        1
    );
    const maxPortFlows = Math.max(...topTargetedPorts.map((p) => p.flow_count), 1);
    const maxVectorCount = Math.max(
        ...(threatIntel?.attack_vectors.map((v) => v.count) ?? []),
        1
    );

    const hasPositiveCounts = (items: { count: number }[]) =>
        items.some((item) => item.count > 0);

    const renderDistributionBars = (
        items: { label: string; count: number }[],
        colorClass = "bg-primary"
    ) => {
        const maxCount = Math.max(...items.map((i) => i.count), 1);
        return (
            <div className="space-y-2.5">
                {items.map((item) => (
                    <div key={item.label} className="space-y-1">
                        <div className="flex items-center justify-between text-xs font-mono">
                            <span className="text-text-h">{item.label}</span>
                            <span className="text-muted">{item.count}</span>
                        </div>
                        <div className="w-full h-2 bg-background rounded-full overflow-hidden">
                            <div
                                className={`h-full ${colorClass} rounded-full`}
                                style={{ width: `${(item.count / maxCount) * 100}%` }}
                            />
                        </div>
                    </div>
                ))}
            </div>
        );
    };

    return (
        <div className="min-h-screen bg-background text-text flex">
            <Sidebar />
            <main className="flex-1 p-8 overflow-y-auto space-y-6">
                <header className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-border">
                    <div>
                        <h1 className="text-2xl font-bold font-heading text-text-h flex items-center gap-2.5">
                            <BarChart3 className="text-primary" size={24} /> Analytics Dashboard
                        </h1>
                        <p className="text-sm text-muted mt-1">
                            Cross-module telemetry rollup linking Network Flows (M2) with Anomalies, Forecasts & Alerts
                        </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2.5 self-start">
                        <select
                            value={windowRange}
                            onChange={(e) => setWindowRange(e.target.value)}
                            className="bg-surface border border-border rounded-lg px-3 py-2 text-xs font-mono text-text-h outline-none focus:border-primary cursor-pointer"
                        >
                            <option value="1h">Last 1 Hour</option>
                            <option value="6h">Last 6 Hours</option>
                            <option value="24h">Last 24 Hours</option>
                            <option value="7d">Last 7 Days</option>
                            <option value="all">All Telemetry</option>
                        </select>

                        <button
                            onClick={() => setLiveSync((prev) => !prev)}
                            className={`px-3 py-2 rounded-lg border text-xs font-mono font-semibold flex items-center gap-2 transition-colors cursor-pointer ${liveSync
                                ? "bg-success/15 border-success/30 text-success"
                                : "bg-surface border-border text-muted hover:text-text-h"
                                }`}
                        >
                            <span
                                className={`w-2 h-2 rounded-full ${liveSync ? "bg-success animate-pulse" : "bg-muted"
                                    }`}
                            />
                            {liveSync ? "Live Sync: ON" : "Live Sync: OFF"}
                        </button>

                        <button
                            onClick={() => loadAnalytics(windowRange, false)}
                            className="px-4 py-2 rounded-lg bg-surface border border-border text-text-h font-semibold text-xs flex items-center gap-2 hover:bg-surface-hover transition-colors cursor-pointer"
                        >
                            <RefreshCw
                                size={15}
                                className={loading ? "animate-spin text-primary" : "text-primary"}
                            />
                            Refresh
                        </button>
                    </div>
                </header>

                {errorMsg && (
                    <div className="p-3.5 rounded-lg bg-danger/10 border border-danger/30 text-danger text-xs font-mono">
                        {errorMsg}
                    </div>
                )}

                {data && !hasAnyData && (
                    <div className="p-3.5 rounded-lg bg-warning/10 border border-warning/30 text-warning text-xs font-mono">
                        No telemetry recorded in the selected window ({data.window}). Showing accurate
                        zero/empty results for this window; no all-time fallback is applied.
                    </div>
                )}

                {!data && loading && (
                    <div className="bg-surface border border-border rounded-xl p-8 text-center text-xs font-mono text-muted">
                        Loading analytics telemetry...
                    </div>
                )}

                {!data && !loading && (
                    <div className="bg-surface border border-border rounded-xl p-8 text-center text-xs font-mono text-muted">
                        {errorMsg ? "Analytics telemetry unavailable." : "No analytics telemetry available for the selected window."}
                    </div>
                )}

                {data && (
                    <>
                        {/* SIDE-BY-SIDE OVERVIEW BAR & PIE CHARTS */}
                        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                            <div className="lg:col-span-7 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
                                <div className="flex flex-wrap items-center justify-between gap-3">
                                    <h2 className="text-base font-heading font-semibold text-text-h">
                                        Cross-Module Telemetry Metrics (Bar Chart)
                                    </h2>
                                    <div className="flex items-center gap-4 text-xs font-mono">
                                        <span className="flex items-center gap-1.5 text-[#22D3EE]">
                                            <span className="w-2.5 h-2.5 rounded-full bg-[#22D3EE]" /> Flows / Pred
                                        </span>
                                        <span className="flex items-center gap-1.5 text-[#F59E0B]">
                                            <span className="w-2.5 h-2.5 rounded-full bg-[#F59E0B]" /> Flagged / Alerts
                                        </span>
                                        <span className="flex items-center gap-1.5 text-[#F43F5E]">
                                            <span className="w-2.5 h-2.5 rounded-full bg-[#F43F5E]" /> Anomalies
                                        </span>
                                    </div>
                                </div>

                                {hasAnyData ? (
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
                                ) : (
                                    <div className="h-44 flex items-center justify-center text-xs font-mono text-muted">
                                        No telemetry recorded in this window.
                                    </div>
                                )}
                            </div>

                            <div className="lg:col-span-5 bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 flex flex-col justify-between gap-4">
                                <div className="flex items-center justify-between">
                                    <h2 className="text-base font-heading font-semibold text-text-h">
                                        Protocol Distribution (Pie)
                                    </h2>
                                    <span className="text-xs font-mono text-muted">
                                        {formatBytes(totalBytes)}
                                    </span>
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
                                            {pieSegments.map((sl) => (
                                                <circle
                                                    key={sl.label}
                                                    cx="56"
                                                    cy="56"
                                                    r={pieRadius}
                                                    fill="transparent"
                                                    stroke={sl.hex}
                                                    strokeWidth="15"
                                                    strokeDasharray={sl.dashArray}
                                                    strokeDashoffset={sl.dashOffset}
                                                />
                                            ))}
                                        </svg>
                                        <div className="absolute text-center font-mono">
                                            <p className="text-base font-bold text-text-h">{totalFlows}</p>
                                            <p className="text-[10px] text-muted">Flows</p>
                                        </div>
                                    </div>

                                    <div className="flex-1 w-full space-y-2.5 text-xs font-mono">
                                        {pieSlices.length > 0 ? (
                                            pieSlices.map((sl) => {
                                                const pctValue = Math.round((sl.count / pieTotal) * 100);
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
                                                            {sl.count} ({pctValue}%)
                                                        </span>
                                                    </div>
                                                );
                                            })
                                        ) : (
                                            <p className="text-muted">No protocol telemetry yet.</p>
                                        )}
                                    </div>
                                </div>
                            </div>
                        </section>

                        {/* TABS */}
                        <div
                            role="tablist"
                            aria-label="Analytics Sub-Sections"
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

                        {/* TAB 1: TRAFFIC ANALYTICS */}
                        {activeTab === "traffic" && (
                            <div className="space-y-6">
                                <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 text-xs font-mono">
                                    <div className="bg-surface border border-border rounded-xl p-5 space-y-1.5">
                                        <p className="text-muted uppercase">Total Network Flows</p>
                                        <p className="text-2xl font-bold text-text-h">{totalFlows.toLocaleString()}</p>
                                        <p><ChangeText value={comparison?.flow_change_pct ?? null} previous={comparison?.previous_flows ?? 0} /></p>
                                    </div>
                                    <div className="bg-surface border border-border rounded-xl p-5 space-y-1.5">
                                        <p className="text-muted uppercase">Total Traffic Volume</p>
                                        <p className="text-2xl font-bold text-text-h">{formatBytes(totalBytes)}</p>
                                        <p><ChangeText value={comparison?.byte_change_pct ?? null} previous={comparison?.previous_bytes ?? 0} /></p>
                                    </div>
                                    <div className="bg-surface border border-border rounded-xl p-5 space-y-1.5">
                                        <p className="text-muted uppercase">Normal Flows</p>
                                        <p className="text-2xl font-bold text-success">{normalFlows.toLocaleString()}</p>
                                        <p className="text-muted">
                                            {totalFlows > 0 ? `${Math.round((normalFlows / totalFlows) * 100)}% of window flows` : "No flows in window"}
                                        </p>
                                    </div>
                                    <div className="bg-surface border border-border rounded-xl p-5 space-y-1.5">
                                        <p className="text-muted uppercase">Suspicious Flows (Status)</p>
                                        <p className="text-2xl font-bold text-danger">{suspiciousFlows.toLocaleString()}</p>
                                        <p>
                                            <ChangeText
                                                value={comparison?.suspicious_change_pct ?? null}
                                                previous={comparison?.previous_suspicious_flows ?? 0}
                                            />
                                        </p>
                                        <p className="text-muted">
                                            {flaggedFlows.toLocaleString()} heuristically flagged
                                        </p>
                                    </div>
                                </section>

                                <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <div className="flex items-center justify-between">
                                            <h2 className="text-base font-heading font-semibold text-text-h">
                                                Normal vs Suspicious Traffic
                                            </h2>
                                            <span className="text-xs font-mono text-muted">{totalFlows} flows</span>
                                        </div>
                                        {totalFlows > 0 ? (
                                            <div className="space-y-3 text-xs font-mono">
                                                <div className="flex h-3 rounded-full overflow-hidden bg-background">
                                                    <div
                                                        className="h-full bg-success"
                                                        style={{ width: `${(normalFlows / totalFlows) * 100}%` }}
                                                        title={`Normal: ${normalFlows}`}
                                                    />
                                                    <div
                                                        className="h-full bg-danger"
                                                        style={{ width: `${(suspiciousFlows / totalFlows) * 100}%` }}
                                                        title={`Suspicious: ${suspiciousFlows}`}
                                                    />
                                                </div>
                                                <div className="flex items-center justify-between">
                                                    <span className="flex items-center gap-2 text-text-h">
                                                        <span className="w-2.5 h-2.5 rounded-full bg-success inline-block" />
                                                        Normal: {normalFlows}
                                                    </span>
                                                    <span className="flex items-center gap-2 text-text-h">
                                                        <span className="w-2.5 h-2.5 rounded-full bg-danger inline-block" />
                                                        Suspicious: {suspiciousFlows}
                                                    </span>
                                                </div>
                                            </div>
                                        ) : (
                                            <p className="text-xs font-mono text-muted">No flow telemetry in this window.</p>
                                        )}
                                    </div>

                                    <div className="lg:col-span-2 bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Traffic Direction Distribution
                                        </h2>
                                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                                            {directions.map((d) => (
                                                <div key={d.direction} className="bg-background border border-border rounded-lg p-4 space-y-2 text-xs font-mono">
                                                    <div className="flex justify-between">
                                                        <span className="text-primary font-semibold">{d.direction}</span>
                                                        <span className="text-muted">
                                                            {totalFlows > 0 ? `${Math.round((d.flow_count / totalFlows) * 100)}%` : "0%"}
                                                        </span>
                                                    </div>
                                                    <p className="text-lg font-bold text-text-h">{d.flow_count}</p>
                                                    <p className="text-muted">{formatBytes(d.total_bytes)}</p>
                                                    <div className="w-full h-1.5 bg-surface rounded-full overflow-hidden">
                                                        <div
                                                            className="h-full bg-primary rounded-full"
                                                            style={{ width: `${(d.flow_count / maxDirectionFlows) * 100}%` }}
                                                        />
                                                    </div>
                                                </div>
                                            ))}
                                        </div>
                                    </div>
                                </section>

                                <section className="bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 space-y-4">
                                    <div className="flex flex-wrap items-center justify-between gap-3">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Traffic Volume Over Time (Bytes)
                                        </h2>
                                        <span className="flex items-center gap-1.5 text-xs font-mono text-[#22D3EE]">
                                            <span className="w-2.5 h-2.5 rounded-full bg-[#22D3EE]" /> Bytes per bucket
                                        </span>
                                    </div>
                                    <MultiLineChart
                                        labels={labels}
                                        series={[
                                            {
                                                name: "Bytes",
                                                color: "#22D3EE",
                                                values: timeSeries.map((b) => b.total_bytes),
                                            },
                                        ]}
                                    />
                                </section>

                                <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                                    <div className="bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 space-y-4">
                                        <div className="flex flex-wrap items-center justify-between gap-3">
                                            <h2 className="text-base font-heading font-semibold text-text-h">
                                                Flow Volume vs. Anomaly Trend
                                            </h2>
                                            <div className="flex items-center gap-3 text-xs font-mono">
                                                <span className="text-[#22D3EE]">Flows</span>
                                                <span className="text-[#F59E0B]">Suspicious</span>
                                                <span className="text-[#F43F5E]">Anomalies</span>
                                            </div>
                                        </div>
                                        <MultiLineChart
                                            labels={labels}
                                            series={[
                                                {
                                                    name: "Flows",
                                                    color: "#22D3EE",
                                                    values: timeSeries.map((b) => b.flow_count),
                                                },
                                                {
                                                    name: "Suspicious flows",
                                                    color: "#F59E0B",
                                                    values: timeSeries.map((b) => b.suspicious_flow_count),
                                                },
                                                {
                                                    name: "Anomalies",
                                                    color: "#F43F5E",
                                                    values: timeSeries.map((b) => b.anomaly_count),
                                                },
                                            ]}
                                            height={210}
                                        />
                                    </div>

                                    <div className="bg-surface border border-border rounded-xl overflow-hidden">
                                        <div className="p-5 border-b border-border flex items-center justify-between">
                                            <h2 className="text-base font-heading font-semibold text-text-h">
                                                Protocol Breakdown
                                            </h2>
                                            <span className="text-xs font-mono text-muted">{protocols.length} protocols</span>
                                        </div>
                                        <div className="overflow-x-auto">
                                            <table className="w-full text-left border-collapse">
                                                <thead>
                                                    <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                                                        <th className="p-3.5">Protocol</th>
                                                        <th className="p-3.5">Flow Count</th>
                                                        <th className="p-3.5">Total Bytes</th>
                                                    </tr>
                                                </thead>
                                                <tbody className="divide-y divide-border text-xs font-mono">
                                                    {protocols.length > 0 ? protocols.map((p) => (
                                                        <tr key={p.protocol} className="hover:bg-surface-hover transition-colors">
                                                            <td className="p-3.5 text-primary font-bold">{p.protocol}</td>
                                                            <td className="p-3.5 text-text-h">{p.flow_count}</td>
                                                            <td className="p-3.5 text-muted">{formatBytes(p.total_bytes)}</td>
                                                        </tr>
                                                    )) : (
                                                        <tr>
                                                            <td colSpan={3} className="p-5 text-center text-muted">
                                                                No protocol telemetry in this window.
                                                            </td>
                                                        </tr>
                                                    )}
                                                </tbody>
                                            </table>
                                        </div>
                                    </div>
                                </section>

                                <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                                    {[
                                        { title: "Top Source IPs", rows: topSources },
                                        { title: "Top Destination IPs", rows: topDestinations },
                                    ].map((block) => (
                                        <div key={block.title} className="bg-surface border border-border rounded-xl overflow-hidden">
                                            <div className="p-5 border-b border-border flex items-center justify-between">
                                                <h2 className="text-base font-heading font-semibold text-text-h">{block.title}</h2>
                                                <span className="text-xs font-mono text-muted">{block.rows.length} hosts</span>
                                            </div>
                                            <div className="overflow-x-auto">
                                                <table className="w-full text-left border-collapse">
                                                    <thead>
                                                        <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                                                            <th className="p-3.5">IP Address</th>
                                                            <th className="p-3.5">Flows</th>
                                                            <th className="p-3.5">Flagged</th>
                                                            <th className="p-3.5">Volume</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody className="divide-y divide-border text-xs font-mono">
                                                        {block.rows.length > 0 ? block.rows.map((h) => (
                                                            <tr key={`${h.role}-${h.ip_address}`} className="hover:bg-surface-hover transition-colors">
                                                                <td className="p-3.5 text-primary font-semibold">{h.ip_address}</td>
                                                                <td className="p-3.5 text-text">{h.flow_count}</td>
                                                                <td className="p-3.5 text-danger font-bold">{h.flagged_count}</td>
                                                                <td className="p-3.5 text-muted">{formatBytes(h.total_bytes)}</td>
                                                            </tr>
                                                        )) : (
                                                            <tr>
                                                                <td colSpan={4} className="p-5 text-center text-muted">
                                                                    No host telemetry in this window.
                                                                </td>
                                                            </tr>
                                                        )}
                                                    </tbody>
                                                </table>
                                            </div>
                                        </div>
                                    ))}
                                </section>

                                <section className="bg-surface border border-border rounded-xl overflow-hidden">
                                    <div className="p-5 border-b border-border flex items-center justify-between">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Top Flagged & High-Activity Endpoints
                                        </h2>
                                        <span className="text-xs font-mono text-muted">{topHosts.length} hosts</span>
                                    </div>

                                    <div className="overflow-x-auto">
                                        <table className="w-full text-left border-collapse">
                                            <thead>
                                                <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                                                    <th className="p-3.5">IP Address</th>
                                                    <th className="p-3.5">Role</th>
                                                    <th className="p-3.5">Flows</th>
                                                    <th className="p-3.5">Flagged</th>
                                                    <th className="p-3.5">Volume</th>
                                                </tr>
                                            </thead>
                                            <tbody className="divide-y divide-border text-xs font-mono">
                                                {topHosts.length > 0 ? topHosts.map((h) => (
                                                    <tr key={`${h.role}-${h.ip_address}`} className="hover:bg-surface-hover transition-colors">
                                                        <td className="p-3.5 text-primary font-semibold">{h.ip_address}</td>
                                                        <td className="p-3.5 text-text-h">{h.role}</td>
                                                        <td className="p-3.5 text-text">{h.flow_count}</td>
                                                        <td className="p-3.5 text-danger font-bold">{h.flagged_count}</td>
                                                        <td className="p-3.5 text-muted">{formatBytes(h.total_bytes)}</td>
                                                    </tr>
                                                )) : (
                                                    <tr>
                                                        <td colSpan={5} className="p-5 text-center text-muted">
                                                            No endpoint telemetry in this window.
                                                        </td>
                                                    </tr>
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                </section>
                            </div>
                        )}

                        {/* TAB 2: THREAT INTELLIGENCE REPORTS */}
                        {activeTab === "threats" && (
                            <div className="space-y-6">
                                <div className="p-3.5 rounded-lg bg-primary/10 border border-primary/20 text-xs font-mono text-text-h">
                                    <span className="text-primary font-semibold">Heuristic telemetry basis:</span>{" "}
                                    All threat intelligence below is derived from internal anomaly, intrusion forecast and alert records.
                                    No external threat intelligence feeds are integrated; source IPs are not claimed malicious.
                                </div>

                                <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 text-xs font-mono">
                                    <div className="bg-surface border border-border rounded-xl p-5 space-y-1.5">
                                        <p className="text-muted uppercase">Total Detected Threats</p>
                                        <p className="text-2xl font-bold text-text-h">{threatIntel?.total_detected_threats ?? 0}</p>
                                        <p className="text-muted">Anomaly + intrusion forecast records</p>
                                    </div>
                                    <div className="bg-surface border border-border rounded-xl p-5 space-y-1.5">
                                        <p className="text-muted uppercase">Critical Threats</p>
                                        <p className="text-2xl font-bold text-danger">{threatIntel?.critical_threats ?? 0}</p>
                                        <p className="text-muted">Critical detection records</p>
                                    </div>
                                    <div className="bg-surface border border-border rounded-xl p-5 space-y-1.5">
                                        <p className="text-muted uppercase">High-Risk Threats</p>
                                        <p className="text-2xl font-bold text-warning">{threatIntel?.high_risk_threats ?? 0}</p>
                                        <p className="text-muted">High severity detection records</p>
                                    </div>
                                    <div className="bg-surface border border-border rounded-xl p-5 space-y-1.5">
                                        <p className="text-muted uppercase">Analyst Suspicious Reports</p>
                                        <p className="text-2xl font-bold text-primary">{threatIntel?.total_reports ?? 0}</p>
                                        <p className="text-muted">Escalations submitted in window</p>
                                    </div>
                                </section>

                                <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Threat Classification Distribution
                                        </h2>
                                        {hasPositiveCounts(threatIntel?.classification_distribution ?? [])
                                            ? renderDistributionBars(threatIntel?.classification_distribution ?? [], "bg-danger")
                                            : <p className="text-xs font-mono text-muted">No anomaly classifications in this window.</p>}
                                    </div>
                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Threat Severity Distribution
                                        </h2>
                                        {hasPositiveCounts(threatIntel?.severity_distribution ?? []) ? (
                                            <div className="space-y-2.5">
                                                {(threatIntel?.severity_distribution ?? []).map((item) => {
                                                    const maxSev = Math.max(
                                                        ...(threatIntel?.severity_distribution.map((s) => s.count) ?? [1]),
                                                        1
                                                    );
                                                    const barColor =
                                                        item.severity === "Critical"
                                                            ? "bg-danger"
                                                            : item.severity === "High"
                                                                ? "bg-warning"
                                                                : item.severity === "Medium"
                                                                    ? "bg-primary"
                                                                    : "bg-success";
                                                    return (
                                                        <div key={item.severity} className="space-y-1">
                                                            <div className="flex items-center justify-between text-xs font-mono">
                                                                <span className="text-text-h">{item.severity}</span>
                                                                <span className="text-muted">{item.count}</span>
                                                            </div>
                                                            <div className="w-full h-2 bg-background rounded-full overflow-hidden">
                                                                <div
                                                                    className={`h-full ${barColor} rounded-full`}
                                                                    style={{ width: `${(item.count / maxSev) * 100}%` }}
                                                                />
                                                            </div>
                                                        </div>
                                                    );
                                                })}
                                            </div>
                                        ) : (
                                            <p className="text-xs font-mono text-muted">No severity records in this window.</p>
                                        )}
                                    </div>
                                </section>

                                <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Most Common Attack Vectors
                                        </h2>
                                        {(threatIntel?.attack_vectors.length ?? 0) > 0 ? (
                                            <div className="space-y-3 text-xs font-mono">
                                                {(threatIntel?.attack_vectors ?? []).slice(0, 8).map((v) => (
                                                    <div key={v.attack_vector} className="space-y-1.5">
                                                        <div className="flex items-center justify-between gap-2">
                                                            <span className="text-text-h">{v.attack_vector}</span>
                                                            <span className="text-muted whitespace-nowrap">
                                                                {v.count} · avg {v.avg_probability}% · max {v.max_probability}%
                                                            </span>
                                                        </div>
                                                        <div className="w-full h-2 bg-background rounded-full overflow-hidden">
                                                            <div
                                                                className="h-full bg-primary rounded-full"
                                                                style={{ width: `${(v.count / maxVectorCount) * 100}%` }}
                                                            />
                                                        </div>
                                                    </div>
                                                ))}
                                            </div>
                                        ) : (
                                            <p className="text-xs font-mono text-muted">No intrusion forecast vectors in this window.</p>
                                        )}
                                    </div>

                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Intrusion Prediction Summary
                                        </h2>
                                        <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs font-mono">
                                            {[
                                                { label: "Total Forecasts", value: threatIntel?.intrusion_summary.total_forecasts ?? 0, cls: "text-text-h" },
                                                { label: "Critical", value: threatIntel?.intrusion_summary.critical_forecasts ?? 0, cls: "text-danger" },
                                                { label: "Elevated", value: threatIntel?.intrusion_summary.elevated_forecasts ?? 0, cls: "text-warning" },
                                                { label: "Watchlist", value: threatIntel?.intrusion_summary.watchlist_forecasts ?? 0, cls: "text-primary" },
                                                { label: "Open", value: threatIntel?.intrusion_summary.open_forecasts ?? 0, cls: "text-warning" },
                                                { label: "Mitigated", value: threatIntel?.intrusion_summary.mitigated_forecasts ?? 0, cls: "text-success" },
                                                { label: "Ignored", value: threatIntel?.intrusion_summary.ignored_forecasts ?? 0, cls: "text-muted" },
                                                { label: "Avg Probability", value: `${threatIntel?.intrusion_summary.avg_probability ?? 0}%`, cls: "text-text-h" },
                                                { label: "Max Probability", value: `${threatIntel?.intrusion_summary.max_probability ?? 0}%`, cls: "text-danger" },
                                            ].map((box) => (
                                                <div key={box.label} className="bg-background border border-border rounded-lg p-3.5">
                                                    <p className="text-muted">{box.label}</p>
                                                    <p className={`text-lg font-bold mt-1 ${box.cls}`}>{box.value}</p>
                                                </div>
                                            ))}
                                        </div>
                                    </div>
                                </section>

                                <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                                    <div className="bg-surface border border-border rounded-xl overflow-hidden">
                                        <div className="p-5 border-b border-border flex items-center justify-between">
                                            <h2 className="text-base font-heading font-semibold text-text-h">
                                                Top Suspicious Source IPs
                                            </h2>
                                            <span className="text-xs font-mono text-muted">
                                                {threatIntel?.top_suspicious_sources.length ?? 0} hosts
                                            </span>
                                        </div>
                                        <div className="overflow-x-auto">
                                            <table className="w-full text-left border-collapse">
                                                <thead>
                                                    <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                                                        <th className="p-3.5">Source IP</th>
                                                        <th className="p-3.5">Anomalies</th>
                                                        <th className="p-3.5">Forecasts</th>
                                                        <th className="p-3.5">Alerts</th>
                                                        <th className="p-3.5">Max Risk</th>
                                                        <th className="p-3.5">Max Prob.</th>
                                                    </tr>
                                                </thead>
                                                <tbody className="divide-y divide-border text-xs font-mono">
                                                    {(threatIntel?.top_suspicious_sources.length ?? 0) > 0 ? (
                                                        threatIntel?.top_suspicious_sources.map((s) => (
                                                            <tr key={s.ip_address} className="hover:bg-surface-hover transition-colors">
                                                                <td className="p-3.5 text-primary font-semibold">{s.ip_address}</td>
                                                                <td className="p-3.5 text-text-h">{s.anomaly_count}</td>
                                                                <td className="p-3.5 text-text">{s.forecast_count}</td>
                                                                <td className="p-3.5 text-warning">{s.alert_count}</td>
                                                                <td className="p-3.5 text-danger font-bold">{s.max_risk_score}/100</td>
                                                                <td className="p-3.5 text-warning">{s.max_intrusion_probability}%</td>
                                                            </tr>
                                                        ))
                                                    ) : (
                                                        <tr>
                                                            <td colSpan={6} className="p-5 text-center text-muted">
                                                                No suspicious source activity in this window.
                                                            </td>
                                                        </tr>
                                                    )}
                                                </tbody>
                                            </table>
                                        </div>
                                    </div>

                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Derived Security Insights
                                        </h2>
                                        <ul className="space-y-2.5 text-xs font-mono text-text">
                                            {(threatIntel?.insights ?? []).map((insight, idx) => (
                                                <li key={idx} className="flex items-start gap-2">
                                                    <span className="text-primary mt-0.5">▸</span>
                                                    <span>{insight}</span>
                                                </li>
                                            ))}
                                        </ul>
                                    </div>
                                </section>

                                <section className="bg-surface border border-border rounded-xl overflow-hidden">
                                    <div className="p-5 border-b border-border flex items-center justify-between">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Analyst Threat Intelligence Reports
                                        </h2>
                                        <span className="text-xs font-mono text-muted">
                                            {threatIntel?.total_reports ?? 0} reports
                                        </span>
                                    </div>
                                    <div className="overflow-x-auto">
                                        <table className="w-full text-left border-collapse">
                                            <thead>
                                                <tr className="bg-background border-b border-border text-[11px] font-mono text-muted uppercase">
                                                    <th className="p-3.5">Source → Destination</th>
                                                    <th className="p-3.5">Severity</th>
                                                    <th className="p-3.5">Status</th>
                                                    <th className="p-3.5">Clearance Violation</th>
                                                    <th className="p-3.5">Reason</th>
                                                </tr>
                                            </thead>
                                            <tbody className="divide-y divide-border text-xs font-mono">
                                                {(threatIntel?.reports.length ?? 0) > 0 ? (
                                                    threatIntel?.reports.map((rep) => (
                                                        <tr key={rep.id} className="hover:bg-surface-hover transition-colors">
                                                            <td className="p-3.5 text-primary font-semibold whitespace-nowrap">
                                                                {rep.source_ip} → {rep.destination_ip}
                                                            </td>
                                                            <td className="p-3.5">
                                                                <span className={`px-2 py-0.5 rounded font-bold ${rep.severity === "Critical" || rep.severity === "High"
                                                                    ? "bg-danger/15 text-danger border border-danger/30"
                                                                    : "bg-warning/15 text-warning border border-warning/30"
                                                                    }`}>
                                                                    {rep.severity}
                                                                </span>
                                                            </td>
                                                            <td className="p-3.5 text-text-h">{rep.status}</td>
                                                            <td className="p-3.5 text-muted">{rep.clearance_violation}</td>
                                                            <td className="p-3.5 text-text max-w-md">{rep.reason}</td>
                                                        </tr>
                                                    ))
                                                ) : (
                                                    <tr>
                                                        <td colSpan={5} className="p-5 text-center text-muted">
                                                            No threat intelligence reports submitted in this window.
                                                        </td>
                                                    </tr>
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                </section>
                            </div>
                        )}

                        {/* TAB 3: SECURITY METRICS */}
                        {activeTab === "metrics" && (
                            <div className="space-y-6">
                                <section className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-4 gap-4 text-xs font-mono">
                                    {[
                                        { label: "Total Monitored Flows", value: securityMetrics?.total_monitored_flows ?? 0, cls: "text-text-h" },
                                        { label: "Normal Flows", value: securityMetrics?.normal_flows ?? 0, cls: "text-success" },
                                        { label: "Suspicious Flows", value: securityMetrics?.suspicious_flows ?? 0, cls: "text-danger" },
                                        { label: "Flagged Flows", value: securityMetrics?.flagged_flows ?? 0, cls: "text-warning" },
                                        { label: "Threat Detections", value: securityMetrics?.total_anomalies ?? 0, cls: "text-text-h" },
                                        { label: "Dangerous Anomalies", value: securityMetrics?.dangerous_anomalies ?? 0, cls: "text-danger" },
                                        { label: "Total Forecasts", value: securityMetrics?.total_forecasts ?? 0, cls: "text-text-h" },
                                        { label: "Critical Threats", value: threatIntel?.critical_threats ?? 0, cls: "text-danger" },
                                        { label: "Total Alerts", value: securityMetrics?.total_alerts ?? 0, cls: "text-text-h" },
                                        { label: "Active Alerts", value: securityMetrics?.active_alerts ?? 0, cls: "text-warning" },
                                        { label: "P1 Priority Alerts", value: securityMetrics?.p1_alerts ?? 0, cls: "text-danger" },
                                        { label: "Active Incidents", value: securityMetrics?.active_incidents ?? 0, cls: "text-primary" },
                                    ].map((card) => (
                                        <div key={card.label} className="bg-surface border border-border rounded-xl p-4 space-y-1">
                                            <p className="text-muted uppercase text-[11px]">{card.label}</p>
                                            <p className={`text-xl font-bold ${card.cls}`}>{card.value.toLocaleString()}</p>
                                        </div>
                                    ))}
                                </section>

                                <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Anomaly Detection Distribution
                                        </h2>
                                        {hasPositiveCounts(securityMetrics?.anomaly_distribution ?? [])
                                            ? renderDistributionBars(securityMetrics?.anomaly_distribution ?? [], "bg-danger")
                                            : <p className="text-xs font-mono text-muted">No anomaly detections in this window.</p>}
                                    </div>

                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Intrusion Prediction Statistics
                                        </h2>
                                        {hasPositiveCounts(securityMetrics?.intrusion_distribution ?? [])
                                            ? renderDistributionBars(securityMetrics?.intrusion_distribution ?? [], "bg-warning")
                                            : <p className="text-xs font-mono text-muted">No intrusion forecasts in this window.</p>}
                                        <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                                            <div className="bg-background border border-border rounded-lg p-3">
                                                <p className="text-muted">Avg Probability</p>
                                                <p className="text-base font-bold text-text-h mt-1">
                                                    {threatIntel?.intrusion_summary.avg_probability ?? 0}%
                                                </p>
                                            </div>
                                            <div className="bg-background border border-border rounded-lg p-3">
                                                <p className="text-muted">Mitigated Forecasts</p>
                                                <p className="text-base font-bold text-success mt-1">
                                                    {threatIntel?.intrusion_summary.mitigated_forecasts ?? 0}
                                                </p>
                                            </div>
                                        </div>
                                    </div>

                                    <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Alert Resolution Statistics
                                        </h2>
                                        {hasPositiveCounts(securityMetrics?.alert_status_distribution ?? [])
                                            ? renderDistributionBars(securityMetrics?.alert_status_distribution ?? [], "bg-primary")
                                            : <p className="text-xs font-mono text-muted">No alerts in this window.</p>}
                                        <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                                            <div className="bg-background border border-border rounded-lg p-3">
                                                <p className="text-muted">Resolved Alerts</p>
                                                <p className="text-base font-bold text-success mt-1">
                                                    {securityMetrics?.resolved_alerts ?? 0} / {securityMetrics?.total_alerts ?? 0}
                                                </p>
                                            </div>
                                            <div className="bg-background border border-border rounded-lg p-3">
                                                <p className="text-muted">Resolution Rate</p>
                                                <p className="text-base font-bold text-primary mt-1">
                                                    {securityMetrics?.alert_resolution_rate_pct ?? 0}%
                                                </p>
                                            </div>
                                            <div className="bg-background border border-border rounded-lg p-3">
                                                <p className="text-muted">Acknowledged</p>
                                                <p className="text-base font-bold text-text-h mt-1">
                                                    {securityMetrics?.acknowledged_alerts ?? 0}
                                                </p>
                                            </div>
                                            <div className="bg-background border border-border rounded-lg p-3">
                                                <p className="text-muted">Resolved Incidents</p>
                                                <p className="text-base font-bold text-success mt-1">
                                                    {securityMetrics?.resolved_incidents ?? 0}
                                                </p>
                                            </div>
                                        </div>
                                    </div>
                                </section>

                                <div className="p-3.5 rounded-lg bg-surface border border-border text-xs font-mono text-muted">
                                    Detection accuracy metrics (precision, recall, F1, false-positive rate) are not calculated because the
                                    platform does not store ground-truth traffic labels. Only operational metrics derived from recorded
                                    telemetry are shown.
                                </div>
                            </div>
                        )}

                        {/* TAB 4: ATTACK TREND MONITORING */}
                        {activeTab === "trends" && (
                            <div className="space-y-6">
                                <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                                    <div className="bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 space-y-4">
                                        <div className="flex flex-wrap items-center justify-between gap-3">
                                            <h2 className="text-base font-heading font-semibold text-text-h">
                                                Attack Activity Over Time
                                            </h2>
                                            <div className="flex items-center gap-3 text-xs font-mono">
                                                <span className="text-[#F43F5E]">Anomalies</span>
                                                <span className="text-[#22D3EE]">Forecasts</span>
                                                <span className="text-[#F59E0B]">Alerts</span>
                                            </div>
                                        </div>
                                        <MultiLineChart
                                            labels={labels}
                                            series={[
                                                {
                                                    name: "Anomalies",
                                                    color: "#F43F5E",
                                                    values: timeSeries.map((b) => b.anomaly_count),
                                                },
                                                {
                                                    name: "Forecasts",
                                                    color: "#22D3EE",
                                                    values: timeSeries.map((b) => b.forecast_count),
                                                },
                                                {
                                                    name: "Alerts",
                                                    color: "#F59E0B",
                                                    values: timeSeries.map((b) => b.alert_count),
                                                },
                                            ]}
                                            height={210}
                                        />
                                    </div>

                                    <div className="bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 space-y-4">
                                        <div className="flex flex-wrap items-center justify-between gap-3">
                                            <h2 className="text-base font-heading font-semibold text-text-h">
                                                Normal vs Suspicious Traffic Trends
                                            </h2>
                                            <div className="flex items-center gap-3 text-xs font-mono">
                                                <span className="text-[#22D3EE]">Total Flows</span>
                                                <span className="text-[#F59E0B]">Suspicious Flows</span>
                                            </div>
                                        </div>
                                        <MultiLineChart
                                            labels={labels}
                                            series={[
                                                {
                                                    name: "Total flows",
                                                    color: "#22D3EE",
                                                    values: timeSeries.map((b) => b.flow_count),
                                                },
                                                {
                                                    name: "Suspicious flows",
                                                    color: "#F59E0B",
                                                    values: timeSeries.map((b) => b.suspicious_flow_count),
                                                },
                                            ]}
                                            height={210}
                                        />
                                    </div>
                                </section>

                                <section className="bg-[#0B1220] border border-[#1E293B] rounded-2xl p-6 space-y-4">
                                    <div className="flex flex-wrap items-center justify-between gap-3">
                                        <h2 className="text-base font-heading font-semibold text-text-h">
                                            Threat Severity Trend
                                        </h2>
                                        <div className="flex items-center gap-3 text-xs font-mono">
                                            <span className="text-[#F43F5E]">Critical</span>
                                            <span className="text-[#F59E0B]">High</span>
                                            <span className="text-[#22D3EE]">Medium</span>
                                            <span className="text-[#10B981]">Low</span>
                                        </div>
                                    </div>
                                    <MultiLineChart
                                        labels={severityTrend.map((p) => p.bucket_label)}
                                        series={[
                                            {
                                                name: "Critical",
                                                color: "#F43F5E",
                                                values: severityTrend.map((p) => p.critical),
                                            },
                                            {
                                                name: "High",
                                                color: "#F59E0B",
                                                values: severityTrend.map((p) => p.high),
                                            },
                                            {
                                                name: "Medium",
                                                color: "#22D3EE",
                                                values: severityTrend.map((p) => p.medium),
                                            },
                                            {
                                                name: "Low",
                                                color: "#10B981",
                                                values: severityTrend.map((p) => p.low),
                                            },
                                        ]}
                                        height={210}
                                    />
                                </section>

                                <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                                    <div className="bg-surface border border-border rounded-xl overflow-hidden">
                                        <div className="p-5 border-b border-border flex items-center justify-between">
                                            <h2 className="text-base font-heading font-semibold text-text-h">
                                                Attack Vector Distribution
                                            </h2>
                                            <span className="text-xs font-mono text-muted">
                                                {threatIntel?.attack_vectors.length ?? 0} vectors
                                            </span>
                                        </div>
                                        <div className="p-5 space-y-3 text-xs font-mono">
                                            {(threatIntel?.attack_vectors.length ?? 0) > 0 ? (
                                                threatIntel?.attack_vectors.slice(0, 8).map((v) => (
                                                    <div key={v.attack_vector} className="space-y-1.5">
                                                        <div className="flex items-center justify-between gap-2">
                                                            <span className="text-text-h">{v.attack_vector}</span>
                                                            <span className="text-muted whitespace-nowrap">
                                                                {v.count} forecast(s) · avg {v.avg_probability}%
                                                            </span>
                                                        </div>
                                                        <div className="w-full h-2 bg-background rounded-full overflow-hidden">
                                                            <div
                                                                className="h-full bg-primary rounded-full"
                                                                style={{ width: `${(v.count / maxVectorCount) * 100}%` }}
                                                            />
                                                        </div>
                                                    </div>
                                                ))
                                            ) : (
                                                <p className="text-muted">No attack vector forecasts in this window.</p>
                                            )}
                                        </div>
                                    </div>

                                    <div className="bg-surface border border-border rounded-xl overflow-hidden">
                                        <div className="p-5 border-b border-border flex items-center justify-between">
                                            <h2 className="text-base font-heading font-semibold text-text-h">
                                                Most Targeted Ports
                                            </h2>
                                            <span className="text-xs font-mono text-muted">
                                                {topTargetedPorts.length} ports
                                            </span>
                                        </div>
                                        <div className="p-5">
                                            {topTargetedPorts.length > 0 ? (
                                                <div className="space-y-3 text-xs font-mono">
                                                    {topTargetedPorts.map((p) => (
                                                        <div key={p.port} className="space-y-1.5">
                                                            <div className="flex items-center justify-between">
                                                                <span className="text-primary font-semibold">Port {p.port}</span>
                                                                <span className="text-muted">
                                                                    {p.flow_count} flow(s) · {p.flagged_count} flagged
                                                                </span>
                                                            </div>
                                                            <div className="w-full h-2 bg-background rounded-full overflow-hidden">
                                                                <div
                                                                    className="h-full bg-warning rounded-full"
                                                                    style={{ width: `${(p.flow_count / maxPortFlows) * 100}%` }}
                                                                />
                                                            </div>
                                                        </div>
                                                    ))}
                                                </div>
                                            ) : (
                                                <p className="text-xs font-mono text-muted">No destination port telemetry in this window.</p>
                                            )}
                                        </div>
                                    </div>
                                </section>

                                <section className="bg-surface border border-border rounded-xl p-6 space-y-4">
                                    <h2 className="text-base font-heading font-semibold text-text-h">
                                        Period Comparison
                                    </h2>
                                    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4 text-xs font-mono">
                                        {[
                                            {
                                                label: "Network Flows",
                                                current: totalFlows,
                                                previous: comparison?.previous_flows ?? 0,
                                                change: comparison?.flow_change_pct ?? null,
                                            },
                                            {
                                                label: "Traffic Volume",
                                                current: formatBytes(totalBytes),
                                                previous: formatBytes(comparison?.previous_bytes ?? 0),
                                                change: comparison?.byte_change_pct ?? null,
                                            },
                                            {
                                                label: "Suspicious Flows",
                                                current: suspiciousFlows,
                                                previous: comparison?.previous_suspicious_flows ?? 0,
                                                change: comparison?.suspicious_change_pct ?? null,
                                            },
                                            {
                                                label: "Flagged Flows",
                                                current: flaggedFlows,
                                                previous: comparison?.previous_flagged_flows ?? 0,
                                                change: comparison?.flagged_change_pct ?? null,
                                            },
                                            {
                                                label: "Anomaly Detections",
                                                current: totalAnomalies,
                                                previous: comparison?.previous_anomalies ?? 0,
                                                change: comparison?.anomaly_change_pct ?? null,
                                            },
                                            {
                                                label: "Intrusion Forecasts",
                                                current: totalForecasts,
                                                previous: comparison?.previous_forecasts ?? 0,
                                                change: comparison?.forecast_change_pct ?? null,
                                            },
                                            {
                                                label: "Security Alerts",
                                                current: totalAlerts,
                                                previous: comparison?.previous_alerts ?? 0,
                                                change: comparison?.alert_change_pct ?? null,
                                            },
                                        ].map((item) => (
                                            <div key={item.label} className="bg-background border border-border rounded-lg p-4 space-y-1.5">
                                                <p className="text-muted uppercase text-[11px]">{item.label}</p>
                                                <p className="text-lg font-bold text-text-h">
                                                    {item.current}
                                                    <span className="text-xs text-muted font-normal"> (prev: {item.previous})</span>
                                                </p>
                                                <p>
                                                    <ChangeText value={item.change} previous={item.previous} />
                                                </p>
                                            </div>
                                        ))}
                                    </div>
                                </section>

                                <section className="bg-surface border border-border rounded-xl p-6 flex items-start gap-3">
                                    <div className="p-2 rounded-lg bg-primary/10 text-primary shrink-0">
                                        {hasAnyData ? <CheckCircle2 size={18} /> : <AlertTriangle size={18} />}
                                    </div>
                                    <div className="text-xs font-mono text-text space-y-1">
                                        <p className="text-text-h font-semibold flex items-center gap-1.5">
                                            <ShieldCheck size={14} className="text-primary" /> Analytics Scope
                                        </p>
                                        <p>
                                            Trends reflect heuristic detections stored by Modules 2–5 in the selected window
                                            ({data.window === "all" ? "all telemetry" : `last ${data.window}`}). Empty windows are
                                            reported as zero rather than falling back to all-time data.
                                        </p>
                                    </div>
                                </section>
                            </div>
                        )}
                    </>
                )}
            </main>
        </div>
    );
}
