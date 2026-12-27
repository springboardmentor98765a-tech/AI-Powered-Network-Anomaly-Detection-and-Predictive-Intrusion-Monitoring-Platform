"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertOctagon,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  Wifi,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import AppShell from "@/components/AppShell";
import API from "@/services/api";
import type { DashboardStats } from "@/types";

const PROTO_COLORS = ["#06b6d4", "#3b82f6", "#8b5cf6", "#f59e0b", "#10b981"];

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  const fetchStats = async () => {
    try {
      const res = await API.get<DashboardStats>("/api/dashboard/stats");
      setStats(res.data);
      setError("");
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to fetch overview metrics.";
      setError(msg);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStats();
  }, []);

  const anomalyPieData = stats
    ? [
        { name: "Normal", value: stats.anomaly_summary.normal_count, color: "#10b981" },
        { name: "Suspicious", value: stats.anomaly_summary.suspicious_count, color: "#f59e0b" },
        { name: "Anomalous", value: stats.anomaly_summary.anomalous_count, color: "#ef4444" },
      ]
    : [];

  const filteredAnomalies = (stats?.recent_anomalies || []).filter((a) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      (a.source_ip || "").toLowerCase().includes(q) ||
      (a.dest_ip || "").toLowerCase().includes(q) ||
      a.anomaly_type.toLowerCase().includes(q) ||
      (a.protocol || "").toLowerCase().includes(q)
    );
  });

  return (
    <AppShell
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      onLiveEvent={fetchStats}
    >
      <div className="space-y-6">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">Security Operations Overview</h2>
            <p className="text-xs text-slate-400 mt-1">
              AI-assisted network screening & behavioral anomaly telemetry (Modules 1–3)
            </p>
          </div>
          <div className="flex items-center gap-2.5">
            <Link
              href="/monitoring"
              className="px-3.5 py-2 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs font-semibold hover:bg-cyan-500/25 transition"
            >
              Open Network Monitor
            </Link>
            <button
              onClick={fetchStats}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300 hover:text-white"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {error}
          </div>
        )}

        {/* Top Stat Cards (Section 9) */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <div className="soc-card rounded-xl p-5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Total Traffic</span>
              <Activity className="w-4 h-4 text-cyan-400" />
            </div>
            <p className="text-2xl font-bold text-white mt-2">
              {loading ? "--" : (stats?.total_packets ?? 0).toLocaleString()}
            </p>
            <p className="text-[11px] text-slate-400 mt-1">
              {stats?.total_flows ?? 0} network flows ({stats?.benign_percentage ?? 100}% benign)
            </p>
          </div>

          <div className="soc-card rounded-xl p-5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Attacks Detected</span>
              <ShieldAlert className="w-4 h-4 text-rose-400" />
            </div>
            <p className="text-2xl font-bold text-rose-400 mt-2">
              {loading ? "--" : stats?.attacks_detected ?? stats?.anomalies_detected ?? 0}
            </p>
            <p className="text-[11px] text-amber-300/90 mt-1">
              {stats?.anomalies_detected ?? 0} anomalies · {stats?.suspicious_flows ?? 0} suspicious
            </p>
          </div>

          <div className="soc-card rounded-xl p-5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Active Incidents</span>
              <ShieldCheck className="w-4 h-4 text-amber-400" />
            </div>
            <p className="text-2xl font-bold text-amber-400 mt-2">
              {loading ? "--" : stats?.active_incidents ?? 0}
            </p>
            <p className="text-[11px] text-slate-400 mt-1">
              Open triage workflows ({stats?.active_users ?? 0} active SOC users)
            </p>
          </div>

          <div className="soc-card rounded-xl p-5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Critical Threats</span>
              <AlertOctagon className="w-4 h-4 text-orange-400" />
            </div>
            <p className="text-2xl font-bold text-orange-400 mt-2">
              {loading ? "--" : stats?.critical_anomalies ?? 0}
            </p>
            <p className="text-[11px] text-slate-400 mt-1">
              High/Critical anomaly & intrusion alerts
            </p>
          </div>
        </div>

        {/* Middle Charts */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          {/* Traffic Over Time */}
          <div className="soc-card rounded-xl p-5 lg:col-span-2">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-sm font-semibold text-white">
                  Network Traffic & Anomaly Trend
                </h3>
                <p className="text-[11px] text-slate-400">
                  Packet volume and anomalous flow counts per capture batch
                </p>
              </div>
              {stats?.sensor?.running && (
                <span className="px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px] font-semibold">
                  {stats.sensor.mode === "DEMO" ? "CICIDS2017 DEMO STREAM" : "LIVE TSHARK"}
                </span>
              )}
            </div>
            <div className="h-64">
              {stats?.traffic_trend && stats.traffic_trend.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={stats.traffic_trend}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1324",
                        borderColor: "#1e293b",
                        fontSize: "12px",
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="total_packets"
                      name="Total Packets"
                      stroke="#06b6d4"
                      fill="#06b6d4"
                      fillOpacity={0.2}
                    />
                    <Area
                      type="monotone"
                      dataKey="anomalies"
                      name="Anomalies"
                      stroke="#ef4444"
                      fill="#ef4444"
                      fillOpacity={0.25}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500">
                  No traffic batches ingested yet. Start Demo Replay or Live Sensor on Network Monitoring.
                </div>
              )}
            </div>
          </div>

          {/* Classification Breakdown */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white">
              Traffic Screening Breakdown
            </h3>
            <p className="text-[11px] text-slate-400 mb-3">
              Normal vs Suspicious vs Anomalous flows
            </p>
            <div className="h-52">
              {stats && stats.anomaly_summary.total_analyzed > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={anomalyPieData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={45}
                      outerRadius={75}
                      paddingAngle={3}
                    >
                      {anomalyPieData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1324",
                        borderColor: "#1e293b",
                        fontSize: "12px",
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500">
                  Awaiting analyzed flows
                </div>
              )}
            </div>
            <div className="grid grid-cols-3 gap-2 text-center text-xs mt-2">
              <div className="p-2 rounded bg-slate-900/80">
                <span className="text-emerald-400 font-bold block">
                  {stats?.anomaly_summary.normal_count ?? 0}
                </span>
                <span className="text-[10px] text-slate-400">Normal</span>
              </div>
              <div className="p-2 rounded bg-slate-900/80">
                <span className="text-amber-400 font-bold block">
                  {stats?.anomaly_summary.suspicious_count ?? 0}
                </span>
                <span className="text-[10px] text-slate-400">Suspicious</span>
              </div>
              <div className="p-2 rounded bg-slate-900/80">
                <span className="text-rose-400 font-bold block">
                  {stats?.anomaly_summary.anomalous_count ?? 0}
                </span>
                <span className="text-[10px] text-slate-400">Anomalous</span>
              </div>
            </div>
          </div>
        </div>

        {/* Bottom Section */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          {/* Latest Anomaly Detections */}
          <div className="soc-card rounded-xl p-5 lg:col-span-2">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-sm font-semibold text-white">
                Latest Anomaly Detections
              </h3>
              <Link
                href="/anomalies"
                className="text-xs text-cyan-400 hover:underline"
              >
                Inspect all →
              </Link>
            </div>
            {filteredAnomalies.length === 0 ? (
              <p className="text-xs text-slate-500 py-8 text-center">
                No anomalies recorded yet.
              </p>
            ) : (
              <div className="space-y-2.5">
                {filteredAnomalies.map((a) => (
                  <div
                    key={a.id}
                    className="p-3 rounded-lg bg-slate-900/80 border border-slate-800 flex flex-wrap items-center justify-between gap-3"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-semibold text-white">
                          {a.anomaly_type}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                            a.is_simulated
                              ? "bg-purple-500/15 text-purple-300"
                              : "bg-emerald-500/15 text-emerald-300"
                          }`}
                        >
                          {a.is_simulated ? "DEMO" : "LIVE"}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-0.5">
                        {a.source_ip} → {a.dest_ip}:{a.dst_port} ({a.protocol})
                      </p>
                    </div>
                    <div className="flex items-center gap-3 text-xs">
                      <span className="text-slate-300">
                        Score: <strong>{a.anomaly_score}</strong>
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded font-semibold text-[11px] ${
                          a.severity === "CRITICAL"
                            ? "bg-rose-500/20 text-rose-300"
                            : a.severity === "HIGH"
                            ? "bg-orange-500/20 text-orange-300"
                            : "bg-amber-500/20 text-amber-300"
                        }`}
                      >
                        {a.severity}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Right Column: Top Suspicious IPs & Sensor Status */}
          <div className="space-y-5">
            <div className="soc-card rounded-xl p-5">
              <h3 className="text-sm font-semibold text-white mb-3">
                Top Suspicious Source IPs
              </h3>
              {stats?.top_suspicious_ips && stats.top_suspicious_ips.length > 0 ? (
                <div className="space-y-2">
                  {stats.top_suspicious_ips.map((item) => (
                    <div
                      key={item.ip}
                      className="flex items-center justify-between p-2 rounded bg-slate-900/80 text-xs"
                    >
                      <span className="font-mono text-slate-200">{item.ip}</span>
                      <span className="text-rose-300 font-semibold">
                        {item.anomaly_hits} hits (max {item.max_score})
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500">No suspicious IPs flagged yet.</p>
              )}
            </div>

            <div className="soc-card rounded-xl p-5">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-semibold text-white">
                  Network Sensor & Protocols
                </h3>
                <Wifi className="w-4 h-4 text-cyan-400" />
              </div>
              <p className="text-xs text-slate-400 mb-3">
                Status:{" "}
                <span className="text-cyan-300 font-semibold">
                  {stats?.sensor.status || "Disconnected"}
                </span>{" "}
                | TShark:{" "}
                <span className="text-slate-200">
                  {stats?.sensor.tshark_available ? "Installed" : "Not detected (Demo/PCAP ready)"}
                </span>
              </p>
              {stats?.protocol_distribution && stats.protocol_distribution.length > 0 && (
                <div className="h-36">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={stats.protocol_distribution}>
                      <XAxis dataKey="protocol" stroke="#64748b" fontSize={10} />
                      <YAxis stroke="#64748b" fontSize={10} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0b1324",
                          borderColor: "#1e293b",
                          fontSize: "11px",
                        }}
                      />
                      <Bar dataKey="packets" radius={[4, 4, 0, 0]}>
                        {stats.protocol_distribution.map((_, idx) => (
                          <Cell
                            key={idx}
                            fill={PROTO_COLORS[idx % PROTO_COLORS.length]}
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
