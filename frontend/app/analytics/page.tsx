"use client";

import React, { useEffect, useState } from "react";
import { Download, FileText, RefreshCw } from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import AppShell from "@/components/AppShell";
import API from "@/services/api";

const CHART_COLORS = ["#06b6d4", "#3b82f6", "#8b5cf6", "#f59e0b", "#ef4444", "#10b981"];

interface OverviewData {
  total_packets_analyzed: number;
  total_network_flows: number;
  total_attacks_detected: number;
  benign_traffic_percentage: number;
  anomaly_detection_count: number;
  critical_alerts: number;
  active_incidents: number;
  model_detection_accuracy?: number | null;
  best_model_name?: string | null;
}

export default function AnalyticsReportsPage() {
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("ALL");

  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [trafficOverTime, setTrafficOverTime] = useState<Record<string, unknown>[]>([]);
  const [benignVsMalicious, setBenignVsMalicious] = useState<{ name: string; value: number }[]>([]);
  const [attackCats, setAttackCats] = useState<{ category: string; count: number }[]>([]);
  const [severities, setSeverities] = useState<{ severity: string; count: number }[]>([]);
  const [topIps, setTopIps] = useState<{ ip: string; alerts: number; max_risk: number }[]>([]);
  const [dailyTrends, setDailyTrends] = useState<{ date: string; attacks: number }[]>([]);
  const [protocols, setProtocols] = useState<{ protocol: string; packets: number }[]>([]);
  const [modelCompare, setModelCompare] = useState<{ name: string; recall: number; f1: number; accuracy: number }[]>([]);
  const [recommendations, setRecommendations] = useState<string[]>([]);
  const [exporting, setExporting] = useState(false);

  const loadAnalytics = async () => {
    const params = {
      date_from: dateFrom ? `${dateFrom}T00:00:00` : undefined,
      date_to: dateTo ? `${dateTo}T23:59:59` : undefined,
      attack_category: categoryFilter === "ALL" ? undefined : categoryFilter,
    };

    try {
      const [ovRes, trRes, atRes, prRes, modRes, repRes] = await Promise.all([
        API.get<OverviewData>("/api/analytics/overview", { params }),
        API.get<{
          traffic_over_time: Record<string, unknown>[];
          benign_vs_malicious: { name: string; value: number }[];
        }>("/api/analytics/traffic", { params }),
        API.get<{
          attack_category_distribution: { category: string; count: number }[];
          threat_severity_distribution: { severity: string; count: number }[];
          top_attacking_ips: { ip: string; alerts: number; max_risk: number }[];
          daily_attack_trends: { date: string; attacks: number }[];
        }>("/api/analytics/attacks", { params }),
        API.get<{ protocol_distribution: { protocol: string; packets: number }[] }>(
          "/api/analytics/protocols"
        ),
        API.get<{
          models: {
            model_name: string;
            metrics: { accuracy: number; recall: number; f1_score: number } | null;
          }[];
        }>("/api/models/metrics"),
        API.get<{ security_recommendations: string[] }>("/api/reports", {
          params: { attack_category: params.attack_category },
        }),
      ]);

      setOverview(ovRes.data);
      setTrafficOverTime(trRes.data.traffic_over_time);
      setBenignVsMalicious(trRes.data.benign_vs_malicious);
      setAttackCats(atRes.data.attack_category_distribution);
      setSeverities(atRes.data.threat_severity_distribution);
      setTopIps(atRes.data.top_attacking_ips);
      setDailyTrends(atRes.data.daily_attack_trends);
      setProtocols(prRes.data.protocol_distribution);
      setModelCompare(
        modRes.data.models
          .filter((m) => m.metrics)
          .map((m) => ({
            name: m.model_name.replace(" (Live 28-Feature)", " (Live)").replace(" (Full 78-Feature)", " (Full)"),
            accuracy: Number(((m.metrics?.accuracy || 0) * 100).toFixed(2)),
            recall: Number(((m.metrics?.recall || 0) * 100).toFixed(2)),
            f1: Number(((m.metrics?.f1_score || 0) * 100).toFixed(2)),
          }))
      );
      setRecommendations(repRes.data.security_recommendations || []);
    } catch {
      // ignore load errors cleanly
    }
  };

  useEffect(() => {
    loadAnalytics();
  }, [dateFrom, dateTo, categoryFilter]);

  const handleExport = async (format: "pdf" | "csv") => {
    setExporting(true);
    try {
      const res = await API.post(
        "/api/reports/generate",
        {
          format,
          days: 30,
          attack_category: categoryFilter === "ALL" ? null : categoryFilter,
        },
        { responseType: "blob" }
      );
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement("a");
      link.href = url;
      link.setAttribute("download", `netshield_security_report.${format}`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } finally {
      setExporting(false);
    }
  };

  return (
    <AppShell onLiveEvent={loadAnalytics}>
      <div className="space-y-6">
        {/* Header & Report Export */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">
              Cybersecurity Analytics & Reports
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Interactive security metrics, model comparisons & exportable PDF / CSV intelligence reports
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <button
              onClick={() => handleExport("csv")}
              disabled={exporting}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-900 border border-cyan-500/40 text-cyan-300 font-semibold hover:bg-cyan-500/15"
            >
              <Download className="w-3.5 h-3.5" />
              Export CSV
            </button>
            <button
              onClick={() => handleExport("pdf")}
              disabled={exporting}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold"
            >
              <FileText className="w-3.5 h-3.5" />
              Export PDF Report
            </button>
            <button
              onClick={loadAnalytics}
              className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 hover:text-white"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Filters */}
        <div className="soc-card rounded-xl p-4 flex flex-wrap items-center gap-3 text-xs">
          <label className="text-slate-400">From:</label>
          <input
            type="date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200"
          />
          <label className="text-slate-400">To:</label>
          <input
            type="date"
            value={dateTo}
            onChange={(e) => setDateTo(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200"
          />
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200"
          >
            <option value="ALL">All Attack Categories</option>
            <option value="DoS">DoS</option>
            <option value="DDoS">DDoS</option>
            <option value="PortScan">PortScan</option>
            <option value="FTP-Patator">FTP-Patator</option>
            <option value="SSH-Patator">SSH-Patator</option>
            <option value="Web Attack">Web Attack</option>
            <option value="Bot">Bot</option>
          </select>
        </div>

        {/* 8 Key KPI Cards */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Total Packets Analyzed</p>
            <p className="text-xl font-bold text-white mt-1">
              {(overview?.total_packets_analyzed ?? 0).toLocaleString()}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Total Network Flows</p>
            <p className="text-xl font-bold text-cyan-300 mt-1">
              {overview?.total_network_flows ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Total Attacks Detected</p>
            <p className="text-xl font-bold text-rose-400 mt-1">
              {overview?.total_attacks_detected ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Benign Traffic %</p>
            <p className="text-xl font-bold text-emerald-400 mt-1">
              {overview?.benign_traffic_percentage ?? 100}%
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Anomaly Detections</p>
            <p className="text-xl font-bold text-amber-400 mt-1">
              {overview?.anomaly_detection_count ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Critical Alerts</p>
            <p className="text-xl font-bold text-rose-500 mt-1">
              {overview?.critical_alerts ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Active Incidents</p>
            <p className="text-xl font-bold text-orange-400 mt-1">
              {overview?.active_incidents ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Model Detection Accuracy</p>
            <p className="text-xl font-bold text-purple-300 mt-1">
              {overview?.model_detection_accuracy != null
                ? `${overview.model_detection_accuracy}%`
                : "--"}
            </p>
          </div>
        </div>

        {/* 8 Interactive Charts */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* 1. Network Traffic Over Time */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              1. Network Traffic Over Time
            </h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trafficOverTime}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="time" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1324", borderColor: "#1e293b", fontSize: "11px" }} />
                  <Area type="monotone" dataKey="total_packets" stroke="#06b6d4" fill="#06b6d4" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* 2. Benign vs Malicious Traffic */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              2. Benign vs Malicious Traffic
            </h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={benignVsMalicious} dataKey="value" nameKey="name" innerRadius={45} outerRadius={80}>
                    <Cell fill="#10b981" />
                    <Cell fill="#ef4444" />
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: "#0b1324", borderColor: "#1e293b", fontSize: "11px" }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* 3. Attack Category Distribution */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              3. Attack Category Distribution
            </h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={attackCats}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="category" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1324", borderColor: "#1e293b", fontSize: "11px" }} />
                  <Bar dataKey="count" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* 4. Threat Severity Distribution */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              4. Threat Severity Distribution
            </h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severities}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="severity" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1324", borderColor: "#1e293b", fontSize: "11px" }} />
                  <Bar dataKey="count" fill="#f97316" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* 5. Protocol Distribution */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              5. Protocol Distribution
            </h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={protocols}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="protocol" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1324", borderColor: "#1e293b", fontSize: "11px" }} />
                  <Bar dataKey="packets">
                    {protocols.map((_, i) => (
                      <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* 6. Top Attacking IPs */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              6. Top Attacking IP Addresses
            </h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={topIps} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#64748b" fontSize={10} />
                  <YAxis type="category" dataKey="ip" stroke="#94a3b8" fontSize={10} width={110} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1324", borderColor: "#1e293b", fontSize: "11px" }} />
                  <Bar dataKey="alerts" fill="#ef4444" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* 7. Daily Attack Trends */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              7. Daily Attack Trends
            </h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={dailyTrends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1324", borderColor: "#1e293b", fontSize: "11px" }} />
                  <Line type="monotone" dataKey="attacks" stroke="#ef4444" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* 8. ML Model Comparison */}
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              8. Machine Learning Model Comparison (%)
            </h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={modelCompare}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" stroke="#64748b" fontSize={9} />
                  <YAxis stroke="#64748b" fontSize={10} domain={[0, 100]} />
                  <Tooltip contentStyle={{ backgroundColor: "#0b1324", borderColor: "#1e293b", fontSize: "11px" }} />
                  <Bar dataKey="recall" name="Recall %" fill="#06b6d4" />
                  <Bar dataKey="f1" name="F1-Score %" fill="#8b5cf6" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Security Recommendations */}
        <div className="soc-card rounded-xl p-5 text-xs space-y-2">
          <h3 className="text-sm font-semibold text-white">
            Automated Security Recommendations
          </h3>
          <ul className="list-disc pl-5 space-y-1 text-slate-300">
            {recommendations.map((rec, i) => (
              <li key={i}>{rec}</li>
            ))}
          </ul>
        </div>
      </div>
    </AppShell>
  );
}
