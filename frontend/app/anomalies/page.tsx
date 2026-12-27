"use client";

import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Filter,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import AppShell from "@/components/AppShell";
import API from "@/services/api";
import type { AnomalyDetectionItem, AnomalySummary } from "@/types";

export default function AnomaliesPage() {
  const [summary, setSummary] = useState<AnomalySummary | null>(null);
  const [anomalies, setAnomalies] = useState<AnomalyDetectionItem[]>([]);
  const [selected, setSelected] = useState<AnomalyDetectionItem | null>(null);
  const [classificationFilter, setClassificationFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [modeFilter, setModeFilter] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [scanBusy, setScanBusy] = useState(false);
  const [scanError, setScanError] = useState("");

  const [scanForm, setScanForm] = useState({
    source_ip: "198.51.100.44",
    dest_ip: "10.0.0.15",
    src_port: 49152,
    dst_port: 22,
    protocol: "TCP",
    packet_count: 180,
    byte_count: 14400,
    duration_ms: 12.0,
    syn_count: 12,
    ack_count: 0,
  });

  const fetchAnomalies = async () => {
    try {
      const [sumRes, listRes] = await Promise.all([
        API.get<AnomalySummary>("/api/detection/anomalies/summary", {
          params: { mode: modeFilter },
        }),
        API.get<AnomalyDetectionItem[]>("/api/detection/anomalies", {
          params: {
            mode: modeFilter,
            classification: classificationFilter || undefined,
            severity: severityFilter || undefined,
            limit: 80,
          },
        }),
      ]);
      setSummary(sumRes.data);
      setAnomalies(listRes.data);
    } catch {
      // Errors handled silently or displayed via scanError
    }
  };

  useEffect(() => {
    fetchAnomalies();
  }, [classificationFilter, severityFilter, modeFilter]);

  const handleManualScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setScanBusy(true);
    setScanError("");
    try {
      const durSec = Math.max(scanForm.duration_ms / 1000, 0.001);
      const res = await API.post<AnomalyDetectionItem>("/api/detection/analyze", {
        source_ip: scanForm.source_ip,
        dest_ip: scanForm.dest_ip,
        src_port: Number(scanForm.src_port),
        dst_port: Number(scanForm.dst_port),
        protocol: scanForm.protocol,
        packet_count: Number(scanForm.packet_count),
        byte_count: Number(scanForm.byte_count),
        duration_ms: Number(scanForm.duration_ms),
        mode: "DEMO",
        persist: true,
        features: {
          "Destination Port": Number(scanForm.dst_port),
          "Flow Duration": Number(scanForm.duration_ms) * 1000,
          "Total Fwd Packets": Number(scanForm.packet_count),
          "Total Backward Packets": 0,
          "Total Length of Fwd Packets": Number(scanForm.byte_count),
          "Total Length of Bwd Packets": 0,
          "Flow Bytes/s": Number(scanForm.byte_count) / durSec,
          "Flow Packets/s": Number(scanForm.packet_count) / durSec,
          "SYN Flag Count": Number(scanForm.syn_count),
          "ACK Flag Count": Number(scanForm.ack_count),
          "Average Packet Size":
            Number(scanForm.byte_count) / Math.max(1, Number(scanForm.packet_count)),
        },
      });
      setSelected(res.data);
      await fetchAnomalies();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Anomaly scan failed.";
      setScanError(msg);
    } finally {
      setScanBusy(false);
    }
  };

  const severityChartData = summary
    ? [
        { name: "LOW", count: summary.severity_distribution.LOW || 0, color: "#10b981" },
        { name: "MEDIUM", count: summary.severity_distribution.MEDIUM || 0, color: "#f59e0b" },
        { name: "HIGH", count: summary.severity_distribution.HIGH || 0, color: "#f97316" },
        { name: "CRITICAL", count: summary.severity_distribution.CRITICAL || 0, color: "#ef4444" },
      ]
    : [];

  const filteredAnomalies = anomalies.filter((a) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      (a.source_ip || "").toLowerCase().includes(q) ||
      (a.dest_ip || "").toLowerCase().includes(q) ||
      a.anomaly_type.toLowerCase().includes(q) ||
      a.classification.toLowerCase().includes(q)
    );
  });

  return (
    <AppShell
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      onLiveEvent={fetchAnomalies}
    >
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">
              AI Anomaly Detection Engine
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Unsupervised Isolation Forest & behavioral traffic screening (Packet frequency, Port probes, Traffic spikes)
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-xs text-cyan-300">
              <Cpu className="w-3.5 h-3.5" />
              {summary?.active_anomaly_model || "Loading engine..."}
            </span>
            <button
              onClick={fetchAnomalies}
              className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 hover:text-white"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Summary Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="soc-card rounded-xl p-4">
            <p className="text-xs text-slate-400">Flows Analyzed</p>
            <p className="text-2xl font-bold text-white mt-1.5">
              {summary?.total_analyzed ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-xs text-slate-400 flex items-center justify-between">
              Normal Traffic <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            </p>
            <p className="text-2xl font-bold text-emerald-400 mt-1.5">
              {summary?.normal_count ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-xs text-slate-400 flex items-center justify-between">
              Suspicious Behavior <AlertTriangle className="w-4 h-4 text-amber-400" />
            </p>
            <p className="text-2xl font-bold text-amber-400 mt-1.5">
              {summary?.suspicious_count ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-xs text-slate-400 flex items-center justify-between">
              Detected Anomalies <ShieldAlert className="w-4 h-4 text-rose-400" />
            </p>
            <p className="text-2xl font-bold text-rose-400 mt-1.5">
              {summary?.anomalous_count ?? 0}
            </p>
          </div>
        </div>

        {/* Charts & Interactive Flow Scanner */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          {/* Severity & Behavioral Indicators */}
          <div className="soc-card rounded-xl p-5 space-y-5">
            <div>
              <h3 className="text-sm font-semibold text-white mb-2">
                Anomaly Severity Distribution
              </h3>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1324",
                        borderColor: "#1e293b",
                        fontSize: "12px",
                      }}
                    />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                      {severityChartData.map((s) => (
                        <Cell key={s.name} fill={s.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div>
              <h4 className="text-xs font-semibold text-slate-300 mb-2">
                Top Detected Behavioral Patterns
              </h4>
              <div className="space-y-1.5 text-xs">
                {(summary?.anomaly_types || []).map((t) => (
                  <div
                    key={t.type}
                    className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900/80"
                  >
                    <span className="font-mono text-amber-300">{t.type}</span>
                    <span className="font-semibold text-white">{t.count}</span>
                  </div>
                ))}
                {(!summary?.anomaly_types || summary.anomaly_types.length === 0) && (
                  <p className="text-slate-500 text-xs">No anomaly types recorded yet.</p>
                )}
              </div>
            </div>
          </div>

          {/* Interactive Flow Anomaly Inspector / Scan */}
          <div className="soc-card rounded-xl p-5 lg:col-span-2">
            <div className="flex items-center gap-2 mb-3">
              <ScanSearch className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-white">
                Test & Inspect Flow Behavior
              </h3>
            </div>
            <p className="text-[11px] text-slate-400 mb-4">
              Evaluate custom network flow parameters directly through the Isolation Forest & behavioral heuristics engine.
            </p>
            <form
              onSubmit={handleManualScan}
              className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs"
            >
              <div>
                <label className="text-slate-400 block mb-1">Source IP</label>
                <input
                  value={scanForm.source_ip}
                  onChange={(e) =>
                    setScanForm({ ...scanForm, source_ip: e.target.value })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Dest IP</label>
                <input
                  value={scanForm.dest_ip}
                  onChange={(e) =>
                    setScanForm({ ...scanForm, dest_ip: e.target.value })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Dest Port</label>
                <input
                  type="number"
                  value={scanForm.dst_port}
                  onChange={(e) =>
                    setScanForm({ ...scanForm, dst_port: Number(e.target.value) })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Packets</label>
                <input
                  type="number"
                  value={scanForm.packet_count}
                  onChange={(e) =>
                    setScanForm({
                      ...scanForm,
                      packet_count: Number(e.target.value),
                    })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Duration (ms)</label>
                <input
                  type="number"
                  step="0.1"
                  value={scanForm.duration_ms}
                  onChange={(e) =>
                    setScanForm({
                      ...scanForm,
                      duration_ms: Number(e.target.value),
                    })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Bytes</label>
                <input
                  type="number"
                  value={scanForm.byte_count}
                  onChange={(e) =>
                    setScanForm({ ...scanForm, byte_count: Number(e.target.value) })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">SYN Count</label>
                <input
                  type="number"
                  value={scanForm.syn_count}
                  onChange={(e) =>
                    setScanForm({ ...scanForm, syn_count: Number(e.target.value) })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">ACK Count</label>
                <input
                  type="number"
                  value={scanForm.ack_count}
                  onChange={(e) =>
                    setScanForm({ ...scanForm, ack_count: Number(e.target.value) })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Protocol</label>
                <select
                  value={scanForm.protocol}
                  onChange={(e) =>
                    setScanForm({ ...scanForm, protocol: e.target.value })
                  }
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-100"
                >
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="HTTP">HTTP</option>
                  <option value="DNS">DNS</option>
                  <option value="ICMP">ICMP</option>
                </select>
              </div>
              <div className="flex items-end">
                <button
                  type="submit"
                  disabled={scanBusy}
                  className="w-full py-1.5 px-3 rounded bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold hover:opacity-95 disabled:opacity-50"
                >
                  {scanBusy ? "Scanning..." : "Run Scan"}
                </button>
              </div>
            </form>

            {scanError && (
              <p className="mt-3 text-xs text-rose-300">{scanError}</p>
            )}

            {selected && (
              <div className="mt-4 p-4 rounded-xl bg-slate-900/90 border border-cyan-500/30 text-xs space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-white">
                      {selected.classification} — {selected.anomaly_type}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                      Score: {selected.anomaly_score}/100
                    </span>
                  </div>
                  <span className="text-slate-400">{selected.model_used}</span>
                </div>
                <p className="text-slate-300">{selected.explanation}</p>
                {selected.indicators.length > 0 && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                    {selected.indicators.map((ind, idx) => (
                      <div
                        key={idx}
                        className="p-2 rounded bg-slate-950/70 border border-slate-800"
                      >
                        <p className="font-semibold text-amber-300">
                          {ind.indicator}
                        </p>
                        <p className="text-slate-400">{ind.detail}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Filterable Detections Table */}
        <div className="soc-card rounded-xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Filter className="w-4 h-4 text-cyan-400" />
              Anomaly Detection Log
            </h3>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={modeFilter}
                onChange={(e) => setModeFilter(e.target.value)}
                className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200"
              >
                <option value="ALL">All Modes</option>
                <option value="DEMO">Demo (CICIDS2017)</option>
                <option value="LIVE">Live (TShark/PCAP)</option>
              </select>
              <select
                value={classificationFilter}
                onChange={(e) => setClassificationFilter(e.target.value)}
                className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200"
              >
                <option value="">All Classifications</option>
                <option value="ANOMALOUS">ANOMALOUS</option>
                <option value="SUSPICIOUS">SUSPICIOUS</option>
                <option value="NORMAL">NORMAL</option>
              </select>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200"
              >
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Classification</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2 pr-3">Flow</th>
                  <th className="py-2 pr-3">Anomaly Type</th>
                  <th className="py-2 pr-3">Mode</th>
                  <th className="py-2">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredAnomalies.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => setSelected(item)}
                    className="hover:bg-slate-900/60 cursor-pointer"
                  >
                    <td className="py-2.5 pr-3 font-semibold">
                      <span
                        className={
                          item.classification === "ANOMALOUS"
                            ? "text-rose-400"
                            : item.classification === "SUSPICIOUS"
                            ? "text-amber-400"
                            : "text-emerald-400"
                        }
                      >
                        {item.classification}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          item.severity === "CRITICAL"
                            ? "bg-rose-500/20 text-rose-300"
                            : item.severity === "HIGH"
                            ? "bg-orange-500/20 text-orange-300"
                            : item.severity === "MEDIUM"
                            ? "bg-amber-500/20 text-amber-300"
                            : "bg-emerald-500/15 text-emerald-300"
                        }`}
                      >
                        {item.severity}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono">{item.anomaly_score}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">
                      {item.source_ip} → {item.dest_ip}:{item.dst_port} ({item.protocol})
                    </td>
                    <td className="py-2.5 pr-3 text-slate-300">{item.anomaly_type}</td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] ${
                          item.is_simulated
                            ? "bg-purple-500/15 text-purple-300"
                            : "bg-emerald-500/15 text-emerald-300"
                        }`}
                      >
                        {item.is_simulated ? "DEMO" : "LIVE"}
                      </span>
                    </td>
                    <td className="py-2.5 text-slate-400">
                      {item.detected_at
                        ? new Date(item.detected_at).toLocaleString()
                        : "--"}
                    </td>
                  </tr>
                ))}
                {filteredAnomalies.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-500">
                      No anomaly records match the selected filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
