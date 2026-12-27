"use client";

import React, { useEffect, useState } from "react";
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Database,
  Play,
  Radio,
  RefreshCw,
  Square,
  Upload,
  Wifi,
} from "lucide-react";
import {
  Area,
  AreaChart,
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
import type {
  NetworkInterfaceInfo,
  SensorSnapshot,
  TrafficAnalytics,
} from "@/types";

const COLORS = ["#06b6d4", "#3b82f6", "#8b5cf6", "#10b981", "#f59e0b"];

export default function MonitoringPage() {
  const [mode, setMode] = useState<"DEMO" | "LIVE">("DEMO");
  const [filterMode, setFilterMode] = useState<"ALL" | "DEMO" | "LIVE">("ALL");
  const [sensor, setSensor] = useState<SensorSnapshot | null>(null);
  const [interfaces, setInterfaces] = useState<NetworkInterfaceInfo[]>([]);
  const [selectedInterface, setSelectedInterface] = useState("");
  const [captureFilter, setCaptureFilter] = useState("ip");
  const [demoCategory, setDemoCategory] = useState("ALL");
  const [traffic, setTraffic] = useState<TrafficAnalytics | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [statusMsg, setStatusMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const loadData = async () => {
    try {
      const [statusRes, ifaceRes, trafficRes] = await Promise.all([
        API.get<SensorSnapshot>("/api/network/status"),
        API.get<{ tshark_available: boolean; interfaces: NetworkInterfaceInfo[] }>(
          "/api/network/interfaces"
        ),
        API.get<TrafficAnalytics>("/api/network/traffic", {
          params: { mode: filterMode, limit: 60 },
        }),
      ]);
      setSensor(statusRes.data);
      setInterfaces(ifaceRes.data.interfaces);
      if (!selectedInterface && ifaceRes.data.interfaces.length > 0) {
        setSelectedInterface(ifaceRes.data.interfaces[0].name);
      }
      setTraffic(trafficRes.data);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Failed to load network monitoring data.";
      setError(msg);
    }
  };

  useEffect(() => {
    loadData();
  }, [filterMode]);

  useEffect(() => {
    if (!sensor?.running) return;
    const timer = setInterval(loadData, 4000);
    return () => clearInterval(timer);
  }, [sensor?.running, filterMode]);

  const handleStart = async () => {
    setError("");
    setStatusMsg("");
    setBusy(true);
    try {
      const res = await API.post<SensorSnapshot>("/api/network/start", {
        mode,
        interface_name: mode === "LIVE" ? selectedInterface : "CICIDS2017-Test-Stream",
        capture_filter: captureFilter,
        duration_sec: 10,
        batch_size: 15,
      });
      setSensor(res.data);
      setStatusMsg(
        mode === "DEMO"
          ? "Started Dataset Demonstration stream (CICIDS2017 held-out test split)."
          : `Started Live TShark capture on ${selectedInterface}.`
      );
      await loadData();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to start monitoring.";
      setError(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setError("");
    try {
      const res = await API.post<SensorSnapshot>("/api/network/stop");
      setSensor(res.data);
      setStatusMsg("Monitoring stopped.");
      await loadData();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to stop monitoring.";
      setError(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleSingleDemoBatch = async () => {
    setBusy(true);
    setError("");
    setStatusMsg("");
    try {
      const res = await API.post<{
        flows_ingested: number;
        anomalous_flows: number;
        suspicious_flows: number;
      }>("/api/network/demo/replay", {
        batch_size: 20,
        category: demoCategory === "ALL" ? null : demoCategory,
      });
      setStatusMsg(
        `Ingested ${res.data.flows_ingested} CICIDS2017 test flows (${res.data.anomalous_flows} anomalous, ${res.data.suspicious_flows} suspicious).`
      );
      await loadData();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Demo replay failed.";
      setError(msg);
    } finally {
      setBusy(false);
    }
  };

  const handlePcapUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setError("");
    setStatusMsg("");
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await API.post<{ flows_ingested: number; anomalous_flows: number }>(
        "/api/network/pcap/analyze",
        formData,
        { headers: { "Content-Type": "multipart/form-data" } }
      );
      setStatusMsg(
        `Analyzed PCAP "${file.name}": ${res.data.flows_ingested} flows extracted (${res.data.anomalous_flows} anomalous).`
      );
      await loadData();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "PCAP analysis failed.";
      setError(msg);
    } finally {
      setBusy(false);
      e.target.value = "";
    }
  };

  const filteredFlows = (traffic?.recent_flows || []).filter((f) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      f.source_ip.toLowerCase().includes(q) ||
      f.dest_ip.toLowerCase().includes(q) ||
      f.protocol.toLowerCase().includes(q) ||
      String(f.dst_port).includes(q)
    );
  });

  return (
    <AppShell
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      onLiveEvent={loadData}
    >
      <div className="space-y-6">
        {/* Title & Mode Banner */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">Network Monitoring</h2>
            <p className="text-xs text-slate-400 mt-1">
              Real-time flow telemetry, TShark sensor control, PCAP ingestion & CICIDS2017 demonstration mode
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`px-3 py-1 rounded-full text-xs font-semibold border ${
                sensor?.tshark_available
                  ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                  : "bg-amber-500/15 text-amber-300 border-amber-500/30"
              }`}
            >
              {sensor?.tshark_available
                ? "TShark Binary Ready"
                : "TShark Not Installed (Demo & .pcap Upload Ready)"}
            </span>
          </div>
        </div>

        {/* Control Panel */}
        <div className="soc-card rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
            <div className="flex items-center gap-2">
              <button
                onClick={() => setMode("DEMO")}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold border transition ${
                  mode === "DEMO"
                    ? "bg-purple-500/20 text-purple-300 border-purple-500/40"
                    : "bg-slate-900 text-slate-400 border-slate-800 hover:text-white"
                }`}
              >
                <Database className="w-3.5 h-3.5" />
                A. Dataset Demonstration Mode (CICIDS2017)
              </button>
              <button
                onClick={() => setMode("LIVE")}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold border transition ${
                  mode === "LIVE"
                    ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                    : "bg-slate-900 text-slate-400 border-slate-800 hover:text-white"
                }`}
              >
                <Radio className="w-3.5 h-3.5" />
                B. Live Monitoring Mode (TShark Sensor)
              </button>
            </div>

            <div className="flex items-center gap-2">
              {!sensor?.running ? (
                <button
                  onClick={handleStart}
                  disabled={busy}
                  className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-xs font-semibold hover:opacity-95 disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5" />
                  Start Monitoring
                </button>
              ) : (
                <button
                  onClick={handleStop}
                  disabled={busy}
                  className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-rose-600 text-white text-xs font-semibold hover:bg-rose-500 disabled:opacity-50"
                >
                  <Square className="w-3.5 h-3.5" />
                  Stop Monitoring
                </button>
              )}
              <button
                onClick={loadData}
                className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 hover:text-white"
                title="Refresh"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {mode === "DEMO" ? (
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="space-y-1">
                <p className="text-xs font-semibold text-purple-300">
                  Simulated Replay Labelled Clearly: CICIDS2017 Held-Out Test Split
                </p>
                <p className="text-[11px] text-slate-400">
                  Streams real CICIDS2017 test records (never seen during training) through the Anomaly Detection engine.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={demoCategory}
                  onChange={(e) => setDemoCategory(e.target.value)}
                  className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200"
                >
                  <option value="ALL">All Categories (Mixed)</option>
                  <option value="BENIGN">BENIGN</option>
                  <option value="DoS">DoS</option>
                  <option value="DDoS">DDoS</option>
                  <option value="PortScan">PortScan</option>
                  <option value="FTP-Patator">FTP-Patator</option>
                  <option value="SSH-Patator">SSH-Patator</option>
                  <option value="Web Attack">Web Attack</option>
                  <option value="Bot">Bot</option>
                </select>
                <button
                  onClick={handleSingleDemoBatch}
                  disabled={busy}
                  className="px-3.5 py-2 rounded-lg bg-purple-600/80 hover:bg-purple-500 text-white text-xs font-semibold disabled:opacity-50"
                >
                  Ingest 1 Demo Batch (20 flows)
                </button>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
              <div>
                <label className="block text-xs text-slate-400 mb-1">
                  Authorized Network Interface
                </label>
                <select
                  value={selectedInterface}
                  onChange={(e) => setSelectedInterface(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200"
                >
                  {interfaces.map((iface) => (
                    <option key={iface.name} value={iface.name}>
                      {iface.friendly_name} {iface.ip_address ? `(${iface.ip_address})` : ""}{" "}
                      [{iface.source}]
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">
                  BPF Capture Filter (bounded metadata only)
                </label>
                <input
                  type="text"
                  value={captureFilter}
                  onChange={(e) => setCaptureFilter(e.target.value)}
                  placeholder="ip"
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200"
                />
              </div>
              <div>
                <label className="flex items-center justify-center gap-2 w-full px-3 py-2 rounded-lg bg-slate-900 border border-dashed border-cyan-500/40 text-xs text-cyan-300 cursor-pointer hover:bg-slate-800/70">
                  <Upload className="w-3.5 h-3.5" />
                  <span>Analyze Local .PCAP / .PCAPNG File</span>
                  <input
                    type="file"
                    accept=".pcap,.pcapng"
                    onChange={handlePcapUpload}
                    className="hidden"
                  />
                </label>
              </div>
            </div>
          )}

          {statusMsg && (
            <div className="p-2.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-xs text-cyan-300">
              {statusMsg}
            </div>
          )}
          {error && (
            <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
              {error}
            </div>
          )}
        </div>

        {/* Live Packet Statistics */}
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
          <div className="soc-card rounded-xl p-4">
            <p className="text-[11px] text-slate-400 flex items-center justify-between">
              Total Packets <Activity className="w-3.5 h-3.5 text-cyan-400" />
            </p>
            <p className="text-xl font-bold text-white mt-1.5">
              {(traffic?.summary.total_packets ?? 0).toLocaleString()}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-[11px] text-slate-400 flex items-center justify-between">
              Incoming Packets <ArrowDownLeft className="w-3.5 h-3.5 text-emerald-400" />
            </p>
            <p className="text-xl font-bold text-emerald-400 mt-1.5">
              {(traffic?.summary.incoming_packets ?? 0).toLocaleString()}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-[11px] text-slate-400 flex items-center justify-between">
              Outgoing Packets <ArrowUpRight className="w-3.5 h-3.5 text-blue-400" />
            </p>
            <p className="text-xl font-bold text-blue-400 mt-1.5">
              {(traffic?.summary.outgoing_packets ?? 0).toLocaleString()}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-[11px] text-slate-400 flex items-center justify-between">
              Total Network Flows <Wifi className="w-3.5 h-3.5 text-purple-400" />
            </p>
            <p className="text-xl font-bold text-white mt-1.5">
              {traffic?.summary.total_flows ?? 0}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-[11px] text-slate-400">Active / Suspicious</p>
            <p className="text-xl font-bold text-amber-400 mt-1.5">
              {traffic?.summary.active_connections ?? 0}{" "}
              <span className="text-xs font-normal text-rose-400">
                ({traffic?.summary.detected_anomalies ?? 0} anomalies)
              </span>
            </p>
          </div>
        </div>

        {/* Charts */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="soc-card rounded-xl p-5 lg:col-span-2">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-white">
                Incoming vs Outgoing Traffic Volume
              </h3>
              <select
                value={filterMode}
                onChange={(e) =>
                  setFilterMode(e.target.value as "ALL" | "DEMO" | "LIVE")
                }
                className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1 text-xs text-slate-300"
              >
                <option value="ALL">All Sources (Live + Demo)</option>
                <option value="DEMO">Demo Mode Only</option>
                <option value="LIVE">Live TShark/PCAP Only</option>
              </select>
            </div>
            <div className="h-60">
              {traffic?.traffic_trend && traffic.traffic_trend.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={traffic.traffic_trend}>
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
                      dataKey="incoming"
                      name="Incoming Packets"
                      stroke="#10b981"
                      fill="#10b981"
                      fillOpacity={0.2}
                    />
                    <Area
                      type="monotone"
                      dataKey="outgoing"
                      name="Outgoing Packets"
                      stroke="#3b82f6"
                      fill="#3b82f6"
                      fillOpacity={0.2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500">
                  No traffic batches recorded for this filter.
                </div>
              )}
            </div>
          </div>

          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              Protocol Distribution
            </h3>
            <div className="h-60">
              {traffic?.protocol_distribution &&
              traffic.protocol_distribution.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={traffic.protocol_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="protocol" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1324",
                        borderColor: "#1e293b",
                        fontSize: "12px",
                      }}
                    />
                    <Bar dataKey="packets" radius={[4, 4, 0, 0]}>
                      {traffic.protocol_distribution.map((_, idx) => (
                        <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500">
                  No protocol stats yet
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Top Source & Destination IPs */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              Top Source IP Addresses
            </h3>
            <div className="space-y-2 text-xs">
              {(traffic?.top_source_ips || []).map((row) => (
                <div
                  key={row.ip}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-slate-900/80 border border-slate-800"
                >
                  <span className="font-mono text-cyan-300">{row.ip}</span>
                  <span className="text-slate-300">
                    {row.flows} flows · {row.packets.toLocaleString()} pkts ·{" "}
                    {(row.bytes / 1024).toFixed(1)} KB
                  </span>
                </div>
              ))}
              {(!traffic?.top_source_ips || traffic.top_source_ips.length === 0) && (
                <p className="text-slate-500">No source IPs recorded yet.</p>
              )}
            </div>
          </div>

          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              Top Destination IP Addresses
            </h3>
            <div className="space-y-2 text-xs">
              {(traffic?.top_dest_ips || []).map((row) => (
                <div
                  key={row.ip}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-slate-900/80 border border-slate-800"
                >
                  <span className="font-mono text-blue-300">{row.ip}</span>
                  <span className="text-slate-300">
                    {row.flows} flows · {row.packets.toLocaleString()} pkts ·{" "}
                    {(row.bytes / 1024).toFixed(1)} KB
                  </span>
                </div>
              ))}
              {(!traffic?.top_dest_ips || traffic.top_dest_ips.length === 0) && (
                <p className="text-slate-500">No destination IPs recorded yet.</p>
              )}
            </div>
          </div>
        </div>

        {/* Captured / Replayed Flows Table */}
        <div className="soc-card rounded-xl p-5 overflow-x-auto">
          <h3 className="text-sm font-semibold text-white mb-3">
            Recent Network Flows
          </h3>
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Destination</th>
                <th className="py-2 pr-3">Protocol</th>
                <th className="py-2 pr-3">Packets</th>
                <th className="py-2 pr-3">Bytes</th>
                <th className="py-2 pr-3">Duration</th>
                <th className="py-2 pr-3">Mode</th>
                <th className="py-2">Dataset Label</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredFlows.map((f) => (
                <tr key={f.id} className="hover:bg-slate-900/50">
                  <td className="py-2.5 pr-3 font-mono text-slate-200">
                    {f.source_ip}:{f.src_port}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-200">
                    {f.dest_ip}:{f.dst_port}
                  </td>
                  <td className="py-2.5 pr-3 text-cyan-300 font-semibold">
                    {f.protocol}
                  </td>
                  <td className="py-2.5 pr-3">{f.packet_count}</td>
                  <td className="py-2.5 pr-3">{f.byte_count.toLocaleString()} B</td>
                  <td className="py-2.5 pr-3">{f.duration_ms.toFixed(1)} ms</td>
                  <td className="py-2.5 pr-3">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        f.is_simulated
                          ? "bg-purple-500/15 text-purple-300"
                          : "bg-emerald-500/15 text-emerald-300"
                      }`}
                    >
                      {f.is_simulated ? "DEMO" : "LIVE"}
                    </span>
                  </td>
                  <td className="py-2.5 text-slate-400">
                    {f.ground_truth_label || "Live Capture"}
                  </td>
                </tr>
              ))}
              {filteredFlows.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    No network flows captured yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </AppShell>
  );
}
