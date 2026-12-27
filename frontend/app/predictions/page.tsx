"use client";

import React, { useEffect, useState } from "react";
import { Brain, RefreshCw, ShieldAlert } from "lucide-react";
import AppShell from "@/components/AppShell";
import API from "@/services/api";
import type { IntrusionPredictionItem } from "@/types";

export default function PredictionsPage() {
  const [predictions, setPredictions] = useState<IntrusionPredictionItem[]>([]);
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [severityFilter, setSeverityFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [selected, setSelected] = useState<IntrusionPredictionItem | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const [form, setForm] = useState({
    source_ip: "198.51.100.77",
    dest_ip: "10.0.0.22",
    src_port: 54321,
    dst_port: 80,
    protocol: "TCP",
    packet_count: 250,
    byte_count: 250000,
    duration_ms: 15.0,
    syn_count: 14,
    ack_count: 0,
  });

  const loadPredictions = async () => {
    try {
      const res = await API.get<IntrusionPredictionItem[]>(
        "/api/detection/predictions",
        {
          params: {
            attack_category: categoryFilter === "ALL" ? undefined : categoryFilter,
            severity: severityFilter || undefined,
            limit: 80,
          },
        }
      );
      setPredictions(res.data);
    } catch {
      // ignore initial error
    }
  };

  useEffect(() => {
    loadPredictions();
  }, [categoryFilter, severityFilter]);

  const handlePredict = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const durSec = Math.max(form.duration_ms / 1000, 0.001);
      const res = await API.post<IntrusionPredictionItem>("/api/detection/predict", {
        source_ip: form.source_ip,
        dest_ip: form.dest_ip,
        src_port: Number(form.src_port),
        dst_port: Number(form.dst_port),
        protocol: form.protocol,
        packet_count: Number(form.packet_count),
        byte_count: Number(form.byte_count),
        duration_ms: Number(form.duration_ms),
        mode: "DEMO",
        persist: true,
        create_alert_on_attack: true,
        features: {
          "Destination Port": Number(form.dst_port),
          "Flow Duration": Number(form.duration_ms) * 1000,
          "Total Fwd Packets": Number(form.packet_count),
          "Total Backward Packets": 0,
          "Total Length of Fwd Packets": Number(form.byte_count),
          "Total Length of Bwd Packets": 0,
          "Flow Bytes/s": Number(form.byte_count) / durSec,
          "Flow Packets/s": Number(form.packet_count) / durSec,
          "SYN Flag Count": Number(form.syn_count),
          "ACK Flag Count": Number(form.ack_count),
          "Average Packet Size":
            Number(form.byte_count) / Math.max(1, Number(form.packet_count)),
        },
      });
      setSelected(res.data);
      await loadPredictions();
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Prediction request failed."
      );
    } finally {
      setBusy(false);
    }
  };

  const filtered = predictions.filter((p) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      (p.source_ip || "").toLowerCase().includes(q) ||
      (p.dest_ip || "").toLowerCase().includes(q) ||
      p.attack_category.toLowerCase().includes(q)
    );
  });

  return (
    <AppShell
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      onLiveEvent={loadPredictions}
    >
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">
              Intrusion Prediction & Risk Scoring
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              AI-assisted attack category classification, confidence & transparent risk assessment (never claims guaranteed future attacks)
            </p>
          </div>
          <button
            onClick={loadPredictions}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300 hover:text-white"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>

        {/* Predictor Form */}
        <div className="soc-card rounded-xl p-5">
          <div className="flex items-center gap-2 mb-3">
            <Brain className="w-4 h-4 text-purple-400" />
            <h3 className="text-sm font-semibold text-white">
              Run Intrusion Classification & Risk Assessment
            </h3>
          </div>
          <form
            onSubmit={handlePredict}
            className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs"
          >
            <input
              placeholder="Source IP"
              value={form.source_ip}
              onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            />
            <input
              placeholder="Dest IP"
              value={form.dest_ip}
              onChange={(e) => setForm({ ...form, dest_ip: e.target.value })}
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            />
            <input
              type="number"
              placeholder="Dest Port"
              value={form.dst_port}
              onChange={(e) =>
                setForm({ ...form, dst_port: Number(e.target.value) })
              }
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            />
            <input
              type="number"
              placeholder="Packets"
              value={form.packet_count}
              onChange={(e) =>
                setForm({ ...form, packet_count: Number(e.target.value) })
              }
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            />
            <input
              type="number"
              placeholder="Bytes"
              value={form.byte_count}
              onChange={(e) =>
                setForm({ ...form, byte_count: Number(e.target.value) })
              }
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            />
            <input
              type="number"
              step="0.1"
              placeholder="Duration ms"
              value={form.duration_ms}
              onChange={(e) =>
                setForm({ ...form, duration_ms: Number(e.target.value) })
              }
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            />
            <input
              type="number"
              placeholder="SYN Count"
              value={form.syn_count}
              onChange={(e) =>
                setForm({ ...form, syn_count: Number(e.target.value) })
              }
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            />
            <input
              type="number"
              placeholder="ACK Count"
              value={form.ack_count}
              onChange={(e) =>
                setForm({ ...form, ack_count: Number(e.target.value) })
              }
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            />
            <select
              value={form.protocol}
              onChange={(e) => setForm({ ...form, protocol: e.target.value })}
              className="bg-slate-900 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
            >
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="HTTP">HTTP</option>
              <option value="DNS">DNS</option>
            </select>
            <button
              type="submit"
              disabled={busy}
              className="py-2 px-3 rounded bg-gradient-to-r from-purple-600 to-blue-600 text-white font-semibold disabled:opacity-50"
            >
              {busy ? "Predicting..." : "Classify Flow"}
            </button>
          </form>

          {error && <p className="mt-2 text-xs text-rose-300">{error}</p>}

          {selected && (
            <div className="mt-4 p-4 rounded-xl bg-slate-900/90 border border-purple-500/30 text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-purple-400" />
                  <span className="font-bold text-white">
                    {selected.predicted_class} — {selected.attack_category}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                    Risk Score: {selected.risk_score}/100
                  </span>
                  {selected.confidence_score != null && (
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-purple-300">
                      Model Confidence: {(selected.confidence_score * 100).toFixed(1)}%
                    </span>
                  )}
                </div>
                <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-semibold">
                  {selected.threat_severity}
                </span>
              </div>
              <p className="text-slate-300">{selected.explanation}</p>
            </div>
          )}
        </div>

        {/* Prediction Table */}
        <div className="soc-card rounded-xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
            <h3 className="text-sm font-semibold text-white">
              Recent Intrusion Predictions ({filtered.length})
            </h3>
            <div className="flex items-center gap-2 text-xs">
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-200"
              >
                <option value="ALL">All Categories</option>
                <option value="BENIGN">BENIGN</option>
                <option value="DoS">DoS</option>
                <option value="DDoS">DDoS</option>
                <option value="PortScan">PortScan</option>
                <option value="FTP-Patator">FTP-Patator</option>
                <option value="SSH-Patator">SSH-Patator</option>
                <option value="Web Attack">Web Attack</option>
                <option value="Bot">Bot</option>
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
                  <th className="py-2 pr-3">Class</th>
                  <th className="py-2 pr-3">Attack Category</th>
                  <th className="py-2 pr-3">Risk Score</th>
                  <th className="py-2 pr-3">Confidence</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Flow</th>
                  <th className="py-2">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filtered.map((p) => (
                  <tr
                    key={p.id}
                    onClick={() => setSelected(p)}
                    className="hover:bg-slate-900/50 cursor-pointer"
                  >
                    <td className="py-2.5 pr-3 font-semibold">
                      <span
                        className={
                          p.predicted_class === "ATTACK"
                            ? "text-rose-400"
                            : "text-emerald-400"
                        }
                      >
                        {p.predicted_class}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-white font-medium">
                      {p.attack_category}
                    </td>
                    <td className="py-2.5 pr-3 font-mono">{p.risk_score}</td>
                    <td className="py-2.5 pr-3 font-mono">
                      {p.confidence_score != null
                        ? `${(p.confidence_score * 100).toFixed(1)}%`
                        : "--"}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          p.threat_severity === "CRITICAL"
                            ? "bg-rose-500/20 text-rose-300"
                            : p.threat_severity === "HIGH"
                            ? "bg-orange-500/20 text-orange-300"
                            : p.threat_severity === "MEDIUM"
                            ? "bg-amber-500/20 text-amber-300"
                            : "bg-emerald-500/15 text-emerald-300"
                        }`}
                      >
                        {p.threat_severity}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">
                      {p.source_ip} → {p.dest_ip}:{p.dst_port} ({p.protocol})
                    </td>
                    <td className="py-2.5 text-slate-400">
                      {p.predicted_at
                        ? new Date(p.predicted_at).toLocaleString()
                        : "--"}
                    </td>
                  </tr>
                ))}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-500">
                      No intrusion predictions recorded yet.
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
