"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, PlusCircle, RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import API from "@/services/api";
import type { SecurityAlertItem } from "@/types";

const STATUSES = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE POSITIVE"] as const;

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<SecurityAlertItem[]>([]);
  const [total, setTotal] = useState(0);
  const [severityFilter, setSeverityFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [selected, setSelected] = useState<SecurityAlertItem | null>(null);
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const router = useRouter();

  const loadAlerts = async () => {
    try {
      const res = await API.get<{ total: number; items: SecurityAlertItem[] }>(
        "/api/alerts",
        {
          params: {
            search: searchQuery.trim() || undefined,
            severity: severityFilter || undefined,
            attack_category: categoryFilter === "ALL" ? undefined : categoryFilter,
            status: statusFilter || undefined,
            date_from: dateFrom ? `${dateFrom}T00:00:00` : undefined,
            limit: 100,
          },
        }
      );
      setAlerts(res.data.items);
      setTotal(res.data.total);
      setError("");
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to fetch alerts."
      );
    }
  };

  useEffect(() => {
    loadAlerts();
  }, [severityFilter, categoryFilter, statusFilter, dateFrom, searchQuery]);

  const handleStatusChange = async (alertId: number, status: string) => {
    setMsg("");
    setError("");
    try {
      const res = await API.patch<SecurityAlertItem>(`/api/alerts/${alertId}`, {
        status,
      });
      setMsg(`Alert #${alertId} status updated to ${status}.`);
      if (selected?.id === alertId) setSelected(res.data);
      await loadAlerts();
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Failed to update alert status."
      );
    }
  };

  const handleEscalateToIncident = async (alert: SecurityAlertItem) => {
    setMsg("");
    setError("");
    try {
      await API.post("/api/incidents", {
        alert_id: alert.id,
        notes: `Escalated from Security Alert #${alert.id} (${alert.attack_category}, score ${alert.risk_score}).`,
      });
      setMsg(`Incident created from Alert #${alert.id}.`);
      router.push("/incidents");
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to create incident."
      );
    }
  };

  return (
    <AppShell
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      onLiveEvent={loadAlerts}
    >
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">Security Alerts</h2>
            <p className="text-xs text-slate-400 mt-1">
              Real-time threat prioritization, triage & escalation ({total} total alerts)
            </p>
          </div>
          <button
            onClick={loadAlerts}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300 hover:text-white"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>

        {/* Filters */}
        <div className="soc-card rounded-xl p-4 flex flex-wrap items-center gap-3 text-xs">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-200"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-200"
          >
            <option value="ALL">All Attack Types</option>
            <option value="DoS">DoS</option>
            <option value="DDoS">DDoS</option>
            <option value="PortScan">PortScan</option>
            <option value="FTP-Patator">FTP-Patator</option>
            <option value="SSH-Patator">SSH-Patator</option>
            <option value="Web Attack">Web Attack</option>
            <option value="Bot">Bot</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-200"
          >
            <option value="">All Statuses</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <input
            type="date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-200"
          />
        </div>

        {msg && (
          <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
            {msg}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {error}
          </div>
        )}

        {selected && (
          <div className="soc-card rounded-xl p-5 border-cyan-500/30 text-xs space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400" />
                <span className="text-sm font-bold text-white">
                  Alert #{selected.id} — {selected.attack_category}
                </span>
              </div>
              <button
                onClick={() => handleEscalateToIncident(selected)}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold"
              >
                <PlusCircle className="w-3.5 h-3.5" />
                Escalate to Incident
              </button>
            </div>
            <p className="text-slate-300">{selected.explanation}</p>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-slate-400">
              <div>
                Source: <span className="font-mono text-white">{selected.source_ip}:{selected.src_port}</span>
              </div>
              <div>
                Dest: <span className="font-mono text-white">{selected.dest_ip}:{selected.dst_port}</span>
              </div>
              <div>
                Protocol: <span className="text-cyan-300">{selected.protocol}</span>
              </div>
              <div>
                Risk Score: <span className="text-white font-bold">{selected.risk_score}</span>
              </div>
            </div>
          </div>
        )}

        <div className="soc-card rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Alert ID</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Attack Category</th>
                <th className="py-2 pr-3">Source → Dest</th>
                <th className="py-2 pr-3">Protocol</th>
                <th className="py-2 pr-3">Risk</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {alerts.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => setSelected(a)}
                  className="hover:bg-slate-900/50 cursor-pointer"
                >
                  <td className="py-2.5 pr-3 font-mono text-slate-400">#{a.id}</td>
                  <td className="py-2.5 pr-3">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        a.severity === "CRITICAL"
                          ? "bg-rose-500/20 text-rose-300"
                          : a.severity === "HIGH"
                          ? "bg-orange-500/20 text-orange-300"
                          : a.severity === "MEDIUM"
                          ? "bg-amber-500/20 text-amber-300"
                          : "bg-emerald-500/15 text-emerald-300"
                      }`}
                    >
                      {a.severity}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 text-white font-medium">
                    {a.attack_category}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">
                    {a.source_ip}:{a.src_port} → {a.dest_ip}:{a.dst_port}
                  </td>
                  <td className="py-2.5 pr-3 text-cyan-300">{a.protocol}</td>
                  <td className="py-2.5 pr-3 font-mono">{a.risk_score}</td>
                  <td className="py-2.5 pr-3" onClick={(e) => e.stopPropagation()}>
                    <select
                      value={a.status}
                      onChange={(e) => handleStatusChange(a.id, e.target.value)}
                      className="bg-slate-900 border border-slate-800 rounded px-2 py-1 text-[11px] text-slate-200"
                    >
                      {STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="py-2.5" onClick={(e) => e.stopPropagation()}>
                    <button
                      onClick={() => handleEscalateToIncident(a)}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-600 text-slate-200 hover:text-white text-[11px]"
                    >
                      Create Incident
                    </button>
                  </td>
                </tr>
              ))}
              {alerts.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    No security alerts match the selected criteria.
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
