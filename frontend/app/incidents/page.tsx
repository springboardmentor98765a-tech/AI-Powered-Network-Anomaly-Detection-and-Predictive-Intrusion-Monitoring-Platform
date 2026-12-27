"use client";

import React, { useEffect, useState } from "react";
import { Lock, RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import API from "@/services/api";
import type { IncidentItem } from "@/types";

const STATUSES = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE POSITIVE"] as const;

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [selected, setSelected] = useState<IncidentItem | null>(null);
  const [notesInput, setNotesInput] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");

  const loadIncidents = async () => {
    try {
      const res = await API.get<{ total: number; items: IncidentItem[] }>(
        "/api/incidents",
        { params: { status: statusFilter || undefined, limit: 100 } }
      );
      setIncidents(res.data.items);
      if (selected) {
        const updated = res.data.items.find((i) => i.id === selected.id);
        if (updated) setSelected(updated);
      }
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to fetch incidents."
      );
    }
  };

  useEffect(() => {
    loadIncidents();
  }, [statusFilter]);

  const handleUpdateIncident = async (
    incidentId: number,
    payload: { status?: string; notes?: string }
  ) => {
    setMsg("");
    setError("");
    try {
      const res = await API.patch<IncidentItem>(
        `/api/incidents/${incidentId}`,
        payload
      );
      setSelected(res.data);
      setMsg(`Incident #${incidentId} updated.`);
      await loadIncidents();
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Failed to update incident."
      );
    }
  };

  return (
    <AppShell onLiveEvent={loadIncidents}>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">Incident Management</h2>
            <p className="text-xs text-slate-400 mt-1">
              Investigate escalated security incidents, document triage notes & track resolution history
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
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
            <button
              onClick={loadIncidents}
              className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 hover:text-white"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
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

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          {/* Incident List */}
          <div className="soc-card rounded-xl p-5 lg:col-span-2 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Security Incidents ({incidents.length})
            </h3>
            {incidents.length === 0 ? (
              <p className="text-xs text-slate-500 py-8 text-center">
                No incidents created yet. Escalate an alert from Security Alerts to begin triage.
              </p>
            ) : (
              incidents.map((inc) => (
                <div
                  key={inc.id}
                  onClick={() => {
                    setSelected(inc);
                    setNotesInput(inc.notes || "");
                  }}
                  className={`p-4 rounded-xl border cursor-pointer transition text-xs space-y-1.5 ${
                    selected?.id === inc.id
                      ? "bg-cyan-500/10 border-cyan-500/40"
                      : "bg-slate-900/80 border-slate-800 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-white flex items-center gap-2">
                      <Lock className="w-3.5 h-3.5 text-cyan-400" />
                      #{inc.id} — {inc.title}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300 font-semibold text-[10px]">
                      {inc.status}
                    </span>
                  </div>
                  {inc.alert && (
                    <p className="text-slate-400 font-mono">
                      {inc.alert.source_ip} → {inc.alert.dest_ip}:{inc.alert.dst_port} ({inc.alert.protocol}) · Risk {inc.alert.risk_score}
                    </p>
                  )}
                  <p className="text-slate-400">
                    Assignee: {inc.assignee_name || "Unassigned"} · Created{" "}
                    {inc.created_at
                      ? new Date(inc.created_at).toLocaleString()
                      : "--"}
                  </p>
                </div>
              ))
            )}
          </div>

          {/* Detail & History Drawer */}
          <div className="soc-card rounded-xl p-5 text-xs space-y-4">
            <h3 className="text-sm font-semibold text-white">
              Incident Details & History
            </h3>
            {!selected ? (
              <p className="text-slate-500">
                Select an incident to inspect linked alert telemetry, update status, and record investigation notes.
              </p>
            ) : (
              <>
                <div className="space-y-2">
                  <p className="font-semibold text-white text-sm">{selected.title}</p>
                  <label className="block text-slate-400">Status</label>
                  <select
                    value={selected.status}
                    onChange={(e) =>
                      handleUpdateIncident(selected.id, { status: e.target.value })
                    }
                    className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
                  >
                    {STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-2">
                  <label className="block text-slate-400">Investigation Notes</label>
                  <textarea
                    rows={4}
                    value={notesInput}
                    onChange={(e) => setNotesInput(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 rounded p-2.5 text-slate-100"
                  />
                  <button
                    onClick={() =>
                      handleUpdateIncident(selected.id, { notes: notesInput })
                    }
                    className="w-full py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold"
                  >
                    Save Notes
                  </button>
                </div>

                <div className="space-y-2 pt-2 border-t border-slate-800">
                  <h4 className="font-semibold text-slate-300">Audit History</h4>
                  <div className="space-y-1.5 max-h-56 overflow-y-auto">
                    {selected.history.map((h) => (
                      <div
                        key={h.id}
                        className="p-2 rounded bg-slate-900/90 border border-slate-800"
                      >
                        <p className="font-semibold text-cyan-300">{h.action}</p>
                        <p className="text-slate-400">
                          {h.timestamp
                            ? new Date(h.timestamp).toLocaleString()
                            : "--"}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </AppShell>
  );
}
