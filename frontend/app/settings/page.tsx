"use client";

import React, { useEffect, useState } from "react";
import AppShell from "@/components/AppShell";
import { useAuth } from "@/hooks/useAuth";
import API from "@/services/api";
import type { User } from "@/types";

interface MLMetricsPayload {
  trained: boolean;
  dataset: string;
  best_supervised_model?: string;
  anomaly_detection_model?: string;
  models: {
    model_name: string;
    model_type: string;
    metrics: {
      accuracy: number;
      precision: number;
      recall: number;
      f1_score: number;
      false_positive_rate: number;
      detection_rate: number;
    } | null;
  }[];
}

export default function SettingsPage() {
  const { user, setUser } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || "");
  const [email, setEmail] = useState(user?.email || "");
  const [passwords, setPasswords] = useState({
    current_password: "",
    new_password: "",
  });
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [mlSummary, setMlSummary] = useState<MLMetricsPayload | null>(null);

  useEffect(() => {
    if (user) {
      setFullName(user.full_name);
      setEmail(user.email);
    }
  }, [user]);

  useEffect(() => {
    API.get<MLMetricsPayload>("/api/detection/models/summary")
      .then((res) => setMlSummary(res.data))
      .catch(() => {});
  }, []);

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg("");
    setErr("");
    try {
      const res = await API.put<User>("/api/auth/profile", {
        full_name: fullName,
        email,
      });
      setUser(res.data);
      setMsg("Profile updated successfully.");
    } catch (e2: unknown) {
      setErr(
        (e2 as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to update profile."
      );
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg("");
    setErr("");
    try {
      await API.post("/api/auth/change-password", passwords);
      setMsg("Password changed. Please sign in again on next session.");
      setPasswords({ current_password: "", new_password: "" });
    } catch (e2: unknown) {
      setErr(
        (e2 as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to change password."
      );
    }
  };

  return (
    <AppShell>
      <div className="space-y-6">
        <div>
          <h2 className="text-2xl font-bold text-white">Platform & Profile Settings</h2>
          <p className="text-xs text-slate-400 mt-1">
            Manage account security and review evaluated CICIDS2017 ML engine benchmarks
          </p>
        </div>

        {msg && (
          <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
            {msg}
          </div>
        )}
        {err && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {err}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <form onSubmit={handleProfileSave} className="soc-card rounded-xl p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">Profile Information</h3>
            <div>
              <label className="block text-slate-400 mb-1">Full Name</label>
              <input
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded bg-cyan-600 text-white font-semibold"
            >
              Save Profile
            </button>
          </form>

          <form onSubmit={handlePasswordChange} className="soc-card rounded-xl p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">Change Password</h3>
            <div>
              <label className="block text-slate-400 mb-1">Current Password</label>
              <input
                type="password"
                value={passwords.current_password}
                onChange={(e) =>
                  setPasswords({ ...passwords, current_password: e.target.value })
                }
                required
                className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">
                New Password (min 12 chars)
              </label>
              <input
                type="password"
                value={passwords.new_password}
                onChange={(e) =>
                  setPasswords({ ...passwords, new_password: e.target.value })
                }
                required
                minLength={12}
                className="w-full bg-slate-900 border border-slate-800 rounded px-3 py-2 text-slate-100"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded bg-blue-600 text-white font-semibold"
            >
              Update Password
            </button>
          </form>
        </div>

        {/* Actual ML Evaluation Metrics Table */}
        <div className="soc-card rounded-xl p-5 overflow-x-auto">
          <h3 className="text-sm font-semibold text-white mb-1">
            Evaluated ML Model Benchmarks ({mlSummary?.dataset || "CICIDS2017"})
          </h3>
          <p className="text-[11px] text-slate-400 mb-3">
            Actual metrics recorded from stratified CICIDS2017 test evaluation.
          </p>
          {mlSummary?.trained ? (
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Model</th>
                  <th className="py-2 pr-3">Accuracy</th>
                  <th className="py-2 pr-3">Precision</th>
                  <th className="py-2 pr-3">Recall</th>
                  <th className="py-2 pr-3">F1-score</th>
                  <th className="py-2">False Positive Rate</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {mlSummary.models.map((m) => (
                  <tr key={m.model_name}>
                    <td className="py-2 pr-3 font-semibold text-white">
                      {m.model_name}
                    </td>
                    <td className="py-2 pr-3">
                      {m.metrics ? `${(m.metrics.accuracy * 100).toFixed(2)}%` : "--"}
                    </td>
                    <td className="py-2 pr-3">
                      {m.metrics ? `${(m.metrics.precision * 100).toFixed(2)}%` : "--"}
                    </td>
                    <td className="py-2 pr-3 text-cyan-300">
                      {m.metrics ? `${(m.metrics.recall * 100).toFixed(2)}%` : "--"}
                    </td>
                    <td className="py-2 pr-3">
                      {m.metrics ? `${(m.metrics.f1_score * 100).toFixed(2)}%` : "--"}
                    </td>
                    <td className="py-2 text-amber-300">
                      {m.metrics
                        ? `${(m.metrics.false_positive_rate * 100).toFixed(2)}%`
                        : "--"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="text-xs text-slate-500">
              ML models have not been trained yet. Run preprocessing & training scripts in `ml_engine/` to populate real evaluation benchmarks.
            </p>
          )}
        </div>
      </div>
    </AppShell>
  );
}
