"use client";

import React, { useEffect, useState } from "react";
import { Cpu, Play, RefreshCw } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import AppShell from "@/components/AppShell";
import API from "@/services/api";

interface ModelDetail {
  id: number;
  model_name: string;
  model_type: string;
  version: string;
  status: string;
  is_active: boolean;
  metrics: {
    accuracy: number;
    precision: number;
    recall: number;
    f1_score: number;
    roc_auc?: number | null;
    false_positive_rate: number;
    detection_rate: number;
    confusion_matrix?: number[][];
    feature_importance?: { feature: string; importance: number }[];
    notes?: string;
  } | null;
}

interface ModelsResponse {
  training_state: { in_progress: boolean; last_status: string; last_error?: string | null };
  dataset_summary?: {
    raw_rows: number;
    retained_rows: number;
    train_samples: number;
    test_samples: number;
    category_counts_modeling?: Record<string, number>;
  } | null;
  report?: {
    best_supervised_model?: string;
    selection_criterion?: string;
    anomaly_detection_model?: string;
    top_features?: { feature: string; importance: number }[];
    multiclass_model?: {
      model_name: string;
      accuracy: number;
      f1_weighted: number;
      live_28_feature_accuracy?: number;
      classes: string[];
    };
  } | null;
  models: ModelDetail[];
  prediction_history: {
    id: number;
    flow_id?: number;
    predicted_class: string;
    attack_category: string;
    threat_severity: string;
    risk_score: number;
    confidence_score?: number | null;
    timestamp?: string | null;
  }[];
}

export default function ModelsPage() {
  const [data, setData] = useState<ModelsResponse | null>(null);
  const [selectedModel, setSelectedModel] = useState<ModelDetail | null>(null);
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");

  const loadModels = async () => {
    try {
      const res = await API.get<ModelsResponse>("/api/models/metrics");
      setData(res.data);
      if (!selectedModel && res.data.models.length > 0) {
        setSelectedModel(res.data.models[0]);
      }
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to load AI model benchmarks."
      );
    }
  };

  useEffect(() => {
    loadModels();
  }, []);

  const handleTrain = async () => {
    setMsg("");
    setError("");
    try {
      const res = await API.post<{ message: string }>("/api/models/train", {
        confirm_retrain: true,
      });
      setMsg(res.data.message);
      await loadModels();
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail || "Unable to initiate model training (Admin role required)."
      );
    }
  };

  const topFeatures = data?.report?.top_features || [];

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold text-white">
              AI Detection & Model Management
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Actual CICIDS2017 model evaluation metrics, confusion matrices, feature importance & authorized training
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={handleTrain}
              disabled={data?.training_state?.in_progress}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-xs font-semibold disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {data?.training_state?.in_progress
                ? "Training In Progress..."
                : "Retrain Models (Admin)"}
            </button>
            <button
              onClick={loadModels}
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

        {/* Dataset & Selection Info */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Training Dataset</p>
            <p className="text-lg font-bold text-white mt-1">CICIDS2017</p>
            <p className="text-[11px] text-slate-400 mt-1">
              {data?.dataset_summary
                ? `${data.dataset_summary.train_samples.toLocaleString()} train / ${data.dataset_summary.test_samples.toLocaleString()} test`
                : "Awaiting preprocessing summary"}
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Best Supervised Model</p>
            <p className="text-lg font-bold text-cyan-300 mt-1">
              {data?.report?.best_supervised_model || "--"}
            </p>
            <p className="text-[11px] text-slate-400 mt-1">
              Selected by Recall, F1 & low FPR
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Anomaly Detection Model</p>
            <p className="text-lg font-bold text-purple-300 mt-1">
              Isolation Forest
            </p>
            <p className="text-[11px] text-slate-400 mt-1">
              Fit exclusively on BENIGN baseline
            </p>
          </div>
          <div className="soc-card rounded-xl p-4">
            <p className="text-slate-400">Multiclass Attack Classifier</p>
            <p className="text-lg font-bold text-emerald-400 mt-1">
              {data?.report?.multiclass_model
                ? `${(data.report.multiclass_model.accuracy * 100).toFixed(2)}% Acc`
                : "--"}
            </p>
            <p className="text-[11px] text-slate-400 mt-1">
              {data?.report?.multiclass_model?.classes?.length || 0} attack categories
            </p>
          </div>
        </div>

        {/* Comparison Table */}
        <div className="soc-card rounded-xl p-5 overflow-x-auto">
          <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" />
            Model Performance Comparison
          </h3>
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Model</th>
                <th className="py-2 pr-3">Accuracy</th>
                <th className="py-2 pr-3">Precision</th>
                <th className="py-2 pr-3">Recall</th>
                <th className="py-2 pr-3">F1-score</th>
                <th className="py-2 pr-3">False Positive Rate</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(data?.models || []).map((m) => (
                <tr
                  key={m.id}
                  onClick={() => setSelectedModel(m)}
                  className="hover:bg-slate-900/50 cursor-pointer"
                >
                  <td className="py-2.5 pr-3 font-semibold text-white">
                    {m.model_name}{" "}
                    {m.is_active && (
                      <span className="ml-1.5 px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 text-[10px]">
                        ACTIVE
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    {m.metrics ? `${(m.metrics.accuracy * 100).toFixed(2)}%` : "--"}
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    {m.metrics ? `${(m.metrics.precision * 100).toFixed(2)}%` : "--"}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-cyan-300">
                    {m.metrics ? `${(m.metrics.recall * 100).toFixed(2)}%` : "--"}
                  </td>
                  <td className="py-2.5 pr-3 font-mono">
                    {m.metrics ? `${(m.metrics.f1_score * 100).toFixed(2)}%` : "--"}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-amber-300">
                    {m.metrics
                      ? `${(m.metrics.false_positive_rate * 100).toFixed(2)}%`
                      : "--"}
                  </td>
                  <td className="py-2.5 text-emerald-400">{m.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Confusion Matrix & Feature Importance */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="soc-card rounded-xl p-5 text-xs space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Confusion Matrix — {selectedModel?.model_name || "Select a model"}
            </h3>
            {selectedModel?.metrics?.confusion_matrix ? (
              <div className="grid grid-cols-2 gap-3 max-w-md pt-2">
                <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/25">
                  <p className="text-slate-400">True Negative (Benign)</p>
                  <p className="text-xl font-bold text-emerald-300 mt-1">
                    {selectedModel.metrics.confusion_matrix[0][0].toLocaleString()}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/25">
                  <p className="text-slate-400">False Positive</p>
                  <p className="text-xl font-bold text-amber-300 mt-1">
                    {selectedModel.metrics.confusion_matrix[0][1].toLocaleString()}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/25">
                  <p className="text-slate-400">False Negative</p>
                  <p className="text-xl font-bold text-rose-300 mt-1">
                    {selectedModel.metrics.confusion_matrix[1][0].toLocaleString()}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/25">
                  <p className="text-slate-400">True Positive (Attack)</p>
                  <p className="text-xl font-bold text-cyan-300 mt-1">
                    {selectedModel.metrics.confusion_matrix[1][1].toLocaleString()}
                  </p>
                </div>
              </div>
            ) : (
              <p className="text-slate-500">No confusion matrix available yet.</p>
            )}
            {selectedModel?.metrics?.notes && (
              <p className="text-slate-400 pt-2">{selectedModel.metrics.notes}</p>
            )}
          </div>

          <div className="soc-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">
              Top Feature Importance (Random Forest)
            </h3>
            <div className="h-64">
              {topFeatures.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={topFeatures.slice(0, 10)} layout="vertical">
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis type="number" stroke="#64748b" fontSize={10} />
                    <YAxis
                      type="category"
                      dataKey="feature"
                      stroke="#94a3b8"
                      fontSize={10}
                      width={150}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1324",
                        borderColor: "#1e293b",
                        fontSize: "11px",
                      }}
                    />
                    <Bar dataKey="importance" fill="#06b6d4" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500">
                  Run training to compute feature importance.
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Prediction History */}
        <div className="soc-card rounded-xl p-5 overflow-x-auto">
          <h3 className="text-sm font-semibold text-white mb-3">
            Recent Prediction History
          </h3>
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">ID</th>
                <th className="py-2 pr-3">Flow ID</th>
                <th className="py-2 pr-3">Class</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2 pr-3">Risk Score</th>
                <th className="py-2 pr-3">Confidence</th>
                <th className="py-2">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(data?.prediction_history || []).map((h) => (
                <tr key={h.id}>
                  <td className="py-2 pr-3 text-slate-400">#{h.id}</td>
                  <td className="py-2 pr-3">#{h.flow_id ?? "--"}</td>
                  <td className="py-2 pr-3 font-semibold">{h.predicted_class}</td>
                  <td className="py-2 pr-3">{h.attack_category}</td>
                  <td className="py-2 pr-3 font-mono">{h.risk_score}</td>
                  <td className="py-2 pr-3 font-mono">
                    {h.confidence_score != null
                      ? `${(h.confidence_score * 100).toFixed(1)}%`
                      : "--"}
                  </td>
                  <td className="py-2 text-slate-400">
                    {h.timestamp ? new Date(h.timestamp).toLocaleString() : "--"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </AppShell>
  );
}
