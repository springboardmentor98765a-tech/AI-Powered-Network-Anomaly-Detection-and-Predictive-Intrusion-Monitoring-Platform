import React, { useEffect, useState } from 'react';
import { api } from '@/services/api';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableHeader,
  TableBody,
  TableHead,
  TableRow,
  TableCell,
} from '@/components/ui/table';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog';
import {
  Activity,
  ArrowRight,
  BrainCircuit,
  CheckCircle2,
  Cpu,
  Database,
  Download,
  ExternalLink,
  GitBranch,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  Cell,
} from 'recharts';

const TABS = [
  { id: 'training', label: 'ML Model Training' },
  { id: 'classification', label: 'Attack Classification' },
  { id: 'behavioral', label: 'Behavioral Analysis' },
  { id: 'workflows', label: 'Prediction Workflows' },
];

const FLOW_PRESETS = [
  { key: 'DDoS', label: 'DDoS', source_ip: '198.51.100.88', hint: 'Volumetric DDoS flow profile (CICIDS2017)' },
  { key: 'DoS', label: 'DoS', source_ip: '185.220.101.9', hint: 'Application-layer DoS exhaustion (CICIDS2017)' },
  { key: 'Brute Force', label: 'Brute Force', source_ip: '203.0.113.45', hint: 'FTP/SSH credential brute-force probe (CICIDS2017)' },
  { key: 'PortScan', label: 'PortScan', source_ip: '192.0.2.104', hint: 'TCP port reconnaissance sweep (CICIDS2017)' },
  { key: 'Web Attack', label: 'Web Attack', source_ip: '198.51.100.62', hint: 'Web payload injection probe (CICIDS2017)' },
  { key: 'BENIGN', label: 'Normal', source_ip: '10.0.1.54', hint: 'Normal baseline traffic (CICIDS2017)' },
];

const INITIAL_FLOW_FORM = {
  source_ip: '198.51.100.88',
  destination_port: 80,
  flow_duration: 72334143,
  total_fwd_packets: 9,
  total_bwd_packets: 6,
  fwd_packet_len_mean: 6.89,
  bwd_packet_len_mean: 1933.5,
  flow_bytes_per_s: 161.24,
  flow_packets_per_s: 0.21,
  flow_iat_mean: 5166724.5,
  syn_flag_count: 0,
  rst_flag_count: 0,
  psh_flag_count: 0,
  ack_flag_count: 1,
  label_hint: 'Volumetric DDoS flow profile (CICIDS2017)',
  features: null,
};

const VERDICT_STYLES = {
  SAFE: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  RISKY: 'bg-rose-50 text-rose-700 border-rose-200',
};

const RISK_STYLES = {
  CRITICAL: 'bg-rose-50 text-rose-700 border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-700 border-amber-200',
  LOW: 'bg-slate-100 text-slate-700 border-slate-200',
};

const BEHAVIOR_STYLES = {
  NORMAL: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  NOMINAL: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  DRIFT: 'bg-amber-50 text-amber-700 border-amber-200',
  DRIFT_DETECTED: 'bg-amber-50 text-amber-700 border-amber-200',
  ANOMALOUS: 'bg-rose-50 text-rose-700 border-rose-200',
  DEVIATION_WARNING: 'bg-amber-50 text-amber-700 border-amber-200',
  THRESHOLD_EXCEEDED: 'bg-rose-50 text-rose-700 border-rose-200',
};

export default function AiDetectionPage({ onNavigate }) {
  const [activeTab, setActiveTab] = useState('training');
  const [overview, setOverview] = useState(null);
  const [training, setTraining] = useState(null);
  const [classifications, setClassifications] = useState([]);
  const [behavioral, setBehavioral] = useState(null);
  const [workflows, setWorkflows] = useState(null);

  const [verdictFilter, setVerdictFilter] = useState('ALL');
  const [flowForm, setFlowForm] = useState(INITIAL_FLOW_FORM);
  const [latestResult, setLatestResult] = useState(null);
  const [selectedRecord, setSelectedRecord] = useState(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [classifying, setClassifying] = useState(false);
  const [runningWorkflow, setRunningWorkflow] = useState(false);
  const [downloadingModel, setDownloadingModel] = useState(false);
  const [bannerMsg, setBannerMsg] = useState(null);

  const fetchAll = async (vFilter = verdictFilter) => {
    try {
      const [ov, tr, cls, beh, wf] = await Promise.all([
        api.getAiDetectionOverview(),
        api.getAiTrainingBenchmark(),
        api.getAiClassifications({ verdict: vFilter !== 'ALL' ? vFilter : undefined }),
        api.getAiBehavioralAnalysis(),
        api.getAiPredictionWorkflows(),
      ]);
      setOverview(ov);
      setTraining(tr);
      setClassifications(cls);
      setBehavioral(beh);
      setWorkflows(wf);
      if (tr?.representative_flows?.DDoS) {
        setFlowForm((prev) =>
          prev.features ? prev : applyPresetToForm(FLOW_PRESETS[0], tr.representative_flows.DDoS)
        );
      }
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || 'Failed to load AI Detection telemetry.' });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchAll();
  }, []);

  const handleFilterChange = async (val) => {
    setVerdictFilter(val);
    try {
      const rows = await api.getAiClassifications({ verdict: val !== 'ALL' ? val : undefined });
      setClassifications(rows);
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || 'Failed to filter classifications.' });
    }
  };

  const handleDownloadModel = async () => {
    setDownloadingModel(true);
    setBannerMsg(null);
    try {
      const filename = await api.downloadSelectedAiModel();
      setBannerMsg({ type: 'success', text: `Downloaded selected model: ${filename}` });
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || 'Failed to download trained model.' });
    } finally {
      setDownloadingModel(false);
    }
  };

  const applyPresetToForm = (preset, rep) => ({
    source_ip: preset.source_ip,
    destination_port: rep['Destination Port'] ?? 80,
    flow_duration: rep['Flow Duration'] ?? 0,
    total_fwd_packets: rep['Total Fwd Packets'] ?? 0,
    total_bwd_packets: rep['Total Backward Packets'] ?? 0,
    fwd_packet_len_mean: rep['Fwd Packet Length Mean'] ?? 0,
    bwd_packet_len_mean: rep['Bwd Packet Length Mean'] ?? 0,
    flow_bytes_per_s: rep['Flow Bytes/s'] ?? 0,
    flow_packets_per_s: rep['Flow Packets/s'] ?? 0,
    flow_iat_mean: rep['Flow IAT Mean'] ?? 0,
    syn_flag_count: rep['SYN Flag Count'] ?? 0,
    rst_flag_count: rep['RST Flag Count'] ?? 0,
    psh_flag_count: rep['PSH Flag Count'] ?? 0,
    ack_flag_count: rep['ACK Flag Count'] ?? 0,
    label_hint: preset.hint,
    features: { ...rep },
  });

  const handleSelectPreset = (preset) => {
    const rep = training?.representative_flows?.[preset.key];
    if (rep) {
      setFlowForm(applyPresetToForm(preset, rep));
    }
  };

  const handleClassify = async (e) => {
    e.preventDefault();
    setClassifying(true);
    setBannerMsg(null);
    try {
      const mergedFeatures = flowForm.features
        ? {
            ...flowForm.features,
            'Destination Port': Number(flowForm.destination_port),
            'Flow Duration': Number(flowForm.flow_duration),
            'Total Fwd Packets': Number(flowForm.total_fwd_packets),
            'Total Backward Packets': Number(flowForm.total_bwd_packets),
            'Flow Bytes/s': Number(flowForm.flow_bytes_per_s),
            'Flow Packets/s': Number(flowForm.flow_packets_per_s),
            'Flow IAT Mean': Number(flowForm.flow_iat_mean),
          }
        : undefined;
      const numericPayload = {
        ...flowForm,
        destination_port: Number(flowForm.destination_port),
        flow_duration: Number(flowForm.flow_duration),
        total_fwd_packets: Number(flowForm.total_fwd_packets),
        total_bwd_packets: Number(flowForm.total_bwd_packets),
        fwd_packet_len_mean: Number(flowForm.fwd_packet_len_mean),
        bwd_packet_len_mean: Number(flowForm.bwd_packet_len_mean),
        flow_bytes_per_s: Number(flowForm.flow_bytes_per_s),
        flow_packets_per_s: Number(flowForm.flow_packets_per_s),
        flow_iat_mean: Number(flowForm.flow_iat_mean),
        syn_flag_count: Number(flowForm.syn_flag_count),
        rst_flag_count: Number(flowForm.rst_flag_count),
        psh_flag_count: Number(flowForm.psh_flag_count),
        ack_flag_count: Number(flowForm.ack_flag_count),
        features: mergedFeatures,
      };
      const result = await api.classifyAiFlow(numericPayload);
      setLatestResult(result);
      setBannerMsg({
        type: result.verdict === 'RISKY' ? 'warning' : 'success',
        text: `Classified as ${result.verdict} — ${result.attack_type} (${result.confidence_pct}% confidence).`,
      });
      await fetchAll();
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || 'Classification failed.' });
    } finally {
      setClassifying(false);
    }
  };

  const handleRunWorkflow = async () => {
    setRunningWorkflow(true);
    setBannerMsg(null);
    try {
      const run = await api.runAiPredictionWorkflow();
      setBannerMsg({
        type: 'success',
        text: `Workflow ${run.run_code} completed: ${run.flows_analyzed} hosts analyzed, ${run.attacks_detected} risky flow(s) detected (${run.duration_ms} ms).`,
      });
      await fetchAll();
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || 'Failed to execute prediction workflow.' });
    } finally {
      setRunningWorkflow(false);
    }
  };

  if (loading && !overview) {
    return (
      <div className="py-16 text-center text-xs text-slate-500">
        Loading AI detection models and benchmark metrics...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 tracking-tight">AI Detection</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Multi-algorithm ML benchmarking, attack classification, behavioral drift analysis, and automated prediction workflows.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleDownloadModel}
            disabled={downloadingModel || !overview?.artifact_ready}
            className="text-xs h-8 gap-1.5"
          >
            <Download className="w-3.5 h-3.5 text-blue-600" />
            {downloadingModel ? 'Downloading...' : 'Download Best Model'}
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={handleRunWorkflow}
            disabled={runningWorkflow}
            className="text-xs h-8 gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            {runningWorkflow ? 'Running Workflow...' : 'Run Workflow Scan'}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              setRefreshing(true);
              fetchAll();
            }}
            disabled={refreshing}
            className="text-xs h-8 gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        </div>
      </div>

      {bannerMsg && (
        <div
          className={`flex items-center justify-between px-3 py-2 rounded-lg border text-xs ${
            bannerMsg.type === 'error'
              ? 'bg-rose-50 border-rose-200 text-rose-700'
              : bannerMsg.type === 'warning'
              ? 'bg-amber-50 border-amber-200 text-amber-800'
              : 'bg-emerald-50 border-emerald-200 text-emerald-700'
          }`}
        >
          <span>{bannerMsg.text}</span>
          <button
            type="button"
            onClick={() => setBannerMsg(null)}
            className="underline text-[11px] cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="bg-white border-slate-200 shadow-none">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Selected Model
              </span>
              <Cpu className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-lg font-semibold text-slate-900">
                {overview?.selected_model_name || 'XGBoost'}
              </span>
              <Badge variant="outline" className="text-[10px] bg-emerald-50 text-emerald-700 border-emerald-200">
                {overview?.selected_model_accuracy_pct ?? 0}%
              </Badge>
            </div>
            <p className="text-[11px] text-slate-500 mt-1">
              Top of {overview?.algorithms_evaluated ?? 0} trained algorithms • 5-fold CV {overview?.selected_model_cv_pct ?? 0}%
            </p>
          </CardContent>
        </Card>

        <Card className="bg-white border-slate-200 shadow-none">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Classifications
              </span>
              <ShieldAlert className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 text-lg font-semibold text-slate-900">
              {overview?.total_classifications ?? 0}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">
              {overview?.risky_classifications ?? 0} risky • {overview?.safe_classifications ?? 0} safe
            </p>
          </CardContent>
        </Card>

        <Card className="bg-white border-slate-200 shadow-none">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Behavioral State
              </span>
              <Activity className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 flex items-center gap-2">
              <span className="text-lg font-semibold text-slate-900">
                {behavioral?.behavioral_health_score_100 ?? 0} / 100
              </span>
              <Badge
                variant="outline"
                className={`text-[10px] ${
                  BEHAVIOR_STYLES[overview?.behavioral_status] || BEHAVIOR_STYLES.NORMAL
                }`}
              >
                {(overview?.behavioral_status || 'NORMAL').replace('_', ' ')}
              </Badge>
            </div>
            <p className="text-[11px] text-slate-500 mt-1">
              {behavioral?.active_suspicious_count ?? 0} active suspicious event(s)
            </p>
          </CardContent>
        </Card>

        <Card className="bg-white border-slate-200 shadow-none">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Workflow Runs
              </span>
              <GitBranch className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 text-lg font-semibold text-slate-900">
              {overview?.workflow_runs_count ?? 0}
            </div>
            <p className="text-[11px] text-slate-500 mt-1 truncate">
              Dataset: {overview?.dataset_name || 'CICIDS2017'}
            </p>
          </CardContent>
        </Card>
      </div>

      <div className="border-b border-slate-200 flex flex-wrap gap-1">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`px-3.5 py-2 text-xs font-medium border-b-2 transition cursor-pointer ${
              activeTab === tab.id
                ? 'border-blue-600 text-slate-900'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'training' && training && (
        <div className="space-y-6">
          <Card className="bg-white border-slate-200 shadow-none">
            <CardContent className="p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
              <div className="space-y-1 max-w-3xl">
                <div className="flex items-center gap-2">
                  <Badge variant="outline" className="text-[10px] bg-blue-50 text-blue-700 border-blue-200">
                    Active Production Winner
                  </Badge>
                  <span className="text-xs font-mono text-slate-500">
                    {training.selected_model.artifact_filename} ({(training.selected_model.artifact_size_bytes / 1024).toFixed(1)} KB)
                  </span>
                </div>
                <h2 className="text-sm font-semibold text-slate-900">
                  {training.selected_model.name} — {training.selected_model.accuracy_pct}% Holdout Accuracy
                </h2>
                <p className="text-xs text-slate-600 leading-relaxed">
                  {training.selected_model.selection_reason}
                </p>
              </div>
              <Button
                type="button"
                size="sm"
                onClick={handleDownloadModel}
                disabled={downloadingModel}
                className="text-xs gap-1.5 shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                Download Selected Model (.joblib)
              </Button>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">
                  Algorithm Performance Comparison (Multi-Metric Line Chart)
                </CardTitle>
                <CardDescription className="text-xs">
                  Measured scores across all 5 trained classifiers on the shared CICIDS2017 holdout test split ({training.split.test_samples.toLocaleString()} flows).
                </CardDescription>
              </CardHeader>
              <CardContent className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={training.metric_line_series} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="metric" tick={{ fontSize: 10, fill: '#475569' }} />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: '#64748b' }} unit="%" />
                    <Tooltip contentStyle={{ fontSize: 11 }} />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    {training.algorithms.map((alg) => (
                      <Line
                        key={alg.key}
                        type="monotone"
                        dataKey={alg.key}
                        name={alg.name}
                        stroke={alg.color}
                        strokeWidth={alg.is_selected ? 3 : 2}
                        dot={{ r: alg.is_selected ? 4 : 3 }}
                        activeDot={{ r: 6 }}
                      />
                    ))}
                  </LineChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">
                  5-Fold Stratified Cross-Validation Accuracy
                </CardTitle>
                <CardDescription className="text-xs">
                  Per-fold validation accuracy stability across {training.split.cv_samples.toLocaleString()} stratified flows.
                </CardDescription>
              </CardHeader>
              <CardContent className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={training.cv_fold_line_series} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="fold" tick={{ fontSize: 10, fill: '#475569' }} />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: '#64748b' }} unit="%" />
                    <Tooltip contentStyle={{ fontSize: 11 }} />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    {training.algorithms.map((alg) => (
                      <Line
                        key={alg.key}
                        type="monotone"
                        dataKey={alg.key}
                        name={alg.name}
                        stroke={alg.color}
                        strokeWidth={alg.is_selected ? 3 : 2}
                        dot={{ r: 3 }}
                      />
                    ))}
                  </LineChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          </div>

          <Card className="bg-white border-slate-200 shadow-none">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">Algorithm Benchmark Evaluation Table</CardTitle>
              <CardDescription className="text-xs">
                Ranked descending by holdout accuracy, macro F1 score, and 5-fold cross-validation mean.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="text-xs">Algorithm</TableHead>
                    <TableHead className="text-xs text-right">Accuracy</TableHead>
                    <TableHead className="text-xs text-right">Precision</TableHead>
                    <TableHead className="text-xs text-right">Recall</TableHead>
                    <TableHead className="text-xs text-right">Weighted F1</TableHead>
                    <TableHead className="text-xs text-right">Macro F1</TableHead>
                    <TableHead className="text-xs text-right">5-Fold CV</TableHead>
                    <TableHead className="text-xs text-right">Detect / FPR</TableHead>
                    <TableHead className="text-xs text-right">Train Time</TableHead>
                    <TableHead className="text-xs">Selection</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {training.algorithms.map((alg) => (
                    <TableRow key={alg.key}>
                      <TableCell className="text-xs font-medium text-slate-900">
                        <span className="inline-flex items-center gap-2">
                          <span
                            className="w-2.5 h-2.5 rounded-full shrink-0"
                            style={{ backgroundColor: alg.color }}
                          />
                          {alg.name}
                        </span>
                      </TableCell>
                      <TableCell className="text-xs text-right font-semibold text-slate-900">
                        {alg.accuracy_pct}%
                      </TableCell>
                      <TableCell className="text-xs text-right text-slate-700">{alg.precision_pct}%</TableCell>
                      <TableCell className="text-xs text-right text-slate-700">{alg.recall_pct}%</TableCell>
                      <TableCell className="text-xs text-right text-slate-700">{alg.f1_weighted_pct}%</TableCell>
                      <TableCell className="text-xs text-right text-slate-700">{alg.f1_macro_pct}%</TableCell>
                      <TableCell className="text-xs text-right font-mono text-slate-700">
                        {alg.cv_mean_pct}% ±{alg.cv_std_pct}
                      </TableCell>
                      <TableCell className="text-xs text-right text-slate-600">
                        {alg.detection_rate_pct}% / {alg.false_positive_rate_pct}%
                      </TableCell>
                      <TableCell className="text-xs text-right font-mono text-slate-500">
                        {alg.train_seconds}s
                      </TableCell>
                      <TableCell>
                        {alg.is_selected ? (
                          <Badge variant="outline" className="text-[10px] bg-emerald-50 text-emerald-700 border-emerald-200">
                            Selected
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="text-[10px] bg-slate-50 text-slate-500 border-slate-200">
                            Evaluated
                          </Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card className="bg-white border-slate-200 shadow-none lg:col-span-2">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Top Feature Importances ({training.selected_model.name})</CardTitle>
                <CardDescription className="text-xs">
                  Flow telemetry signals contributing most strongly to attack classification decisions.
                </CardDescription>
              </CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={training.feature_importances.slice(0, 10)} layout="vertical" margin={{ left: 32, right: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis type="number" tick={{ fontSize: 10, fill: '#64748b' }} unit="%" />
                    <YAxis type="category" dataKey="feature" width={160} tick={{ fontSize: 10, fill: '#334155' }} />
                    <Tooltip contentStyle={{ fontSize: 11 }} />
                    <Bar dataKey="importance_pct" fill="#1e293b" radius={[0, 4, 4, 0]} name="Importance (%)" />
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Training Datasets</CardTitle>
                <CardDescription className="text-xs">Dataset availability and preprocessing status.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {training.datasets.map((ds) => (
                  <div key={ds.name} className="p-3 rounded-lg border border-slate-200 bg-slate-50/70 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
                        <Database className="w-3.5 h-3.5 text-slate-400" />
                        {ds.name}
                      </span>
                      <Badge
                        variant="outline"
                        className={`text-[10px] ${
                          ds.status === 'PREPROCESSED_AND_TRAINED'
                            ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                            : 'bg-slate-100 text-slate-600 border-slate-200'
                        }`}
                      >
                        {ds.status === 'PREPROCESSED_AND_TRAINED' ? 'Active' : 'Optional'}
                      </Badge>
                    </div>
                    <p className="text-[11px] text-slate-600">
                      {ds.total_rows > 0
                        ? `${ds.total_rows.toLocaleString()} stratified flows (${(ds.raw_rows_scanned || ds.total_rows).toLocaleString()} raw scanned), ${ds.features} features, ${ds.classes} classes.`
                        : 'Not loaded locally; pipeline supports adding UNSW-NB15 CSV files.'}
                    </p>
                    <p className="text-[10px] font-mono text-slate-400 truncate">{ds.source_file}</p>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {activeTab === 'classification' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card className="bg-white border-slate-200 shadow-none lg:col-span-2">
              <CardHeader className="pb-2">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                  <div>
                    <CardTitle className="text-sm font-semibold">Live Attack Classifier</CardTitle>
                    <CardDescription className="text-xs">
                      Evaluates whether network traffic is Safe or Risky and identifies the exact attack vector using {overview?.selected_model_name}.
                    </CardDescription>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {FLOW_PRESETS.map((preset) => (
                      <Button
                        key={preset.key}
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => handleSelectPreset(preset)}
                        className="text-[11px] h-7 px-2"
                      >
                        {preset.label}
                      </Button>
                    ))}
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <form onSubmit={handleClassify} className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-slate-600">Source IP</label>
                    <Input
                      className="h-8 text-xs font-mono"
                      value={flowForm.source_ip}
                      onChange={(e) => setFlowForm({ ...flowForm, source_ip: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-slate-600">Destination Port</label>
                    <Input
                      type="number"
                      className="h-8 text-xs"
                      value={flowForm.destination_port}
                      onChange={(e) => setFlowForm({ ...flowForm, destination_port: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-slate-600">Flow Duration (µs)</label>
                    <Input
                      type="number"
                      className="h-8 text-xs"
                      value={flowForm.flow_duration}
                      onChange={(e) => setFlowForm({ ...flowForm, flow_duration: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-slate-600">Flow Packets/s</label>
                    <Input
                      type="number"
                      className="h-8 text-xs"
                      value={flowForm.flow_packets_per_s}
                      onChange={(e) => setFlowForm({ ...flowForm, flow_packets_per_s: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-slate-600">Flow Bytes/s</label>
                    <Input
                      type="number"
                      className="h-8 text-xs"
                      value={flowForm.flow_bytes_per_s}
                      onChange={(e) => setFlowForm({ ...flowForm, flow_bytes_per_s: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-slate-600">Fwd Packets</label>
                    <Input
                      type="number"
                      className="h-8 text-xs"
                      value={flowForm.total_fwd_packets}
                      onChange={(e) => setFlowForm({ ...flowForm, total_fwd_packets: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-slate-600">Bwd Packets</label>
                    <Input
                      type="number"
                      className="h-8 text-xs"
                      value={flowForm.total_bwd_packets}
                      onChange={(e) => setFlowForm({ ...flowForm, total_bwd_packets: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-medium text-slate-600">Flow IAT Mean</label>
                    <Input
                      type="number"
                      className="h-8 text-xs"
                      value={flowForm.flow_iat_mean}
                      onChange={(e) => setFlowForm({ ...flowForm, flow_iat_mean: e.target.value })}
                    />
                  </div>
                  <div className="col-span-2 sm:col-span-4 flex justify-end pt-1">
                    <Button type="submit" size="sm" disabled={classifying} className="text-xs gap-1.5">
                      <BrainCircuit className="w-3.5 h-3.5" />
                      {classifying ? 'Classifying Flow...' : 'Classify Flow'}
                    </Button>
                  </div>
                </form>
              </CardContent>
            </Card>

            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Classification Result</CardTitle>
                <CardDescription className="text-xs">Live verdict from {overview?.selected_model_name}.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {latestResult ? (
                  <>
                    <div className="flex items-center justify-between">
                      <Badge
                        variant="outline"
                        className={`text-xs px-2.5 py-0.5 font-semibold ${
                          VERDICT_STYLES[latestResult.verdict] || VERDICT_STYLES.SAFE
                        }`}
                      >
                        {latestResult.verdict === 'RISKY' ? 'RISKY ATTACK' : 'SAFE / BENIGN'}
                      </Badge>
                      <span className="text-xs font-mono text-slate-500">{latestResult.classification_code}</span>
                    </div>
                    <div>
                      <div className="text-lg font-semibold text-slate-900">{latestResult.attack_type}</div>
                      <p className="text-[11px] text-slate-500">
                        Confidence {latestResult.confidence_pct}% • Attack Prob {latestResult.attack_probability_pct}% • Risk {latestResult.risk_score_100}/100
                      </p>
                    </div>
                    <div className="space-y-1.5 pt-1 border-t border-slate-100">
                      {latestResult.class_probabilities.slice(0, 4).map((cp) => (
                        <div key={cp.category} className="space-y-0.5">
                          <div className="flex justify-between text-[11px]">
                            <span className="text-slate-700">{cp.category}</span>
                            <span className="font-mono text-slate-600">{cp.probability_pct}%</span>
                          </div>
                          <div className="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
                            <div
                              className="h-full bg-blue-600 rounded-full"
                              style={{ width: `${Math.min(100, cp.probability_pct)}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                    <p className="text-[11px] text-slate-600 bg-slate-50 border border-slate-200 rounded-md p-2.5">
                      {latestResult.recommendation}
                    </p>
                  </>
                ) : (
                  <div className="py-10 text-center text-xs text-slate-500">
                    Select a preset or enter flow parameters, then click <strong>Classify Flow</strong>.
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          <Card className="bg-white border-slate-200 shadow-none">
            <CardHeader className="pb-2">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div>
                  <CardTitle className="text-sm font-semibold">Attack Classification History</CardTitle>
                  <CardDescription className="text-xs">Persisted ML classifications from manual checks and workflow scans.</CardDescription>
                </div>
                <div className="w-40">
                  <Select value={verdictFilter} onValueChange={handleFilterChange}>
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue placeholder="All Verdicts" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ALL" className="text-xs">All Verdicts</SelectItem>
                      <SelectItem value="RISKY" className="text-xs">Risky Only</SelectItem>
                      <SelectItem value="SAFE" className="text-xs">Safe Only</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="text-xs">ID</TableHead>
                    <TableHead className="text-xs">Source IP</TableHead>
                    <TableHead className="text-xs">Port</TableHead>
                    <TableHead className="text-xs">Verdict</TableHead>
                    <TableHead className="text-xs">Attack Type</TableHead>
                    <TableHead className="text-xs text-right">Confidence</TableHead>
                    <TableHead className="text-xs text-right">Risk Score</TableHead>
                    <TableHead className="text-xs">Model</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {classifications.map((row) => (
                    <TableRow
                      key={row.id}
                      onClick={() => setSelectedRecord(row)}
                      className="cursor-pointer hover:bg-slate-50"
                    >
                      <TableCell className="text-xs font-mono text-slate-600">{row.classification_code}</TableCell>
                      <TableCell className="text-xs font-mono text-slate-800">{row.source_ip}</TableCell>
                      <TableCell className="text-xs text-slate-600">{row.destination_port ?? '-'}</TableCell>
                      <TableCell>
                        <Badge
                          variant="outline"
                          className={`text-[10px] ${VERDICT_STYLES[row.verdict] || VERDICT_STYLES.SAFE}`}
                        >
                          {row.verdict}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs font-medium text-slate-900">{row.attack_type}</TableCell>
                      <TableCell className="text-xs text-right text-slate-700">{row.confidence_pct}%</TableCell>
                      <TableCell className="text-xs text-right font-semibold text-slate-900">
                        {row.risk_score_100}/100
                      </TableCell>
                      <TableCell className="text-xs text-slate-500">{row.model_used}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>
      )}

      {activeTab === 'behavioral' && behavioral && (
        <div className="space-y-6">
          <Card className="bg-white border-slate-200 shadow-none">
            <CardContent className="p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
              <div className="space-y-1 max-w-3xl">
                <div className="flex items-center gap-2">
                  <Badge
                    variant="outline"
                    className={`text-[11px] font-medium ${
                      BEHAVIOR_STYLES[behavioral.overall_status] || BEHAVIOR_STYLES.NORMAL
                    }`}
                  >
                    {behavioral.overall_status.replace('_', ' ')}
                  </Badge>
                  <span className="text-xs font-medium text-slate-600">
                    Behavioral Health Score: {behavioral.behavioral_health_score_100} / 100
                  </span>
                </div>
                <p className="text-xs text-slate-600 leading-relaxed">{behavioral.summary}</p>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onNavigate?.('anomaly')}
                className="text-xs gap-1.5 shrink-0"
              >
                Open Anomaly Detection
                <ExternalLink className="w-3.5 h-3.5" />
              </Button>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Feature Deviation Profile (Z-Score)</CardTitle>
                <CardDescription className="text-xs">
                  Compares live telemetry ({behavioral.total_packets_inspected.toLocaleString()} packets) against benign baselines.
                </CardDescription>
              </CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={behavioral.feature_profiles} margin={{ left: 10, right: 10 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="feature" tick={{ fontSize: 9, fill: '#475569' }} interval={0} angle={-12} textAnchor="end" height={48} />
                    <YAxis tick={{ fontSize: 10, fill: '#64748b' }} />
                    <Tooltip contentStyle={{ fontSize: 11 }} />
                    <Bar dataKey="z_score" name="Z-Score Deviation" radius={[4, 4, 0, 0]}>
                      {behavioral.feature_profiles.map((fp) => (
                        <Cell
                          key={fp.feature}
                          fill={fp.status === 'ANOMALOUS' ? '#dc2626' : fp.status === 'DRIFT' ? '#d97706' : '#059669'}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Telemetry Baseline Comparison</CardTitle>
                <CardDescription className="text-xs">Observed values relative to baseline expectations.</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="text-xs">Feature</TableHead>
                      <TableHead className="text-xs text-right">Baseline</TableHead>
                      <TableHead className="text-xs text-right">Observed</TableHead>
                      <TableHead className="text-xs text-right">Z-Score</TableHead>
                      <TableHead className="text-xs">Status</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {behavioral.feature_profiles.map((fp) => (
                      <TableRow key={fp.feature}>
                        <TableCell className="text-xs font-medium text-slate-900">{fp.feature}</TableCell>
                        <TableCell className="text-xs text-right text-slate-500">{fp.baseline_mean}</TableCell>
                        <TableCell className="text-xs text-right font-mono text-slate-800">{fp.observed_value}</TableCell>
                        <TableCell className="text-xs text-right font-mono text-slate-700">{fp.z_score}</TableCell>
                        <TableCell>
                          <Badge
                            variant="outline"
                            className={`text-[10px] ${BEHAVIOR_STYLES[fp.status] || BEHAVIOR_STYLES.NORMAL}`}
                          >
                            {fp.status}
                          </Badge>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </div>

          <Card className="bg-white border-slate-200 shadow-none">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">Tracked Network Behavior Metrics</CardTitle>
              <CardDescription className="text-xs">
                {behavioral.nominal_metrics_count} nominal • {behavioral.deviation_metrics_count} deviating metrics synchronized from Anomaly Detection.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="text-xs">Metric</TableHead>
                    <TableHead className="text-xs">Layer</TableHead>
                    <TableHead className="text-xs text-right">Baseline</TableHead>
                    <TableHead className="text-xs text-right">Observed</TableHead>
                    <TableHead className="text-xs text-right">Z-Score</TableHead>
                    <TableHead className="text-xs">Status</TableHead>
                    <TableHead className="text-xs">Technical Diagnosis</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {behavioral.network_metrics.map((m) => (
                    <TableRow key={m.metric_name}>
                      <TableCell className="text-xs font-medium text-slate-900">{m.metric_name}</TableCell>
                      <TableCell className="text-xs text-slate-500">{m.protocol_layer}</TableCell>
                      <TableCell className="text-xs text-right text-slate-500">
                        {m.baseline_mean} {m.unit}
                      </TableCell>
                      <TableCell className="text-xs text-right font-mono text-slate-800">
                        {m.observed_value} {m.unit}
                      </TableCell>
                      <TableCell className="text-xs text-right font-mono text-slate-700">{m.z_score}</TableCell>
                      <TableCell>
                        <Badge
                          variant="outline"
                          className={`text-[10px] ${BEHAVIOR_STYLES[m.status] || BEHAVIOR_STYLES.NORMAL}`}
                        >
                          {m.status}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-slate-600">{m.diagnosis}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>
      )}

      {activeTab === 'workflows' && workflows && (
        <div className="space-y-6">
          <Card className="bg-white border-slate-200 shadow-none">
            <CardHeader className="pb-3">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div>
                  <CardTitle className="text-sm font-semibold">End-to-End Prediction Workflow Pipeline</CardTitle>
                  <CardDescription className="text-xs">
                    Active classifier: <strong>{workflows.active_model}</strong> • Status: {workflows.pipeline_status}
                  </CardDescription>
                </div>
                <Button
                  type="button"
                  size="sm"
                  onClick={handleRunWorkflow}
                  disabled={runningWorkflow}
                  className="text-xs gap-1.5"
                >
                  <Play className="w-3.5 h-3.5" />
                  {runningWorkflow ? 'Scanning Telemetry...' : 'Run Live Workflow Scan'}
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                {workflows.stages.map((st) => (
                  <div
                    key={st.key}
                    className="p-3 rounded-lg border border-slate-200 bg-slate-50/70 flex flex-col justify-between gap-2"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                          Stage {st.step}
                        </span>
                        <Badge
                          variant="outline"
                          className={`text-[10px] ${
                            st.status === 'READY' || st.status === 'ACTIVE' || st.status === 'NORMAL'
                              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                              : st.status === 'ANOMALOUS'
                              ? 'bg-rose-50 text-rose-700 border-rose-200'
                              : 'bg-amber-50 text-amber-700 border-amber-200'
                          }`}
                        >
                          {st.status}
                        </Badge>
                      </div>
                      <div className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                        {st.name}
                      </div>
                      <div className="text-[11px] font-medium text-blue-700">{st.metric_label}</div>
                      <p className="text-[11px] text-slate-600 leading-normal">{st.description}</p>
                    </div>
                    {st.route && (
                      <button
                        type="button"
                        onClick={() => onNavigate?.(st.route)}
                        className="text-[11px] font-medium text-slate-700 hover:text-blue-600 inline-flex items-center gap-1 cursor-pointer self-start pt-1"
                      >
                        Open linked view
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card className="bg-white border-slate-200 shadow-none">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">Workflow Execution History</CardTitle>
              <CardDescription className="text-xs">
                Audit trail of automated end-to-end ML scans executed over captured traffic telemetry.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="text-xs">Run Code</TableHead>
                    <TableHead className="text-xs">Source</TableHead>
                    <TableHead className="text-xs">Model</TableHead>
                    <TableHead className="text-xs text-right">Hosts</TableHead>
                    <TableHead className="text-xs text-right">Risky / Safe</TableHead>
                    <TableHead className="text-xs">Dominant Vector</TableHead>
                    <TableHead className="text-xs">Risk Level</TableHead>
                    <TableHead className="text-xs text-right">Avg Risk</TableHead>
                    <TableHead className="text-xs text-right">Duration</TableHead>
                    <TableHead className="text-xs">Executed By</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {workflows.recent_runs.map((run) => (
                    <TableRow key={run.id}>
                      <TableCell className="text-xs font-mono text-slate-600">{run.run_code}</TableCell>
                      <TableCell className="text-xs text-slate-800 max-w-[200px] truncate">{run.source_label}</TableCell>
                      <TableCell className="text-xs text-slate-600">{run.model_used}</TableCell>
                      <TableCell className="text-xs text-right text-slate-700">{run.flows_analyzed}</TableCell>
                      <TableCell className="text-xs text-right font-mono text-slate-700">
                        {run.attacks_detected} / {run.safe_flows}
                      </TableCell>
                      <TableCell className="text-xs font-medium text-slate-900">{run.dominant_attack_type}</TableCell>
                      <TableCell>
                        <Badge
                          variant="outline"
                          className={`text-[10px] ${RISK_STYLES[run.risk_level] || RISK_STYLES.LOW}`}
                        >
                          {run.risk_level}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-right font-semibold text-slate-900">
                        {run.avg_risk_score}/100
                      </TableCell>
                      <TableCell className="text-xs text-right font-mono text-slate-500">
                        {run.duration_ms} ms
                      </TableCell>
                      <TableCell className="text-xs text-slate-500">{run.executed_by}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>
      )}

      <Dialog open={Boolean(selectedRecord)} onOpenChange={(open) => !open && setSelectedRecord(null)}>
        <DialogContent className="max-w-lg">
          {selectedRecord && (
            <>
              <DialogHeader>
                <DialogTitle className="text-sm font-semibold flex items-center gap-2">
                  {selectedRecord.verdict === 'RISKY' ? (
                    <ShieldAlert className="w-4 h-4 text-rose-600" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-emerald-600" />
                  )}
                  {selectedRecord.attack_type} ({selectedRecord.verdict})
                </DialogTitle>
                <DialogDescription className="text-xs">
                  {selectedRecord.classification_code} • Model: {selectedRecord.model_used}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2 p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div>
                    <span className="text-slate-500">Source IP:</span>{' '}
                    <span className="font-mono text-slate-900">{selectedRecord.source_ip}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Dest Port:</span>{' '}
                    <span className="font-mono text-slate-900">{selectedRecord.destination_port ?? '-'}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Confidence:</span>{' '}
                    <span className="font-semibold text-slate-900">{selectedRecord.confidence_pct}%</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Risk Score:</span>{' '}
                    <span className="font-semibold text-slate-900">{selectedRecord.risk_score_100} / 100</span>
                  </div>
                </div>
                <div>
                  <div className="font-semibold text-slate-800 mb-1">Classification Notes</div>
                  <p className="text-slate-600 leading-relaxed">{selectedRecord.notes || 'No additional notes recorded.'}</p>
                </div>
              </div>
              <DialogFooter>
                <Button type="button" size="sm" onClick={() => setSelectedRecord(null)} className="text-xs">
                  Close
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
