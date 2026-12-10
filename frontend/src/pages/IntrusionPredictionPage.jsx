import React, { useState, useEffect } from 'react';
import { useAuth } from '@/context/AuthContext';
import { api } from '@/services/api';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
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
  DialogFooter,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  Cpu,
  Gauge,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  Sliders,
  TrendingUp,
  X,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  ComposedChart,
  Area,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';

const RISK_TEXT_STYLES = {
  CRITICAL: 'bg-rose-50 text-rose-700 border border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-700 border border-amber-200',
  LOW: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
};

const PROB_TEXT_STYLES = {
  'Very High': 'text-rose-700 font-semibold',
  High: 'text-orange-700 font-semibold',
  Medium: 'text-amber-700 font-medium',
  Low: 'text-emerald-700 font-medium',
};

const KEY_FLOW_FIELDS = [
  { key: 'Destination Port', label: 'Destination Port' },
  { key: 'Flow Duration', label: 'Flow Duration (μs)' },
  { key: 'Total Fwd Packets', label: 'Fwd Packets' },
  { key: 'Total Backward Packets', label: 'Bwd Packets' },
  { key: 'Flow Bytes/s', label: 'Flow Bytes / s' },
  { key: 'Flow Packets/s', label: 'Flow Packets / s' },
  { key: 'Flow IAT Mean', label: 'Flow IAT Mean (μs)' },
  { key: 'SYN Flag Count', label: 'SYN Flag Count' },
  { key: 'PSH Flag Count', label: 'PSH Flag Count' },
  { key: 'Average Packet Size', label: 'Avg Packet Size (B)' },
];

export default function IntrusionPredictionPage({ onNavigate }) {
  const { isAdmin, isTeamLead } = useAuth();
  const [activeTab, setActiveTab] = useState('threat');

  // Core data states
  const [overview, setOverview] = useState(null);
  const [threats, setThreats] = useState([]);
  const [probAnalysis, setProbAnalysis] = useState(null);
  const [riskData, setRiskData] = useState(null);
  const [forecastData, setForecastData] = useState(null);

  // UI states
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [forecastFilter, setForecastFilter] = useState('ALL');

  // Detail & tool dialogs
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [selectedForecast, setSelectedForecast] = useState(null);
  const [showTelemetryModal, setShowTelemetryModal] = useState(false);
  const [scanningTelemetry, setScanningTelemetry] = useState(false);
  const [telemetryScanResult, setTelemetryScanResult] = useState(null);

  // Flow Inspector dialog state
  const [showFlowInspector, setShowFlowInspector] = useState(false);
  const [selectedPreset, setSelectedPreset] = useState('DDoS');
  const [simSourceLabel, setSimSourceLabel] = useState('198.51.100.77');
  const [simFeatures, setSimFeatures] = useState({});
  const [saveSimToThreats, setSaveSimToThreats] = useState(false);
  const [runningSim, setRunningSim] = useState(false);
  const [simResult, setSimResult] = useState(null);

  const loadData = async (isBackground = false) => {
    if (!isBackground) setLoading(true);
    else setRefreshing(true);
    setError('');

    try {
      const [ov, th, pa, rs, fc] = await Promise.all([
        api.getPredictionOverview(),
        api.getPredictedThreats(),
        api.getProbabilityAnalysis(),
        api.getRiskScoring(),
        api.getIntrusionForecasting(),
      ]);
      setOverview(ov);
      setThreats(th || []);
      setProbAnalysis(pa);
      setRiskData(rs);
      setForecastData(fc);

      if (pa?.representative_flows && Object.keys(simFeatures).length === 0) {
        const initialPreset = pa.representative_flows.DDoS
          ? 'DDoS'
          : Object.keys(pa.representative_flows)[0];
        if (initialPreset) {
          setSelectedPreset(initialPreset);
          setSimFeatures({ ...pa.representative_flows[initialPreset] });
        }
      }
    } catch (err) {
      setError(err.message || 'Failed to load intrusion prediction telemetry.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handlePresetChange = (presetName) => {
    setSelectedPreset(presetName);
    const presetFlows = probAnalysis?.representative_flows || {};
    if (presetFlows[presetName]) {
      setSimFeatures({ ...presetFlows[presetName] });
      setSimResult(null);
    }
  };

  const handleRunFlowInference = async (e) => {
    e.preventDefault();
    setRunningSim(true);
    setError('');
    try {
      const res = await api.runMlFlowPrediction({
        source_label: simSourceLabel || `${selectedPreset} Flow`,
        features: simFeatures,
        save_to_threats: saveSimToThreats,
      });
      setSimResult(res);
      if (saveSimToThreats && res.is_threat_predicted) {
        setSuccessMsg(`Saved predicted ${res.most_likely_threat} threat.`);
        loadData(true);
        setTimeout(() => setSuccessMsg(''), 4000);
      }
    } catch (err) {
      setError(err.message || 'Failed to execute flow inference.');
    } finally {
      setRunningSim(false);
    }
  };

  const handleScanLiveTelemetry = async () => {
    setScanningTelemetry(true);
    setError('');
    try {
      const res = await api.analyzeLiveTelemetry();
      setTelemetryScanResult(res);
      setShowTelemetryModal(true);
      loadData(true);
    } catch (err) {
      setError(err.message || 'Failed to scan live network telemetry.');
    } finally {
      setScanningTelemetry(false);
    }
  };

  const handleUpdateThreatStatus = async (threatId, nextStatus) => {
    setError('');
    try {
      const updated = await api.updatePredictedThreatStatus(threatId, nextStatus);
      setSuccessMsg(`Updated threat status to ${nextStatus}.`);
      if (selectedThreat?.id === threatId) {
        setSelectedThreat(updated);
      }
      loadData(true);
      setTimeout(() => setSuccessMsg(''), 4000);
    } catch (err) {
      setError(err.message || 'Failed to update predicted threat status.');
    }
  };

  const filteredThreats = threats.filter((t) =>
    riskFilter === 'ALL' ? true : t.risk_level === riskFilter
  );

  const filteredForecasts = (forecastData?.forecasts || []).filter((f) => {
    if (forecastFilter === 'ALL') return true;
    if (forecastFilter === 'REPEAT') return f.will_repeat;
    if (forecastFilter === 'NO_REPEAT') return !f.will_repeat;
    return true;
  });

  const tabs = [
    { id: 'threat', label: 'Threat Prediction', icon: AlertTriangle },
    { id: 'probability', label: 'Attack Probability Analysis', icon: BrainCircuit },
    { id: 'risk', label: 'Risk Scoring', icon: Gauge },
    { id: 'forecasting', label: 'Intrusion Forecasting', icon: TrendingUp },
  ];

  return (
    <div className="space-y-5">
      {/* Status Notifications */}
      {error && (
        <div className="px-3.5 py-2.5 bg-rose-50 border border-rose-200 rounded-lg text-xs text-rose-700 flex items-center justify-between">
          <span>{error}</span>
          <button type="button" onClick={() => setError('')} className="p-0.5 hover:text-rose-900">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
      {successMsg && (
        <div className="px-3.5 py-2.5 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-700 flex items-center justify-between">
          <span>{successMsg}</span>
          <button type="button" onClick={() => setSuccessMsg('')} className="p-0.5 hover:text-emerald-900">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-200">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">
            Intrusion Prediction
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Threat prediction, attack probability analysis, risk scoring, and intrusion forecasting
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            type="button"
            size="sm"
            onClick={handleScanLiveTelemetry}
            disabled={scanningTelemetry || loading}
            className="h-8 text-xs bg-blue-600 hover:bg-blue-700 text-white font-medium shadow-xs"
          >
            <Play className={`w-3.5 h-3.5 mr-1.5 ${scanningTelemetry ? 'animate-pulse' : ''}`} />
            <span>{scanningTelemetry ? 'Scanning...' : 'Scan Live Traffic'}</span>
          </Button>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => loadData(true)}
            disabled={loading || refreshing}
            className="h-8 text-xs bg-white border-slate-200 shadow-2xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${refreshing ? 'animate-spin text-blue-600' : 'text-slate-500'}`} />
            <span>Refresh</span>
          </Button>
        </div>
      </div>

      {/* Concise High-Risk Warning Strip */}
      {overview?.high_risk_warning && (
        <div className="px-4 py-2.5 rounded-xl border border-rose-200 bg-rose-50/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 text-xs text-rose-900">
            <ShieldAlert className="w-4 h-4 text-rose-600 shrink-0" />
            <span>
              <strong>High Risk Warning ({overview.overall_risk_score_100}/100):</strong>{' '}
              Review privileged passwords, sensitive data endpoints, and perimeter access points.
            </span>
          </div>
          <button
            type="button"
            onClick={() => setActiveTab('risk')}
            className="text-xs font-semibold text-rose-700 hover:text-rose-900 underline underline-offset-2 shrink-0 text-left sm:text-right cursor-pointer"
          >
            View Risk Breakdown
          </button>
        </div>
      )}

      {/* Overview KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <Card
          onClick={() => setActiveTab('threat')}
          className="p-4 cursor-pointer hover:border-slate-300 transition"
        >
          <span className="text-xs font-medium text-slate-500 block">Predicted Threats</span>
          <span className="text-2xl font-semibold text-slate-900 mt-1 block font-sans">
            {overview?.predicted_threats_count ?? '-'}
          </span>
          <span className="text-[11px] text-slate-500 mt-0.5 block">
            {overview?.critical_risk_count ?? 0} high or critical severity
          </span>
        </Card>

        <Card
          onClick={() => setActiveTab('probability')}
          className="p-4 cursor-pointer hover:border-slate-300 transition"
        >
          <span className="text-xs font-medium text-slate-500 block">Attack Probability</span>
          <span className="text-2xl font-semibold text-slate-900 mt-1 block font-mono">
            {overview ? `${overview.overall_attack_probability_pct}%` : '-'}
          </span>
          <span className="text-[11px] text-slate-500 mt-0.5 block">
            {overview ? `${overview.overall_probability_level} likelihood` : 'Loading...'}
          </span>
        </Card>

        <Card
          onClick={() => setActiveTab('risk')}
          className="p-4 cursor-pointer hover:border-slate-300 transition"
        >
          <span className="text-xs font-medium text-slate-500 block">Composite Risk Score</span>
          <span className="text-2xl font-semibold text-rose-700 mt-1 block font-mono">
            {overview ? `${overview.overall_risk_score_100}` : '-'}
            <span className="text-xs font-normal text-slate-400"> / 100</span>
          </span>
          <span className="text-[11px] text-slate-500 mt-0.5 block">
            {overview ? `${overview.overall_risk_level} · ${overview.overall_risk_score_10}/10` : 'Loading...'}
          </span>
        </Card>

        <Card
          onClick={() => setActiveTab('forecasting')}
          className="p-4 cursor-pointer hover:border-slate-300 transition"
        >
          <span className="text-xs font-medium text-slate-500 block">Repeating Patterns</span>
          <span className="text-2xl font-semibold text-slate-900 mt-1 block font-sans">
            {overview?.repeating_patterns_count ?? '-'}
          </span>
          <span className="text-[11px] text-slate-500 mt-0.5 block">
            {overview ? `${overview.ensemble_accuracy_pct}% model accuracy` : 'Loading...'}
          </span>
        </Card>
      </div>

      {/* Navigation Sub-Tabs */}
      <div className="flex items-center gap-6 border-b border-slate-200 text-xs font-medium overflow-x-auto">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`pb-2.5 pt-1 border-b-2 transition cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
                isActive
                  ? 'border-blue-600 text-blue-600 font-semibold'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Threat Prediction */}
      {activeTab === 'threat' && (
        <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                Predicted Threats
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Select any row to inspect the early-warning notice, traffic indicators, and preventive actions
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((lvl) => (
                <Button
                  key={lvl}
                  type="button"
                  variant={riskFilter === lvl ? 'default' : 'outline'}
                  size="sm"
                  onClick={() => setRiskFilter(lvl)}
                  className={`h-7 text-xs ${
                    riskFilter === lvl
                      ? 'bg-slate-900 text-white'
                      : 'bg-white border-slate-200 text-slate-600'
                  }`}
                >
                  {lvl === 'ALL' ? 'All Tiers' : lvl.charAt(0) + lvl.slice(1).toLowerCase()}
                </Button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="border-b border-slate-200 text-[11px] text-slate-500">
                  <TableHead>Threat</TableHead>
                  <TableHead>Category</TableHead>
                  <TableHead>Source → Target</TableHead>
                  <TableHead>Horizon</TableHead>
                  <TableHead className="text-right">Probability</TableHead>
                  <TableHead className="text-right">Risk Score</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredThreats.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-center py-8 text-xs text-slate-400">
                      No predicted threats match the selected risk tier.
                    </TableCell>
                  </TableRow>
                ) : (
                  filteredThreats.map((t) => (
                    <TableRow
                      key={t.id}
                      onClick={() => setSelectedThreat(t)}
                      className="hover:bg-slate-50 cursor-pointer text-xs transition group"
                    >
                      <TableCell className="font-medium text-slate-900 group-hover:text-blue-600">
                        {t.threat_name}
                      </TableCell>
                      <TableCell className="text-slate-600">{t.attack_category}</TableCell>
                      <TableCell className="font-mono text-[11px] text-slate-600">
                        <span className="text-slate-800">{t.source_ip}</span>
                        <span className="text-slate-400 mx-1">→</span>
                        <span>{t.target_asset}</span>
                      </TableCell>
                      <TableCell className="text-slate-500 text-[11px]">{t.prediction_horizon}</TableCell>
                      <TableCell className="text-right font-mono">
                        <span className={PROB_TEXT_STYLES[t.probability_level] || 'text-slate-700'}>
                          {t.attack_probability_pct}%
                        </span>
                        <span className="text-[10px] text-slate-400 ml-1">({t.probability_level})</span>
                      </TableCell>
                      <TableCell className="text-right">
                        <span
                          className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${
                            RISK_TEXT_STYLES[t.risk_level] || 'bg-slate-100 text-slate-700'
                          }`}
                        >
                          {t.risk_score_100}/100 · {t.risk_level}
                        </span>
                      </TableCell>
                      <TableCell className="text-[11px] font-medium text-slate-600">
                        {t.status}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </Card>
      )}

      {/* Attack Probability Analysis */}
      {activeTab === 'probability' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Vector Probability Distribution */}
            <Card className="lg:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-100">
                <div>
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                    Attack Probability by Vector
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Estimated intrusion likelihood (%) and tier derived from CICIDS2017 flow classification
                  </p>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setShowFlowInspector(true)}
                  className="h-7 text-xs bg-white border-slate-200 shrink-0"
                >
                  <Sliders className="w-3.5 h-3.5 mr-1.5 text-slate-500" />
                  <span>Inspect Custom Flow</span>
                </Button>
              </div>

              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={probAnalysis?.category_probabilities || []}
                    layout="vertical"
                    margin={{ top: 4, right: 20, left: 12, bottom: 4 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" horizontal={false} />
                    <XAxis type="number" domain={[0, 100]} tickFormatter={(v) => `${v}%`} tick={{ fontSize: 11, fill: '#64748b' }} />
                    <YAxis dataKey="category" type="category" width={85} tick={{ fontSize: 11, fill: '#334155' }} />
                    <Tooltip
                      formatter={(val, _, item) => [
                        `${val}% (${item.payload.probability_level})`,
                        'Attack Probability',
                      ]}
                      contentStyle={{ fontSize: '11px', borderRadius: '0.5rem', borderColor: '#e2e8f0' }}
                    />
                    <Bar dataKey="probability_pct" fill="#2563eb" radius={[0, 4, 4, 0]} barSize={16} />
                  </BarChart>
                </ResponsiveContainer>
              </div>

              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                      <TableHead>Attack Type</TableHead>
                      <TableHead className="text-right">Probability</TableHead>
                      <TableHead>Tier</TableHead>
                      <TableHead className="text-right">Historical Flows</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(probAnalysis?.category_probabilities || []).map((c) => (
                      <TableRow key={c.category} className="text-xs">
                        <TableCell className="font-medium text-slate-900">{c.category}</TableCell>
                        <TableCell className="text-right font-mono font-semibold text-slate-900">
                          {c.probability_pct}%
                        </TableCell>
                        <TableCell>
                          <span className={`text-xs ${PROB_TEXT_STYLES[c.probability_level] || 'text-slate-600'}`}>
                            {c.probability_level}
                          </span>
                        </TableCell>
                        <TableCell className="text-right font-mono text-slate-500 text-[11px]">
                          {c.historical_flows.toLocaleString()} ({c.historical_share_pct}%)
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </Card>

            {/* Dataset & Model Evaluation Summary */}
            <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
              <div className="pb-3 border-b border-slate-100">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Model & Dataset Summary
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  CICIDS2017 preprocessing and validation metrics
                </p>
              </div>

              <div className="space-y-2 text-xs divide-y divide-slate-100">
                <div className="flex justify-between py-1">
                  <span className="text-slate-500">Raw Flows Scanned</span>
                  <span className="font-mono font-semibold text-slate-900">
                    {probAnalysis?.dataset_preprocessing?.raw_rows_scanned?.toLocaleString() || '-'}
                  </span>
                </div>
                <div className="flex justify-between py-1">
                  <span className="text-slate-500">Inf / NaN Cleaned</span>
                  <span className="font-mono text-slate-700">
                    {probAnalysis?.dataset_preprocessing?.cleaned_rows_dropped?.toLocaleString() || '-'}
                  </span>
                </div>
                <div className="flex justify-between py-1">
                  <span className="text-slate-500">Normalized Training Flows</span>
                  <span className="font-mono font-semibold text-slate-900">
                    {probAnalysis?.dataset_preprocessing?.stratified_training_rows?.toLocaleString() || '-'}
                  </span>
                </div>
                <div className="flex justify-between py-1">
                  <span className="text-slate-500">Scaling & Features</span>
                  <span className="font-mono text-slate-700">
                    RobustScaler ({probAnalysis?.dataset_preprocessing?.feature_count || 24})
                  </span>
                </div>
              </div>

              <div className="pt-2 border-t border-slate-100">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                  Classifier Benchmark (20% Holdout)
                </h3>
                <Table>
                  <TableHeader>
                    <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                      <TableHead>Model</TableHead>
                      <TableHead className="text-right">Acc</TableHead>
                      <TableHead className="text-right">F1</TableHead>
                      <TableHead className="text-right">FPR</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {['ensemble', 'xgboost', 'random_forest'].map((key) => {
                      const m = probAnalysis?.models?.[key];
                      if (!m) return null;
                      return (
                        <TableRow key={key} className="text-xs">
                          <TableCell className="font-medium text-slate-800">
                            {key === 'ensemble' ? 'Ensemble' : key === 'xgboost' ? 'XGBoost' : 'Random Forest'}
                          </TableCell>
                          <TableCell className="text-right font-mono font-semibold text-emerald-700">
                            {m.accuracy_pct}%
                          </TableCell>
                          <TableCell className="text-right font-mono text-slate-700">{m.f1_score_pct}%</TableCell>
                          <TableCell className="text-right font-mono text-slate-500">{m.false_positive_rate_pct}%</TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            </Card>
          </div>

          {/* Attack Points & Feature Importance */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-3">
              <div className="pb-2 border-b border-slate-100">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Target Attack Points (Destination Ports)
                </h2>
              </div>
              <Table>
                <TableHeader>
                  <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                    <TableHead>Port</TableHead>
                    <TableHead>Dominant Attack</TableHead>
                    <TableHead className="text-right">Historical Attacks</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(probAnalysis?.dataset_preprocessing?.top_attack_ports || []).slice(0, 6).map((p) => (
                    <TableRow key={p.port} className="text-xs">
                      <TableCell className="font-mono font-semibold text-slate-900">:{p.port}</TableCell>
                      <TableCell className="text-slate-700">{p.dominant_attack}</TableCell>
                      <TableCell className="text-right font-mono text-slate-600">
                        {p.attack_count.toLocaleString()}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Card>

            <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-3">
              <div className="pb-2 border-b border-slate-100">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Top Predictive Flow Features
                </h2>
              </div>
              <div className="h-48 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={(probAnalysis?.feature_importance || []).slice(0, 6)}
                    layout="vertical"
                    margin={{ top: 2, right: 16, left: 10, bottom: 2 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" horizontal={false} />
                    <XAxis type="number" tickFormatter={(v) => `${v}%`} tick={{ fontSize: 10, fill: '#64748b' }} />
                    <YAxis dataKey="feature" type="category" width={120} tick={{ fontSize: 10, fill: '#334155' }} />
                    <Tooltip formatter={(v) => [`${v}%`, 'Importance']} contentStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="importance_pct" fill="#475569" radius={[0, 4, 4, 0]} barSize={14} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>
          </div>
        </div>
      )}

      {/* Risk Scoring */}
      {activeTab === 'risk' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
              <div className="pb-2 border-b border-slate-100">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Composite Risk Score
                </h2>
              </div>

              <div className="flex items-center justify-between p-3.5 rounded-lg bg-slate-50 border border-slate-200">
                <div>
                  <span className="text-2xl font-bold font-mono text-slate-900">
                    {riskData?.overall_risk?.risk_score_100 ?? '-'}
                    <span className="text-xs font-normal text-slate-400"> / 100</span>
                  </span>
                  <span className="block text-xs font-mono text-slate-500 mt-0.5">
                    Scale 0–10: {riskData?.overall_risk?.risk_score_10 ?? '-'} / 10
                  </span>
                </div>
                {riskData?.overall_risk && (
                  <span
                    className={`px-2.5 py-1 rounded text-[11px] font-semibold ${
                      RISK_TEXT_STYLES[riskData.overall_risk.risk_level] || 'bg-slate-100'
                    }`}
                  >
                    {riskData.overall_risk.risk_level}
                  </span>
                )}
              </div>

              <div className="space-y-1.5 text-[11px]">
                {(riskData?.risk_bands || []).map((b) => (
                  <div key={b.level} className="flex items-center justify-between py-1 border-b border-slate-100 last:border-0">
                    <span className="font-semibold text-slate-800">{b.level} ({b.range_100})</span>
                    <span className="text-slate-500 text-right">{b.action}</span>
                  </div>
                ))}
              </div>
            </Card>

            <Card className="lg:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-3">
              <div className="pb-2 border-b border-slate-100">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Risk Score Calculation Formula
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Weighted combination of ML probability, prediction confidence and severity, behavioral telemetry, and asset exposure
                </p>
              </div>

              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-800 overflow-x-auto">
                {riskData?.overall_risk?.formula_expression}
              </div>

              <Table>
                <TableHeader>
                  <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                    <TableHead>Factor</TableHead>
                    <TableHead className="text-right">Input (0–100)</TableHead>
                    <TableHead className="text-right">Weight</TableHead>
                    <TableHead className="text-right">Contribution</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(riskData?.overall_risk?.formula_components || []).map((comp, idx) => (
                    <TableRow key={idx} className="text-xs">
                      <TableCell className="font-medium text-slate-800">{comp.factor}</TableCell>
                      <TableCell className="text-right font-mono text-slate-600">{comp.raw_value}</TableCell>
                      <TableCell className="text-right font-mono text-slate-500">× {comp.weight.toFixed(2)}</TableCell>
                      <TableCell className="text-right font-mono font-semibold text-slate-900">
                        +{comp.contribution.toFixed(2)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>

              {riskData?.overall_risk?.high_risk_warning && (
                <div className="pt-2 border-t border-slate-100">
                  <span className="text-[11px] font-semibold text-rose-700 block mb-1.5">
                    Recommended Security Checks (Score ≥ 80):
                  </span>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px] text-slate-600">
                    {riskData.overall_risk.recommended_checks?.map((c, idx) => (
                      <div key={idx} className="flex items-start gap-1.5">
                        <Lock className="w-3 h-3 text-rose-600 shrink-0 mt-0.5" />
                        <span>{c}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </Card>
          </div>

          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-3">
            <div className="pb-2 border-b border-slate-100">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                Asset & Threat Risk Matrix
              </h2>
            </div>

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                    <TableHead>Threat</TableHead>
                    <TableHead>Target Asset</TableHead>
                    <TableHead className="text-right">Probability</TableHead>
                    <TableHead className="text-right">Score (/100)</TableHead>
                    <TableHead className="text-right">Score (/10)</TableHead>
                    <TableHead>Risk Level</TableHead>
                    <TableHead>Recommended Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(riskData?.asset_risk_matrix || []).map((item) => (
                    <TableRow key={item.id} className="text-xs hover:bg-slate-50">
                      <TableCell className="font-medium text-slate-900">{item.threat_name}</TableCell>
                      <TableCell className="font-mono text-[11px] text-slate-600">{item.target_asset}</TableCell>
                      <TableCell className="text-right font-mono">{item.attack_probability_pct}%</TableCell>
                      <TableCell className="text-right font-mono font-semibold text-slate-900">
                        {item.risk_score_100}
                      </TableCell>
                      <TableCell className="text-right font-mono text-slate-500">{item.risk_score_10}</TableCell>
                      <TableCell>
                        <span
                          className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${
                            RISK_TEXT_STYLES[item.risk_level] || 'bg-slate-100'
                          }`}
                        >
                          {item.risk_level}
                        </span>
                      </TableCell>
                      <TableCell className="text-[11px] text-slate-600 max-w-xs truncate" title={item.recommended_preventive_action}>
                        {item.recommended_preventive_action}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </Card>
        </div>
      )}

      {/* Intrusion Forecasting */}
      {activeTab === 'forecasting' && (
        <div className="space-y-4">
          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-100">
              <div className="flex items-center gap-4 flex-wrap">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Intrusion Forecast Timeline
                </h2>
                <div className="flex items-center gap-3 text-xs text-slate-600">
                  <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-blue-600" />
                    Historical
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-purple-600" />
                    Forecasted
                  </span>
                </div>
              </div>
              <span className="text-xs font-mono text-slate-500">
                Peak Window: {forecastData?.summary?.peak_forecast_window || '+1h to +2h'}
              </span>
            </div>

            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart
                  data={forecastData?.timeline || []}
                  margin={{ top: 10, right: 16, left: -12, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" vertical={false} />
                  <XAxis dataKey="time_slot" tick={{ fontSize: 11, fill: '#64748b' }} tickLine={false} />
                  <YAxis tick={{ fontSize: 11, fill: '#64748b' }} tickLine={false} />
                  <Tooltip contentStyle={{ fontSize: '11px', borderRadius: '0.5rem', borderColor: '#e2e8f0' }} />
                  <Area
                    type="monotone"
                    dataKey="upper_bound"
                    name="Forecast Upper Band"
                    stroke="none"
                    fill="#f3e8ff"
                  />
                  <Line
                    type="monotone"
                    dataKey="historical_intrusions"
                    name="Historical Intrusions"
                    stroke="#2563eb"
                    strokeWidth={2}
                    dot={{ r: 3.5, fill: '#2563eb' }}
                    connectNulls={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="predicted_intrusions"
                    name="Forecasted Intrusions"
                    stroke="#9333ea"
                    strokeWidth={2}
                    strokeDasharray="5 5"
                    dot={{ r: 3.5, fill: '#9333ea' }}
                  />
                </ComposedChart>
              </ResponsiveContainer>
            </div>
          </Card>

          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-100">
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Pattern Recurrence Forecasts
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Click any row to inspect the recurrence rationale
                </p>
              </div>
              <div className="flex items-center gap-1.5">
                {[
                  { id: 'ALL', label: 'All' },
                  { id: 'REPEAT', label: 'Will Repeat' },
                  { id: 'NO_REPEAT', label: 'Non-Repeating' },
                ].map((tab) => (
                  <Button
                    key={tab.id}
                    type="button"
                    size="sm"
                    variant={forecastFilter === tab.id ? 'default' : 'outline'}
                    onClick={() => setForecastFilter(tab.id)}
                    className={`h-7 text-xs ${
                      forecastFilter === tab.id ? 'bg-slate-900 text-white' : 'bg-white border-slate-200 text-slate-600'
                    }`}
                  >
                    {tab.label}
                  </Button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                    <TableHead>Pattern</TableHead>
                    <TableHead>Category</TableHead>
                    <TableHead>Target Endpoint</TableHead>
                    <TableHead className="text-right">History</TableHead>
                    <TableHead>Recurrence</TableHead>
                    <TableHead className="text-right">Probability</TableHead>
                    <TableHead>Window</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredForecasts.map((f) => (
                    <TableRow
                      key={f.id}
                      onClick={() => setSelectedForecast(f)}
                      className="text-xs hover:bg-slate-50 cursor-pointer transition group"
                    >
                      <TableCell className="font-medium text-slate-900 group-hover:text-blue-600">
                        {f.pattern_name}
                      </TableCell>
                      <TableCell className="text-slate-600">{f.attack_category}</TableCell>
                      <TableCell className="font-mono text-[11px] text-slate-600">{f.target_endpoint}</TableCell>
                      <TableCell className="text-right font-mono text-slate-600">
                        {f.historical_occurrences}×
                      </TableCell>
                      <TableCell>
                        <span
                          className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${
                            f.will_repeat
                              ? 'bg-rose-50 text-rose-700 border border-rose-200'
                              : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          }`}
                        >
                          {f.will_repeat ? 'Will Repeat' : 'Benign Drift'}
                        </span>
                      </TableCell>
                      <TableCell className="text-right font-mono font-semibold text-slate-900">
                        {f.repeat_probability_pct}%
                      </TableCell>
                      <TableCell className="text-slate-500 text-[11px]">{f.forecast_window}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </Card>
        </div>
      )}

      {/* Threat Prediction Detail Modal */}
      {selectedThreat && (
        <Dialog open={Boolean(selectedThreat)} onOpenChange={() => setSelectedThreat(null)}>
          <DialogContent className="max-w-lg bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-rose-600" />
                <span>{selectedThreat.threat_name}</span>
              </DialogTitle>
            </DialogHeader>

            <div className="space-y-3 py-1 text-xs">
              <div className="p-3 rounded-lg bg-amber-50/70 border border-amber-200 text-slate-800">
                {selectedThreat.notice_statement}
              </div>

              <div className="grid grid-cols-2 gap-2.5 p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px]">
                <div>
                  <span className="text-slate-400 font-sans block">Source → Target</span>
                  <span className="text-slate-900 font-semibold">
                    {selectedThreat.source_ip} → {selectedThreat.target_asset}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Horizon / Category</span>
                  <span className="text-slate-900 font-semibold">
                    {selectedThreat.prediction_horizon} · {selectedThreat.attack_category}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Attack Probability</span>
                  <span className="text-slate-900 font-semibold">
                    {selectedThreat.attack_probability_pct}% ({selectedThreat.probability_level})
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Risk Score</span>
                  <span className="text-rose-700 font-semibold">
                    {selectedThreat.risk_score_100}/100 ({selectedThreat.risk_level})
                  </span>
                </div>
              </div>

              <div>
                <span className="font-semibold text-slate-800 block mb-1">Triggering Indicators</span>
                <p className="text-slate-600 leading-relaxed">{selectedThreat.trigger_indicators}</p>
              </div>

              <div>
                <span className="font-semibold text-slate-800 block mb-1">Preventive Action</span>
                <p className="text-slate-600 leading-relaxed">{selectedThreat.recommended_preventive_action}</p>
              </div>
            </div>

            <DialogFooter className="flex flex-wrap gap-2">
              {onNavigate && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    const srcIp = selectedThreat.source_ip;
                    setSelectedThreat(null);
                    onNavigate('traffic', { src_ip: srcIp });
                  }}
                >
                  Inspect Traffic
                </Button>
              )}
              {selectedThreat.status === 'PREDICTED' && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => handleUpdateThreatStatus(selectedThreat.id, 'MONITORING')}
                >
                  Mark Monitoring
                </Button>
              )}
              {(isAdmin || isTeamLead) && selectedThreat.status !== 'MITIGATED' && (
                <Button
                  type="button"
                  size="sm"
                  onClick={() => handleUpdateThreatStatus(selectedThreat.id, 'MITIGATED')}
                  className="bg-emerald-600 hover:bg-emerald-700 text-white"
                >
                  <CheckCircle2 className="w-3.5 h-3.5 mr-1" />
                  Mark Mitigated
                </Button>
              )}
              <Button type="button" size="sm" variant="outline" onClick={() => setSelectedThreat(null)}>
                Close
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {/* Forecast Detail Modal */}
      {selectedForecast && (
        <Dialog open={Boolean(selectedForecast)} onOpenChange={() => setSelectedForecast(null)}>
          <DialogContent className="max-w-md bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900">
                {selectedForecast.pattern_name}
              </DialogTitle>
            </DialogHeader>
            <div className="space-y-3 py-1 text-xs">
              <div className="grid grid-cols-2 gap-2 p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px]">
                <div>
                  <span className="text-slate-400 font-sans block">Verdict</span>
                  <span className="font-semibold text-slate-900">
                    {selectedForecast.will_repeat ? 'Will Repeat' : 'Benign Drift'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Repeat Probability</span>
                  <span className="font-semibold text-slate-900">
                    {selectedForecast.repeat_probability_pct}%
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Observed History</span>
                  <span className="text-slate-700">
                    {selectedForecast.historical_occurrences}× ({selectedForecast.last_seen_window})
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Forecast Window</span>
                  <span className="text-slate-700">
                    {selectedForecast.forecast_window} (~{selectedForecast.predicted_attack_volume.toLocaleString()} pkts)
                  </span>
                </div>
              </div>
              <div>
                <span className="font-semibold text-slate-800 block mb-1">Pattern Rationale</span>
                <p className="text-slate-600 leading-relaxed">{selectedForecast.pattern_rationale}</p>
              </div>
            </div>
            <DialogFooter>
              <Button type="button" size="sm" onClick={() => setSelectedForecast(null)}>
                Close
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {/* Live Traffic ML Scan Results Modal */}
      {showTelemetryModal && telemetryScanResult && (
        <Dialog open={showTelemetryModal} onOpenChange={setShowTelemetryModal}>
          <DialogContent className="max-w-2xl bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900">
                Live Packet Telemetry Scan ({telemetryScanResult.flows_analyzed} Flows Evaluated)
              </DialogTitle>
            </DialogHeader>
            <div className="overflow-x-auto max-h-96">
              <Table>
                <TableHeader>
                  <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                    <TableHead>Source IP</TableHead>
                    <TableHead>Port</TableHead>
                    <TableHead className="text-right">Packets</TableHead>
                    <TableHead>Prediction</TableHead>
                    <TableHead className="text-right">Probability</TableHead>
                    <TableHead className="text-right">Risk</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {telemetryScanResult.results.map((r, i) => (
                    <TableRow key={i} className="text-xs">
                      <TableCell className="font-mono text-slate-900">{r.source_ip}</TableCell>
                      <TableCell className="font-mono text-slate-600">:{r.destination_port}</TableCell>
                      <TableCell className="text-right font-mono">{r.packet_count}</TableCell>
                      <TableCell className="font-medium text-slate-800">{r.predicted_category}</TableCell>
                      <TableCell className="text-right font-mono">
                        {r.attack_probability_pct}% ({r.probability_level})
                      </TableCell>
                      <TableCell className="text-right">
                        <span
                          className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${
                            RISK_TEXT_STYLES[r.risk_level] || 'bg-slate-100 text-slate-700'
                          }`}
                        >
                          {r.risk_score_100}/100
                        </span>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <DialogFooter>
              <Button type="button" size="sm" onClick={() => setShowTelemetryModal(false)}>
                Close
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {/* Flow Inference Inspector Modal */}
      {showFlowInspector && (
        <Dialog open={showFlowInspector} onOpenChange={setShowFlowInspector}>
          <DialogContent className="max-w-xl bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <Cpu className="w-4 h-4 text-blue-600" />
                <span>Flow Inference Inspector</span>
              </DialogTitle>
            </DialogHeader>

            <form onSubmit={handleRunFlowInference} className="space-y-3 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label className="text-xs font-semibold text-slate-700">CICIDS2017 Profile</Label>
                  <Select value={selectedPreset} onValueChange={handlePresetChange}>
                    <SelectTrigger className="h-8 text-xs bg-white border-slate-200">
                      <SelectValue placeholder="Select profile" />
                    </SelectTrigger>
                    <SelectContent>
                      {Object.keys(probAnalysis?.representative_flows || {}).map((k) => (
                        <SelectItem key={k} value={k}>
                          {k}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-1">
                  <Label className="text-xs font-semibold text-slate-700">Source IP</Label>
                  <Input
                    value={simSourceLabel}
                    onChange={(e) => setSimSourceLabel(e.target.value)}
                    className="h-8 text-xs font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                {KEY_FLOW_FIELDS.map((field) => (
                  <div key={field.key} className="space-y-1">
                    <Label className="text-[11px] text-slate-500 truncate block">{field.label}</Label>
                    <Input
                      type="number"
                      step="any"
                      value={simFeatures[field.key] ?? 0}
                      onChange={(e) =>
                        setSimFeatures((prev) => ({
                          ...prev,
                          [field.key]: parseFloat(e.target.value) || 0,
                        }))
                      }
                      className="h-7 text-xs font-mono"
                    />
                  </div>
                ))}
              </div>

              <label className="flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={saveSimToThreats}
                  onChange={(e) => setSaveSimToThreats(e.target.checked)}
                  className="rounded border-slate-300"
                />
                <span>Save threat predictions & auto-generate prioritized alerts</span>
              </label>

              {simResult && (
                <div className="p-3 rounded-lg border border-slate-200 bg-slate-50 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-900">
                      {simResult.predicted_category} ({simResult.confidence_pct}% confidence)
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        RISK_TEXT_STYLES[simResult.risk_scoring.risk_level] || 'bg-slate-100'
                      }`}
                    >
                      Risk {simResult.risk_scoring.risk_score_100}/100 · Prob {simResult.attack_probability_pct}%
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-600">{simResult.threat_notice}</p>
                </div>
              )}

              <DialogFooter className="flex gap-2 pt-2">
                <Button type="button" variant="outline" size="sm" onClick={() => setShowFlowInspector(false)}>
                  Close
                </Button>
                <Button
                  type="submit"
                  size="sm"
                  disabled={runningSim}
                  className="bg-blue-600 hover:bg-blue-700 text-white"
                >
                  {runningSim ? 'Evaluating...' : 'Run Prediction'}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
