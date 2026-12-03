import React, { useState, useEffect } from 'react';
import { useAuth } from '@/context/AuthContext';
import { api } from '@/services/api';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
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
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Activity,
  ShieldAlert,
  AlertTriangle,
  CheckCircle,
  RefreshCw,
  Send,
  Layers,
  Cpu,
  Server,
  X,
  Radar,
  Plus,
} from 'lucide-react';

export default function AnomalyDetectionPage() {
  const { isAdmin, isTeamLead } = useAuth();

  // Sub-tabs: 'behavior' | 'suspicious' | 'patterns' | 'classification'
  const [activeTab, setActiveTab] = useState('behavior');

  // Data states
  const [overview, setOverview] = useState(null);
  const [behaviorMetrics, setBehaviorMetrics] = useState([]);
  const [suspiciousList, setSuspiciousList] = useState([]);
  const [patternsList, setPatternsList] = useState([]);
  const [classificationsList, setClassificationsList] = useState([]);

  // UI / Filter states
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  const [suspiciousFilter, setSuspiciousFilter] = useState('ALL');
  const [classificationFilter, setClassificationFilter] = useState('ALL');

  // Modals
  const [selectedSuspicious, setSelectedSuspicious] = useState(null);
  const [selectedClassification, setSelectedClassification] = useState(null);
  const [reportModalItem, setReportModalItem] = useState(null);
  const [analystNotes, setAnalystNotes] = useState('');
  const [reporting, setReporting] = useState(false);

  const [resolveModalItem, setResolveModalItem] = useState(null);
  const [resolveAction, setResolveAction] = useState('BLOCKED_IP');
  const [resolveNotes, setResolveNotes] = useState('');
  const [resolving, setResolving] = useState(false);

  // Raise Modal (Analyst workflow)
  const [showRaiseModal, setShowRaiseModal] = useState(false);
  const [newActivity, setNewActivity] = useState({
    activity_type: 'NEW_UNRECOGNIZED_IP',
    source_ip: '',
    destination_ip: '10.0.0.1',
    user_identity: 'unauthenticated_client',
    attempted_resource: '',
    required_clearance: 'Standard Clearance (Tier 1)',
    actual_clearance: 'Unassigned (Tier 0)',
    severity: 'Medium',
    description: '',
    analyst_notes: '',
  });
  const [raising, setRaising] = useState(false);

  const loadData = async (isBackground = false) => {
    if (!isBackground) setLoading(true);
    else setRefreshing(true);
    setError('');

    try {
      const [overviewData, behaviorData, suspiciousData, patternData, classificationData] =
        await Promise.all([
          api.getAnomalyOverview(),
          api.getNetworkBehavior(),
          api.getSuspiciousActivities(),
          api.getRecognizedPatterns(),
          api.getAnomalyClassifications(),
        ]);

      setOverview(overviewData);
      setBehaviorMetrics(behaviorData || []);
      setSuspiciousList(suspiciousData || []);
      setPatternsList(patternData || []);
      setClassificationsList(classificationData || []);
    } catch (err) {
      setError(err.message || 'Failed to load anomaly detection telemetry.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  // Analyst Submit Report Handler
  const handleReportSubmit = async (e) => {
    e.preventDefault();
    if (!reportModalItem) return;
    setReporting(true);
    setError('');
    setSuccessMsg('');

    try {
      await api.reportSuspiciousActivity(reportModalItem.id, analystNotes);
      setSuccessMsg(`Reported activity #${reportModalItem.id} to Team Lead.`);
      setReportModalItem(null);
      setAnalystNotes('');
      loadData(true);
      setTimeout(() => setSuccessMsg(''), 4000);
    } catch (err) {
      setError(err.message || 'Failed to submit report to team lead.');
    } finally {
      setReporting(false);
    }
  };

  // Team Lead Submit Resolution Handler
  const handleResolveSubmit = async (e) => {
    e.preventDefault();
    if (!resolveModalItem) return;
    setResolving(true);
    setError('');
    setSuccessMsg('');

    try {
      await api.resolveSuspiciousActivity(resolveModalItem.id, resolveAction, resolveNotes);
      setSuccessMsg(`Action '${resolveAction}' recorded for activity #${resolveModalItem.id}.`);
      setResolveModalItem(null);
      setResolveNotes('');
      loadData(true);
      setTimeout(() => setSuccessMsg(''), 4000);
    } catch (err) {
      setError(err.message || 'Failed to resolve activity alert.');
    } finally {
      setResolving(false);
    }
  };

  const handleRaiseSubmit = async (e) => {
    e.preventDefault();
    if (!newActivity.source_ip || !newActivity.attempted_resource || !newActivity.description) {
      setError('Please provide Source IP, Attempted Resource, and Description.');
      return;
    }
    setRaising(true);
    setError('');
    try {
      await api.createSuspiciousActivity(newActivity);
      setSuccessMsg(`Successfully raised suspicious activity for ${newActivity.source_ip} to Team Lead.`);
      setShowRaiseModal(false);
      setNewActivity({
        activity_type: 'NEW_UNRECOGNIZED_IP',
        source_ip: '',
        destination_ip: '10.0.0.1',
        user_identity: 'unauthenticated_client',
        attempted_resource: '',
        required_clearance: 'Standard Clearance (Tier 1)',
        actual_clearance: 'Unassigned (Tier 0)',
        severity: 'Medium',
        description: '',
        analyst_notes: '',
      });
      loadData(true);
      setTimeout(() => setSuccessMsg(''), 4000);
    } catch (err) {
      setError(err.message || 'Failed to raise suspicious activity.');
    } finally {
      setRaising(false);
    }
  };

  // Filtered views
  const filteredSuspicious = suspiciousList.filter((item) => {
    if (suspiciousFilter === 'ALL') return true;
    return item.status === suspiciousFilter;
  });

  const filteredClassifications = classificationsList.filter((item) => {
    if (classificationFilter === 'ALL') return true;
    if (classificationFilter === 'DANGEROUS') return !item.is_mistake;
    if (classificationFilter === 'MISTAKE') return item.is_mistake;
    return true;
  });

  const regularIps = patternsList.filter((p) => p.pattern_type === 'REGULAR_IP');
  const regularTransfers = patternsList.filter((p) => p.pattern_type === 'SCHEDULED_TRANSFER');

  return (
    <div className="space-y-5">
      {/* Notifications */}
      {error && (
        <div className="p-3 bg-rose-50 border border-rose-200 rounded-lg text-xs text-rose-700 flex items-center justify-between shadow-2xs">
          <span>{error}</span>
          <button onClick={() => setError('')} className="p-1 hover:text-rose-900"><X className="w-3.5 h-3.5" /></button>
        </div>
      )}
      {successMsg && (
        <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-700 flex items-center justify-between shadow-2xs">
          <span>{successMsg}</span>
          <button onClick={() => setSuccessMsg('')} className="p-1 hover:text-emerald-900"><X className="w-3.5 h-3.5" /></button>
        </div>
      )}

      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-200">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">
            Anomaly Detection
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Network behavior analysis, suspicious activity detection, pattern recognition, and anomaly classification
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => loadData()}
            disabled={loading || refreshing}
            className="h-8 text-xs bg-white border-slate-200 shadow-2xs"
            title="Refresh telemetry"
          >
            <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${refreshing ? 'animate-spin text-blue-600' : 'text-slate-500'}`} />
            <span>Refresh</span>
          </Button>
        </div>
      </div>

      {/* Navigation Sub-Tabs */}
      <div className="flex items-center gap-6 border-b border-slate-200 text-xs font-semibold overflow-x-auto">
        <button
          type="button"
          onClick={() => setActiveTab('behavior')}
          className={`pb-2.5 pt-1 border-b-2 transition cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
            activeTab === 'behavior'
              ? 'border-blue-600 text-blue-600 font-bold'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          <span>Network Behavior Analysis</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('suspicious')}
          className={`pb-2.5 pt-1 border-b-2 transition cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
            activeTab === 'suspicious'
              ? 'border-blue-600 text-blue-600 font-bold'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <AlertTriangle className="w-3.5 h-3.5" />
          <span>Suspicious Activity Detection</span>
          {overview?.suspicious_pending_review > 0 && (
            <span className="px-1.5 py-0.2 rounded-full bg-amber-100 text-amber-700 text-[10px]">
              {overview.suspicious_pending_review} pending
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('patterns')}
          className={`pb-2.5 pt-1 border-b-2 transition cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
            activeTab === 'patterns'
              ? 'border-blue-600 text-blue-600 font-bold'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>Pattern Recognition</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('classification')}
          className={`pb-2.5 pt-1 border-b-2 transition cursor-pointer flex items-center gap-1.5 whitespace-nowrap ${
            activeTab === 'classification'
              ? 'border-blue-600 text-blue-600 font-bold'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <Radar className="w-3.5 h-3.5" />
          <span>Anomaly Classification</span>
        </button>
      </div>

      {/* Network Behavior Analysis */}
      {activeTab === 'behavior' && (
        <div className="space-y-4">
          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="pb-3 border-b border-slate-100 mb-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-blue-600" />
                  <span>Network Behavioral Telemetry & Statistical Deviations</span>
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Real-time tabular baseline profiling measuring inter-arrival times, protocol entropy, jitter, and Gaussian Z-scores
                </p>
              </div>

              <div className="flex items-center gap-2 text-xs">
                <span className="text-slate-400 font-mono text-[11px]">
                  Model: Gaussian μ ± 2σ Baseline Profile
                </span>
              </div>
            </div>

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="border-b border-slate-200 text-xs text-slate-500">
                    <TableHead>Telemetry Vector (Feature)</TableHead>
                    <TableHead>Protocol Layer</TableHead>
                    <TableHead className="text-right">Baseline Expected (μ ± σ)</TableHead>
                    <TableHead className="text-right">Observed Value</TableHead>
                    <TableHead className="text-right">Z-Score Index</TableHead>
                    <TableHead>Volatility</TableHead>
                    <TableHead>Behavioral Status</TableHead>
                    <TableHead className="min-w-[240px]">Technical Diagnosis & Anomaly Rationale</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {behaviorMetrics.map((m) => {
                    const isExceeded = m.status === 'THRESHOLD_EXCEEDED';
                    const isWarning = m.status === 'DEVIATION_WARNING';
                    const isDrift = m.status === 'VARIANCE_DRIFT';

                    return (
                      <TableRow key={m.id} className="hover:bg-slate-50 transition text-xs">
                        <TableCell className="font-semibold text-slate-900 font-sans">
                          {m.metric_name}
                        </TableCell>
                        <TableCell className="text-slate-600 font-mono text-[11px]">
                          {m.protocol_layer}
                        </TableCell>
                        <TableCell className="text-right font-mono text-slate-500 text-[11px]">
                          {m.baseline_mean.toFixed(2)} ± {m.baseline_stddev.toFixed(2)} {m.unit}
                        </TableCell>
                        <TableCell className="text-right font-mono font-bold text-slate-900 text-xs">
                          {m.observed_value.toFixed(2)} {m.unit}
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs">
                          <span
                            className={`font-semibold ${
                              Math.abs(m.z_score) > 10
                                ? 'text-rose-600'
                                : Math.abs(m.z_score) > 2
                                ? 'text-amber-600'
                                : 'text-slate-600'
                            }`}
                          >
                            {m.z_score > 0 ? `+${m.z_score.toFixed(2)}σ` : `${m.z_score.toFixed(2)}σ`}
                          </span>
                        </TableCell>
                        <TableCell>
                          <span
                            className={`inline-block px-2 py-0.5 rounded text-[10px] font-medium ${
                              m.volatility === 'High Spike'
                                ? 'bg-rose-50 text-rose-700 border border-rose-200'
                                : m.volatility === 'Moderate'
                                ? 'bg-amber-50 text-amber-700 border border-amber-200'
                                : 'bg-slate-100 text-slate-600'
                            }`}
                          >
                            {m.volatility}
                          </span>
                        </TableCell>
                        <TableCell>
                          <span
                            className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold tracking-tight ${
                              isExceeded
                                ? 'bg-rose-100 text-rose-800 border border-rose-300'
                                : isWarning
                                ? 'bg-amber-100 text-amber-800 border border-amber-300'
                                : isDrift
                                ? 'bg-sky-50 text-sky-700 border border-sky-200'
                                : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            }`}
                          >
                            {m.status.replace('_', ' ')}
                          </span>
                        </TableCell>
                        <TableCell className="text-slate-600 text-[11px] leading-relaxed">
                          {m.technical_diagnosis}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          </Card>
        </div>
      )}

      {/* Suspicious Activity Detection */}
      {activeTab === 'suspicious' && (
        <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                Suspicious Activity Monitoring
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Unrecognized IPs and access attempts above security clearance; select a row to inspect or escalate
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                {[
                  { id: 'ALL', label: 'All' },
                  { id: 'DETECTED', label: 'Detected' },
                  { id: 'REPORTED_TO_LEAD', label: 'Escalated' },
                  { id: 'ACTION_TAKEN', label: 'Action Taken' },
                  { id: 'DISMISSED', label: 'Dismissed' },
                ].map((f) => (
                  <Button
                    key={f.id}
                    type="button"
                    variant={suspiciousFilter === f.id ? 'default' : 'outline'}
                    size="sm"
                    onClick={() => setSuspiciousFilter(f.id)}
                    className={`h-7 text-xs ${
                      suspiciousFilter === f.id
                        ? 'bg-slate-900 text-white'
                        : 'bg-white border-slate-200 text-slate-600'
                    }`}
                  >
                    {f.label}
                  </Button>
                ))}
              </div>

              <Button
                type="button"
                size="sm"
                onClick={() => setShowRaiseModal(true)}
                className="h-7 text-xs bg-blue-600 hover:bg-blue-700 text-white shadow-2xs font-medium"
              >
                <Plus className="w-3.5 h-3.5 mr-1" />
                <span>Raise Activity</span>
              </Button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="border-b border-slate-200 text-[11px] text-slate-500">
                  <TableHead>ID</TableHead>
                  <TableHead>Activity Type</TableHead>
                  <TableHead>Source → Destination</TableHead>
                  <TableHead>Identity</TableHead>
                  <TableHead>Attempted Resource</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredSuspicious.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-center py-8 text-xs text-slate-400">
                      No suspicious activities match the selected filter.
                    </TableCell>
                  </TableRow>
                ) : (
                  filteredSuspicious.map((item) => {
                    const isNewIp = item.activity_type === 'NEW_UNRECOGNIZED_IP';
                    return (
                      <TableRow
                        key={item.id}
                        onClick={() => setSelectedSuspicious(item)}
                        className="hover:bg-slate-50 cursor-pointer text-xs transition group"
                      >
                        <TableCell className="font-mono text-slate-500">#{item.id}</TableCell>
                        <TableCell className="font-medium text-slate-900 group-hover:text-blue-600">
                          {isNewIp ? 'Unrecognized IP' : 'Clearance Violation'}
                        </TableCell>
                        <TableCell className="font-mono text-[11px] text-slate-700">
                          <span className="text-slate-900 font-medium">{item.source_ip}</span>
                          <span className="text-slate-400 mx-1">→</span>
                          <span>{item.destination_ip}</span>
                        </TableCell>
                        <TableCell className="text-slate-600">{item.user_identity}</TableCell>
                        <TableCell className="font-mono text-[11px] text-slate-600 max-w-[220px] truncate" title={item.attempted_resource}>
                          {item.attempted_resource}
                        </TableCell>
                        <TableCell>
                          <span
                            className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${
                              item.severity === 'Critical'
                                ? 'bg-rose-50 text-rose-700 border border-rose-200'
                                : item.severity === 'High'
                                ? 'bg-orange-50 text-orange-700 border border-orange-200'
                                : 'bg-amber-50 text-amber-700 border border-amber-200'
                            }`}
                          >
                            {item.severity}
                          </span>
                        </TableCell>
                        <TableCell className="text-[11px] font-medium text-slate-600">
                          {item.status === 'REPORTED_TO_LEAD'
                            ? 'Escalated'
                            : item.status === 'ACTION_TAKEN'
                            ? item.resolution_action || 'Action Taken'
                            : item.status === 'DISMISSED'
                            ? 'Dismissed'
                            : 'Detected'}
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
          </div>
        </Card>
      )}

      {/* Pattern Recognition */}
      {activeTab === 'patterns' && (
        <div className="space-y-5">
          {/* Part A: Regularly Used IP Addresses (Whitelist & Catalog) */}
          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="pb-3 border-b border-slate-100 mb-3 flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                  <Server className="w-4 h-4 text-blue-600" />
                  <span>Regularly Used IP Addresses (Baseline Whitelist)</span>
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Known internal gateways, authoritative resolvers, and corporate workstation clusters
                </p>
              </div>
              <Badge variant="outline" className="font-mono text-xs bg-emerald-50 text-emerald-700 border-emerald-200">
                {regularIps.length} Whitelisted Nodes
              </Badge>
            </div>

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="border-b border-slate-200 text-xs text-slate-500">
                    <TableHead>Node Name / Service</TableHead>
                    <TableHead>IP Address / Range</TableHead>
                    <TableHead>Protocol & Port</TableHead>
                    <TableHead>Access Frequency</TableHead>
                    <TableHead>Expected Packet Bounds</TableHead>
                    <TableHead className="text-right">Baselined Volume</TableHead>
                    <TableHead>Confidence</TableHead>
                    <TableHead>Whitelist Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {regularIps.map((p) => (
                    <TableRow key={p.id} className="hover:bg-slate-50 transition text-xs">
                      <TableCell className="font-semibold text-slate-900 font-sans">
                        {p.name}
                      </TableCell>
                      <TableCell className="font-mono text-blue-600 font-semibold text-xs">
                        {p.source_ip}
                      </TableCell>
                      <TableCell className="font-mono text-slate-600 text-[11px]">
                        {p.protocol} {p.port ? `:${p.port}` : ''}
                      </TableCell>
                      <TableCell className="text-slate-600 text-[11px]">
                        {p.frequency}
                      </TableCell>
                      <TableCell className="font-mono text-slate-500 text-[11px]">
                        {p.expected_packet_range}
                      </TableCell>
                      <TableCell className="text-right font-mono font-semibold text-slate-800 text-xs">
                        {p.formatted_bytes}
                      </TableCell>
                      <TableCell className="font-mono font-bold text-emerald-600 text-xs">
                        {p.confidence_score.toFixed(1)}%
                      </TableCell>
                      <TableCell>
                        <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded-full">
                          <CheckCircle className="w-2.5 h-2.5 text-emerald-600" />
                          Whitelisted
                        </span>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </Card>

          {/* Part B: Regular Packet Transfers (Scheduled Workloads) */}
          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="pb-3 border-b border-slate-100 mb-3 flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-purple-600" />
                  <span>Regular Packet Transfers & Scheduled Workloads</span>
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Periodic network synchronization streams, database heartbeats, and scheduled data backups
                </p>
              </div>
              <Badge variant="outline" className="font-mono text-xs bg-blue-50 text-blue-700 border-blue-200">
                {regularTransfers.length} Workload Flows
              </Badge>
            </div>

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="border-b border-slate-200 text-xs text-slate-500">
                    <TableHead>Transfer Routine</TableHead>
                    <TableHead>Source → Destination</TableHead>
                    <TableHead>Protocol & Port</TableHead>
                    <TableHead>Cadence / Frequency</TableHead>
                    <TableHead>Packet Range</TableHead>
                    <TableHead className="text-right">Volume Profile</TableHead>
                    <TableHead>Confidence</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {regularTransfers.map((p) => (
                    <TableRow key={p.id} className="hover:bg-slate-50 transition text-xs">
                      <TableCell className="font-semibold text-slate-900 font-sans">
                        {p.name}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        <span className="text-slate-800">{p.source_ip}</span>
                        <span className="text-slate-400 mx-1">→</span>
                        <span className="text-slate-600">{p.destination_ip}</span>
                      </TableCell>
                      <TableCell className="font-mono text-slate-600 text-[11px]">
                        {p.protocol} {p.port ? `:${p.port}` : ''}
                      </TableCell>
                      <TableCell className="text-slate-600 text-[11px]">
                        {p.frequency}
                      </TableCell>
                      <TableCell className="font-mono text-slate-500 text-[11px]">
                        {p.expected_packet_range}
                      </TableCell>
                      <TableCell className="text-right font-mono font-semibold text-slate-800 text-xs">
                        {p.formatted_bytes}
                      </TableCell>
                      <TableCell className="font-mono font-bold text-emerald-600 text-xs">
                        {p.confidence_score.toFixed(1)}%
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </Card>
        </div>
      )}

      {/* Anomaly Classification */}
      {activeTab === 'classification' && (
        <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                Anomaly Risk Assessment & Classification
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Distinguishes dangerous attacks from operational misconfigurations; select a row for root cause and remediation
              </p>
            </div>

            <div className="flex items-center gap-1.5 text-xs">
              {[
                { id: 'ALL', label: 'All' },
                { id: 'DANGEROUS', label: 'Dangerous Attacks' },
                { id: 'MISTAKE', label: 'Operational Mistakes' },
              ].map((f) => (
                <Button
                  key={f.id}
                  type="button"
                  variant={classificationFilter === f.id ? 'default' : 'outline'}
                  size="sm"
                  onClick={() => setClassificationFilter(f.id)}
                  className={`h-7 text-xs ${
                    classificationFilter === f.id
                      ? 'bg-slate-900 text-white'
                      : 'bg-white border-slate-200 text-slate-600'
                  }`}
                >
                  {f.label}
                </Button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="border-b border-slate-200 text-[11px] text-slate-500">
                  <TableHead>Threat Signature</TableHead>
                  <TableHead>Classification</TableHead>
                  <TableHead>Target Asset</TableHead>
                  <TableHead>Vector</TableHead>
                  <TableHead>Risk Level</TableHead>
                  <TableHead className="text-right">Confidence</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredClassifications.map((c) => (
                  <TableRow
                    key={c.id}
                    onClick={() => setSelectedClassification(c)}
                    className="hover:bg-slate-50 cursor-pointer text-xs transition group"
                  >
                    <TableCell className="font-medium text-slate-900 group-hover:text-blue-600">
                      {c.threat_signature}
                    </TableCell>
                    <TableCell>
                      <span
                        className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${
                          c.is_mistake
                            ? 'bg-sky-50 text-sky-700 border border-sky-200'
                            : 'bg-rose-50 text-rose-700 border border-rose-200'
                        }`}
                      >
                        {c.is_mistake ? 'Operational Mistake' : 'Dangerous Attack'}
                      </span>
                    </TableCell>
                    <TableCell className="font-mono text-[11px] text-slate-600 max-w-[200px] truncate" title={c.target_asset}>
                      {c.target_asset}
                    </TableCell>
                    <TableCell className="font-mono text-[11px] text-slate-500 max-w-[180px] truncate" title={c.vector_identifier}>
                      {c.vector_identifier}
                    </TableCell>
                    <TableCell>
                      <span
                        className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${
                          c.risk_level === 'CRITICAL'
                            ? 'bg-rose-50 text-rose-700 border border-rose-200'
                            : c.risk_level === 'HIGH'
                            ? 'bg-orange-50 text-orange-700 border border-orange-200'
                            : c.risk_level === 'MEDIUM'
                            ? 'bg-amber-50 text-amber-700 border border-amber-200'
                            : 'bg-slate-100 text-slate-600'
                        }`}
                      >
                        {c.risk_level}
                      </span>
                    </TableCell>
                    <TableCell className="text-right font-mono font-semibold text-slate-800">
                      {c.confidence_pct.toFixed(1)}%
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </Card>
      )}

      {/* Analyst Report Modal */}
      {reportModalItem && (
        <Dialog open={Boolean(reportModalItem)} onOpenChange={() => setReportModalItem(null)}>
          <DialogContent className="max-w-md bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <Send className="w-4 h-4 text-blue-600" />
                <span>Report to Team Lead</span>
              </DialogTitle>
            </DialogHeader>

            <form onSubmit={handleReportSubmit} className="space-y-4 py-2 text-xs">
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 space-y-1.5 font-mono">
                <div>
                  <span className="text-slate-400 text-[10px] font-sans block">Activity Type</span>
                  <span className="font-bold text-slate-800">{reportModalItem.activity_type}</span>
                </div>
                <div>
                  <span className="text-slate-400 text-[10px] font-sans block">Endpoints</span>
                  <span className="text-blue-600">{reportModalItem.source_ip}</span> → <span className="text-slate-700">{reportModalItem.destination_ip}</span>
                </div>
                <div>
                  <span className="text-slate-400 text-[10px] font-sans block">Attempted Resource</span>
                  <span className="text-slate-900 truncate block">{reportModalItem.attempted_resource}</span>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Analyst Observations & Justification:
                </label>
                <textarea
                  required
                  rows={3}
                  value={analystNotes}
                  onChange={(e) => setAnalystNotes(e.target.value)}
                  placeholder="Explain why this activity is suspicious and recommend defensive action..."
                  className="w-full text-xs p-2.5 rounded-lg border border-slate-200 bg-white focus:outline-none focus:ring-1 focus:ring-blue-600 font-sans text-slate-800"
                />
              </div>

              <DialogFooter className="flex gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setReportModalItem(null)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  size="sm"
                  disabled={reporting || !analystNotes.trim()}
                  className="bg-blue-600 hover:bg-blue-700 text-white"
                >
                  {reporting ? 'Submitting...' : 'Send Escalation Report'}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      )}

      {/* ======================================================== */}
      {/* MODAL 2: TEAM LEAD RESOLUTION (TAKE ACTION OR DISMISS) */}
      {/* ======================================================== */}
      {resolveModalItem && (
        <Dialog open={Boolean(resolveModalItem)} onOpenChange={() => setResolveModalItem(null)}>
          <DialogContent className="max-w-md bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-rose-600" />
                <span>Team Lead Alert Resolution</span>
              </DialogTitle>
            </DialogHeader>

            <form onSubmit={handleResolveSubmit} className="space-y-4 py-2 text-xs">
              <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 space-y-1 font-mono">
                <div>
                  <span className="text-slate-400 text-[10px] font-sans block">Activity Target</span>
                  <span className="font-bold text-slate-800">{resolveModalItem.source_ip}</span> ({resolveModalItem.activity_type})
                </div>
                <div>
                  <span className="text-slate-400 text-[10px] font-sans block">Severity / Clearance</span>
                  <span className="text-rose-600 font-semibold">{resolveModalItem.severity}</span> • Req: {resolveModalItem.required_clearance}
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Resolution Decision / Action:
                </label>
                <Select value={resolveAction} onValueChange={(val) => setResolveAction(val)}>
                  <SelectTrigger className="w-full h-8 bg-white border-slate-200 text-xs font-medium text-slate-700 shadow-2xs">
                    <SelectValue placeholder="Select decision / action" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectLabel>Take Mitigation Action</SelectLabel>
                      <SelectItem value="BLOCKED_IP">Block IP Address at Border Router</SelectItem>
                      <SelectItem value="QUARANTINED_HOST">Quarantine Host Machine (EDR Isolation)</SelectItem>
                      <SelectItem value="REVOKED_TOKEN">Revoke Active Authentication Token</SelectItem>
                    </SelectGroup>
                    <SelectSeparator />
                    <SelectGroup>
                      <SelectLabel>Dismiss Alert</SelectLabel>
                      <SelectItem value="DISMISSED_FALSE_POSITIVE">Dismiss as False Positive</SelectItem>
                      <SelectItem value="DISMISSED_AUTHORIZED">Dismiss as Authorized Maintenance</SelectItem>
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Team Lead Resolution Notes:
                </label>
                <textarea
                  rows={2}
                  value={resolveNotes}
                  onChange={(e) => setResolveNotes(e.target.value)}
                  placeholder="Record rationale for security audit trail..."
                  className="w-full text-xs p-2.5 rounded-lg border border-slate-200 bg-white focus:outline-none focus:ring-1 focus:ring-blue-600 font-sans text-slate-800"
                />
              </div>

              <DialogFooter className="flex gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setResolveModalItem(null)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  size="sm"
                  disabled={resolving}
                  className={resolveAction.includes('DISMISS') ? 'bg-slate-800 text-white' : 'bg-rose-600 hover:bg-rose-700 text-white'}
                >
                  {resolving ? 'Executing...' : 'Commit Resolution'}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      )}

      {/* ======================================================== */}
      {/* MODAL 3: RAISE SUSPICIOUS ACTIVITY (ANALYST WORKFLOW) */}
      {/* ======================================================== */}
      {showRaiseModal && (
        <Dialog open={showRaiseModal} onOpenChange={setShowRaiseModal}>
          <DialogContent className="max-w-lg bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-600" />
                <span>Raise Suspicious Activity Alert</span>
              </DialogTitle>
            </DialogHeader>

            <form onSubmit={handleRaiseSubmit} className="space-y-3.5 py-2 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label className="text-xs font-semibold text-slate-700">Activity Type *</Label>
                  <Select
                    value={newActivity.activity_type}
                    onValueChange={(val) => setNewActivity({ ...newActivity, activity_type: val })}
                  >
                    <SelectTrigger className="w-full h-8 bg-white border-slate-200 text-xs font-medium text-slate-700 shadow-2xs">
                      <SelectValue placeholder="Select type" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="NEW_UNRECOGNIZED_IP">New Unrecognized IP Address</SelectItem>
                      <SelectItem value="UNAUTHORIZED_CLEARANCE_ACCESS">Clearance Violation</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-1">
                  <Label className="text-xs font-semibold text-slate-700">Severity Level *</Label>
                  <Select
                    value={newActivity.severity}
                    onValueChange={(val) => setNewActivity({ ...newActivity, severity: val })}
                  >
                    <SelectTrigger className="w-full h-8 bg-white border-slate-200 text-xs font-medium text-slate-700 shadow-2xs">
                      <SelectValue placeholder="Select severity" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="Critical">Critical</SelectItem>
                      <SelectItem value="High">High</SelectItem>
                      <SelectItem value="Medium">Medium</SelectItem>
                      <SelectItem value="Low">Low</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label className="text-xs font-semibold text-slate-700">Source IP / Host *</Label>
                  <Input
                    required
                    type="text"
                    value={newActivity.source_ip}
                    onChange={(e) => setNewActivity({ ...newActivity, source_ip: e.target.value })}
                    placeholder="e.g. 198.51.100.77"
                    className="h-8 text-xs font-mono"
                  />
                </div>

                <div className="space-y-1">
                  <Label className="text-xs font-semibold text-slate-700">Attempted Resource / Port *</Label>
                  <Input
                    required
                    type="text"
                    value={newActivity.attempted_resource}
                    onChange={(e) => setNewActivity({ ...newActivity, attempted_resource: e.target.value })}
                    placeholder="e.g. /api/v1/auth/tokens or Port 22"
                    className="h-8 text-xs"
                  />
                </div>
              </div>

              {newActivity.activity_type === 'UNAUTHORIZED_CLEARANCE_ACCESS' && (
                <div className="grid grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <Label className="text-xs font-semibold text-slate-700">Required Clearance</Label>
                    <Input
                      type="text"
                      value={newActivity.required_clearance}
                      onChange={(e) => setNewActivity({ ...newActivity, required_clearance: e.target.value })}
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs font-semibold text-slate-700">Actual User Clearance</Label>
                    <Input
                      type="text"
                      value={newActivity.actual_clearance}
                      onChange={(e) => setNewActivity({ ...newActivity, actual_clearance: e.target.value })}
                      className="h-8 text-xs"
                    />
                  </div>
                </div>
              )}

              <div className="space-y-1">
                <Label className="text-xs font-semibold text-slate-700">Activity Description *</Label>
                <textarea
                  required
                  rows={2}
                  value={newActivity.description}
                  onChange={(e) => setNewActivity({ ...newActivity, description: e.target.value })}
                  placeholder="Detail the anomalous packet patterns, unauthorized access behavior, or payload observations..."
                  className="w-full text-xs p-2 rounded-lg border border-slate-200 bg-white focus:outline-none focus:ring-1 focus:ring-blue-600 font-sans text-slate-800"
                />
              </div>

              <div className="space-y-1">
                <Label className="text-xs font-semibold text-slate-700">
                  Analyst Escalation Notes (Optional — will auto-escalate to Team Lead):
                </Label>
                <textarea
                  rows={2}
                  value={newActivity.analyst_notes}
                  onChange={(e) => setNewActivity({ ...newActivity, analyst_notes: e.target.value })}
                  placeholder="Notes for Team Lead (e.g. Recommend immediate IP block)..."
                  className="w-full text-xs p-2 rounded-lg border border-slate-200 bg-white focus:outline-none focus:ring-1 focus:ring-blue-600 font-sans text-slate-800"
                />
              </div>

              <DialogFooter className="flex gap-2 pt-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setShowRaiseModal(false)}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  size="sm"
                  disabled={raising}
                  className="bg-blue-600 hover:bg-blue-700 text-white"
                >
                  {raising ? 'Raising Alert...' : 'Raise to Team Lead'}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      )}

      {/* Suspicious Activity Detail Modal */}
      {selectedSuspicious && (
        <Dialog open={Boolean(selectedSuspicious)} onOpenChange={() => setSelectedSuspicious(null)}>
          <DialogContent className="max-w-lg bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900">
                Suspicious Activity #{selectedSuspicious.id}
              </DialogTitle>
            </DialogHeader>
            <div className="space-y-3 py-1 text-xs">
              <div className="grid grid-cols-2 gap-2.5 p-3 bg-slate-50 rounded-lg border border-slate-200 font-mono text-[11px]">
                <div>
                  <span className="text-slate-400 font-sans block">Endpoints</span>
                  <span className="text-slate-900 font-semibold">
                    {selectedSuspicious.source_ip} → {selectedSuspicious.destination_ip}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Identity</span>
                  <span className="text-slate-900 font-semibold">{selectedSuspicious.user_identity}</span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Required Clearance</span>
                  <span className="text-rose-700 font-semibold">{selectedSuspicious.required_clearance}</span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Actual Clearance</span>
                  <span className="text-slate-700">{selectedSuspicious.actual_clearance}</span>
                </div>
              </div>

              <div>
                <span className="font-semibold text-slate-800 block mb-1">Description</span>
                <p className="text-slate-600 leading-relaxed">{selectedSuspicious.description}</p>
              </div>

              {selectedSuspicious.technical_details && (
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-700 break-all">
                  {selectedSuspicious.technical_details}
                </div>
              )}

              {selectedSuspicious.analyst_notes && (
                <div className="p-2.5 rounded-lg bg-amber-50/60 border border-amber-200 text-amber-900">
                  <strong>Analyst Notes ({selectedSuspicious.reported_by_name || 'Analyst'}):</strong>{' '}
                  {selectedSuspicious.analyst_notes}
                </div>
              )}

              {(selectedSuspicious.status === 'ACTION_TAKEN' || selectedSuspicious.status === 'DISMISSED') && (
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-slate-700">
                  <strong>Resolution ({selectedSuspicious.resolved_by_name || 'Supervisor'}):</strong>{' '}
                  {selectedSuspicious.resolution_notes}
                </div>
              )}
            </div>
            <DialogFooter className="flex flex-wrap gap-2">
              {selectedSuspicious.status === 'DETECTED' && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    const item = selectedSuspicious;
                    setSelectedSuspicious(null);
                    setReportModalItem(item);
                    setAnalystNotes('');
                  }}
                >
                  Report to Team Lead
                </Button>
              )}
              {(isTeamLead || isAdmin) &&
                (selectedSuspicious.status === 'DETECTED' || selectedSuspicious.status === 'REPORTED_TO_LEAD') && (
                  <>
                    <Button
                      type="button"
                      size="sm"
                      onClick={() => {
                        const item = selectedSuspicious;
                        setSelectedSuspicious(null);
                        setResolveModalItem(item);
                        setResolveAction('BLOCKED_IP');
                        setResolveNotes('');
                      }}
                      className="bg-rose-600 hover:bg-rose-700 text-white"
                    >
                      Take Action
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        const item = selectedSuspicious;
                        setSelectedSuspicious(null);
                        setResolveModalItem(item);
                        setResolveAction('DISMISSED_FALSE_POSITIVE');
                        setResolveNotes('');
                      }}
                    >
                      Dismiss Alert
                    </Button>
                  </>
                )}
              <Button type="button" variant="outline" size="sm" onClick={() => setSelectedSuspicious(null)}>
                Close
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {/* Classification Detail Modal */}
      {selectedClassification && (
        <Dialog open={Boolean(selectedClassification)} onOpenChange={() => setSelectedClassification(null)}>
          <DialogContent className="max-w-lg bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900">
                {selectedClassification.threat_signature}
              </DialogTitle>
            </DialogHeader>
            <div className="space-y-3 py-1 text-xs">
              <div className="grid grid-cols-2 gap-2.5 p-3 bg-slate-50 rounded-lg border border-slate-200 font-mono text-[11px]">
                <div>
                  <span className="text-slate-400 font-sans block">Target Asset</span>
                  <span className="text-slate-900 font-semibold">{selectedClassification.target_asset}</span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Framework Vector</span>
                  <span className="text-slate-700">{selectedClassification.vector_identifier}</span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Risk Level</span>
                  <span className="text-slate-900 font-semibold">{selectedClassification.risk_level}</span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Confidence</span>
                  <span className="text-slate-900 font-semibold">{selectedClassification.confidence_pct.toFixed(1)}%</span>
                </div>
              </div>
              <div>
                <span className="font-semibold text-slate-800 block mb-1">Root Cause Assessment</span>
                <p className="text-slate-600 leading-relaxed">{selectedClassification.root_cause_explanation}</p>
              </div>
              <div>
                <span className="font-semibold text-slate-800 block mb-1">Recommended Remediation</span>
                <p className="text-slate-600 leading-relaxed">{selectedClassification.recommended_remediation}</p>
              </div>
            </div>
            <DialogFooter>
              <Button type="button" size="sm" onClick={() => setSelectedClassification(null)}>
                Close
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
