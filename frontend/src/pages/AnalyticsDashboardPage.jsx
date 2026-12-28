import React, { useEffect, useState } from 'react';
import { api } from '@/services/api';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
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
  BarChart3,
  Clock,
  Database,
  Download,
  ExternalLink,
  FileSpreadsheet,
  FileText,
  Gauge,
  RefreshCw,
  Server,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';

const TABS = [
  { id: 'traffic', label: 'Traffic Analytics' },
  { id: 'reports', label: 'Threat Intelligence Reports' },
  { id: 'metrics', label: 'Security Metrics' },
  { id: 'trends', label: 'Attack Trend Monitoring' },
];

const SEVERITY_STYLES = {
  CRITICAL: 'bg-rose-50 text-rose-700 border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-700 border-amber-200',
  LOW: 'bg-slate-100 text-slate-700 border-slate-200',
  ABNORMAL: 'bg-rose-50 text-rose-700 border-rose-200',
  ELEVATED: 'bg-amber-50 text-amber-700 border-amber-200',
  NORMAL: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

const TRAFFIC_STATUS_STYLES = {
  NORMAL: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  SPIKE_DETECTED: 'bg-amber-50 text-amber-700 border-amber-200',
  ABNORMAL_ACTIVITY: 'bg-rose-50 text-rose-700 border-rose-200',
};

const HEALTH_STYLES = {
  OPTIMAL: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  HEALTHY: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  DEGRADED: 'bg-amber-50 text-amber-700 border-amber-200',
  WARNING: 'bg-rose-50 text-rose-700 border-rose-200',
};

const TREND_STATUS_STYLES = {
  ESCALATING: 'bg-rose-50 text-rose-700 border-rose-200',
  RECURRING: 'bg-amber-50 text-amber-700 border-amber-200',
  MONITORED: 'bg-slate-100 text-slate-700 border-slate-200',
};

export default function AnalyticsDashboardPage({ onNavigate }) {
  const [activeTab, setActiveTab] = useState('traffic');
  const [overview, setOverview] = useState(null);
  const [traffic, setTraffic] = useState(null);
  const [reports, setReports] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [trends, setTrends] = useState(null);

  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [selectedPattern, setSelectedPattern] = useState(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [exportingFormat, setExportingFormat] = useState('');
  const [bannerMsg, setBannerMsg] = useState(null);

  const fetchAll = async (src = sourceFilter, sev = severityFilter) => {
    try {
      const [ov, tr, rep, met, trd] = await Promise.all([
        api.getAnalyticsOverview(),
        api.getTrafficAnalytics(),
        api.getThreatReports({
          source_type: src !== 'ALL' ? src : undefined,
          severity: sev !== 'ALL' ? sev : undefined,
        }),
        api.getSecurityMetrics(),
        api.getAttackTrends(),
      ]);
      setOverview(ov);
      setTraffic(tr);
      setReports(rep);
      setMetrics(met);
      setTrends(trd);
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || 'Failed to load analytics telemetry.' });
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchAll();
  }, []);

  const handleFilterChange = async (nextSrc, nextSev) => {
    setSourceFilter(nextSrc);
    setSeverityFilter(nextSev);
    try {
      const rep = await api.getThreatReports({
        source_type: nextSrc !== 'ALL' ? nextSrc : undefined,
        severity: nextSev !== 'ALL' ? nextSev : undefined,
      });
      setReports(rep);
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || 'Failed to filter intelligence records.' });
    }
  };

  const handleExport = async (format) => {
    setExportingFormat(format);
    setBannerMsg(null);
    try {
      const filename = await api.downloadThreatReport(format, {
        source_type: sourceFilter,
        severity: severityFilter,
      });
      setBannerMsg({ type: 'success', text: `Downloaded ${filename}` });
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || `Failed to export ${format.toUpperCase()} report.` });
    } finally {
      setExportingFormat('');
    }
  };

  const handleRefreshTrends = async () => {
    setRefreshing(true);
    try {
      const updated = await api.refreshAttackTrends();
      setTrends(updated);
      const ov = await api.getAnalyticsOverview();
      setOverview(ov);
      setBannerMsg({ type: 'success', text: 'Attack trend timeframes recalculated against latest telemetry.' });
    } catch (err) {
      setBannerMsg({ type: 'error', text: err.message || 'Failed to refresh attack trends.' });
    } finally {
      setRefreshing(false);
    }
  };

  if (loading && !overview) {
    return (
      <div className="py-16 text-center text-xs text-slate-500">
        Loading analytics telemetry...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 tracking-tight">Analytics Dashboard</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Traffic diagnostics, consolidated threat intelligence exports, live system security scores, and recurring attack windows.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => handleExport('pdf')}
            disabled={Boolean(exportingFormat)}
            className="text-xs h-8 gap-1.5"
          >
            <FileText className="w-3.5 h-3.5 text-rose-600" />
            {exportingFormat === 'pdf' ? 'Exporting PDF...' : 'Export PDF'}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => handleExport('xlsx')}
            disabled={Boolean(exportingFormat)}
            className="text-xs h-8 gap-1.5"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-600" />
            {exportingFormat === 'xlsx' ? 'Exporting Excel...' : 'Export Excel'}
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
                Traffic State
              </span>
              <Activity className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 flex items-center gap-2">
              <span className="text-lg font-semibold text-slate-900">
                {traffic?.status_label || 'Normal'}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 mt-1">
              {traffic?.total_packets?.toLocaleString() || 0} packets • {overview?.traffic_spike_ratio || 1}x peak factor
            </p>
          </CardContent>
        </Card>

        <Card className="bg-white border-slate-200 shadow-none">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Intel Records
              </span>
              <FileText className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 text-lg font-semibold text-slate-900">
              {overview?.total_intel_records ?? 0}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">
              {overview?.critical_high_intel ?? 0} critical / high priority findings
            </p>
          </CardContent>
        </Card>

        <Card className="bg-white border-slate-200 shadow-none">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Security Score
              </span>
              <Gauge className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-lg font-semibold text-slate-900">
                {overview?.overall_security_score ?? 0} / 100
              </span>
              <Badge variant="outline" className="text-[10px] bg-emerald-50 text-emerald-700 border-emerald-200">
                Grade {metrics?.posture_grade || 'A'}
              </Badge>
            </div>
            <p className="text-[11px] text-slate-500 mt-1">
              ML model accuracy: {overview?.ml_model_accuracy_100 ?? 99.7}%
            </p>
          </CardContent>
        </Card>

        <Card className="bg-white border-slate-200 shadow-none">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-500 uppercase tracking-wider">
                Peak Attack Window
              </span>
              <Clock className="w-4 h-4 text-slate-400" />
            </div>
            <div className="mt-2 text-sm font-semibold text-slate-900 truncate">
              {overview?.peak_attack_window || 'Tuesday (17:00 - 20:00 UTC)'}
            </div>
            <p className="text-[11px] text-slate-500 mt-1">
              {overview?.recurring_patterns_count ?? 0} recurring attack timeframes tracked
            </p>
          </CardContent>
        </Card>
      </div>

      <div className="border-b border-slate-200 flex flex-wrap gap-1">
        {TABS.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`px-3.5 py-2 text-xs font-medium border-b-2 transition cursor-pointer ${
                isActive
                  ? 'border-blue-600 text-slate-900'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {activeTab === 'traffic' && traffic && (
        <div className="space-y-6">
          <Card className="bg-white border-slate-200 shadow-none">
            <CardContent className="p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
              <div className="space-y-1.5 max-w-3xl">
                <div className="flex items-center gap-2">
                  <Badge
                    variant="outline"
                    className={`text-[11px] font-medium ${
                      TRAFFIC_STATUS_STYLES[traffic.overall_status] || TRAFFIC_STATUS_STYLES.NORMAL
                    }`}
                  >
                    {traffic.status_label}
                  </Badge>
                  <span className="text-xs font-medium text-slate-600">
                    Traffic Anomaly Index: {traffic.anomaly_score_100} / 100
                  </span>
                </div>
                <h2 className="text-sm font-semibold text-slate-900">{traffic.headline}</h2>
                <p className="text-xs text-slate-600 leading-relaxed">{traffic.ai_narrative}</p>
              </div>
              <div className="shrink-0">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => onNavigate?.(traffic.monitoring_route || 'traffic')}
                  className="text-xs gap-1.5"
                >
                  Open Network Monitoring
                  <ExternalLink className="w-3.5 h-3.5" />
                </Button>
              </div>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card className="bg-white border-slate-200 shadow-none lg:col-span-2">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Packet Volume & Spike Progression</CardTitle>
                <CardDescription className="text-xs">
                  Linked telemetry intervals comparing peak burst against baseline mean ({traffic.avg_interval_packets} pkts avg).
                </CardDescription>
              </CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={traffic.time_series}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="interval" tick={{ fontSize: 10, fill: '#64748b' }} />
                    <YAxis tick={{ fontSize: 10, fill: '#64748b' }} />
                    <Tooltip contentStyle={{ fontSize: 11 }} />
                    <Area
                      type="monotone"
                      dataKey="packets"
                      stroke="#2563eb"
                      fill="#dbeafe"
                      strokeWidth={2}
                      name="Packets"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Protocol & Direction Mix</CardTitle>
                <CardDescription className="text-xs">
                  Captured byte footprint: {(traffic.total_bytes / 1024).toFixed(1)} KB
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="space-y-2">
                  {traffic.protocol_breakdown.slice(0, 5).map((item) => (
                    <div key={item.protocol} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-medium text-slate-700">{item.protocol}</span>
                        <span className="text-slate-500">
                          {item.count.toLocaleString()} ({item.pct}%)
                        </span>
                      </div>
                      <div className="w-full bg-slate-100 h-1.5 rounded-full overflow-hidden">
                        <div
                          className="bg-slate-800 h-full rounded-full"
                          style={{ width: `${Math.min(100, item.pct)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
                <div className="pt-2 border-t border-slate-100 grid grid-cols-3 gap-2 text-center">
                  {traffic.direction_breakdown.map((dir) => (
                    <div key={dir.direction} className="bg-slate-50 rounded-md p-2 border border-slate-200">
                      <div className="text-[10px] text-slate-500 font-medium">{dir.direction}</div>
                      <div className="text-xs font-semibold text-slate-900 mt-0.5">{dir.pct}%</div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card className="bg-white border-slate-200 shadow-none lg:col-span-2">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Automated Traffic Analysis Findings</CardTitle>
                <CardDescription className="text-xs">
                  Diagnostic indicators comparing observed throughput and protocol behavior against baseline expectations.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="text-xs">Indicator</TableHead>
                      <TableHead className="text-xs">Observed</TableHead>
                      <TableHead className="text-xs">Baseline</TableHead>
                      <TableHead className="text-xs">Status</TableHead>
                      <TableHead className="text-xs">Diagnostic Assessment</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {traffic.findings.map((f) => (
                      <TableRow key={f.metric}>
                        <TableCell className="text-xs font-medium text-slate-900">{f.metric}</TableCell>
                        <TableCell className="text-xs font-mono text-slate-700">{f.observed}</TableCell>
                        <TableCell className="text-xs text-slate-500">{f.baseline}</TableCell>
                        <TableCell>
                          <Badge
                            variant="outline"
                            className={`text-[10px] ${SEVERITY_STYLES[f.severity] || SEVERITY_STYLES.LOW}`}
                          >
                            {f.severity}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs text-slate-600">{f.diagnosis}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>

            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Top Active Source Hosts</CardTitle>
                <CardDescription className="text-xs">Cross-checked against flagged suspicious IPs.</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="text-xs">Source IP</TableHead>
                      <TableHead className="text-xs text-right">Packets</TableHead>
                      <TableHead className="text-xs text-right">Flag</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {traffic.top_sources.map((src) => (
                      <TableRow key={src.ip}>
                        <TableCell className="text-xs font-mono text-slate-800">{src.ip}</TableCell>
                        <TableCell className="text-xs text-right text-slate-600">{src.packets}</TableCell>
                        <TableCell className="text-right">
                          <Badge
                            variant="outline"
                            className={`text-[10px] ${
                              src.flagged
                                ? 'bg-rose-50 text-rose-700 border-rose-200'
                                : 'bg-slate-50 text-slate-600 border-slate-200'
                            }`}
                          >
                            {src.flagged ? 'Flagged' : 'Clean'}
                          </Badge>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {activeTab === 'reports' && reports && (
        <div className="space-y-6">
          <Card className="bg-white border-slate-200 shadow-none">
            <CardContent className="p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
              <div className="flex flex-wrap items-center gap-3">
                <div className="w-44">
                  <Select
                    value={sourceFilter}
                    onValueChange={(val) => handleFilterChange(val, severityFilter)}
                  >
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue placeholder="All Sources" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ALL" className="text-xs">All Sources ({reports.total_records})</SelectItem>
                      <SelectItem value="PREDICTION" className="text-xs">Predictions ({reports.predictions_count})</SelectItem>
                      <SelectItem value="ALERT" className="text-xs">Real-Time Alerts ({reports.alerts_count})</SelectItem>
                      <SelectItem value="INCIDENT" className="text-xs">Incidents ({reports.incidents_count})</SelectItem>
                      <SelectItem value="CLASSIFICATION" className="text-xs">Anomalies ({reports.classifications_count})</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="w-40">
                  <Select
                    value={severityFilter}
                    onValueChange={(val) => handleFilterChange(sourceFilter, val)}
                  >
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue placeholder="All Severities" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ALL" className="text-xs">All Severities</SelectItem>
                      <SelectItem value="CRITICAL" className="text-xs">Critical</SelectItem>
                      <SelectItem value="HIGH" className="text-xs">High</SelectItem>
                      <SelectItem value="MEDIUM" className="text-xs">Medium</SelectItem>
                      <SelectItem value="LOW" className="text-xs">Low</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="text-xs text-slate-500">
                  Showing <strong className="text-slate-900">{reports.records.length}</strong> consolidated items • Avg Risk{' '}
                  <strong className="text-slate-900">{reports.avg_risk_score}/100</strong>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => handleExport('pdf')}
                  disabled={Boolean(exportingFormat)}
                  className="text-xs h-8 gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  {exportingFormat === 'pdf' ? 'Generating PDF...' : 'Download PDF Report'}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => handleExport('xlsx')}
                  disabled={Boolean(exportingFormat)}
                  className="text-xs h-8 gap-1.5"
                >
                  <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-600" />
                  {exportingFormat === 'xlsx' ? 'Generating Excel...' : 'Download Excel (.xlsx)'}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card className="bg-white border-slate-200 shadow-none">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">Consolidated Threat Intelligence Ledger</CardTitle>
              <CardDescription className="text-xs">
                Unified feed combining threat predictions, prioritized alerts, SOC incidents, and anomaly classifications. Click any row to inspect details.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="text-xs">ID</TableHead>
                    <TableHead className="text-xs">Source</TableHead>
                    <TableHead className="text-xs">Threat / Title</TableHead>
                    <TableHead className="text-xs">Source IP</TableHead>
                    <TableHead className="text-xs">Target</TableHead>
                    <TableHead className="text-xs">Severity</TableHead>
                    <TableHead className="text-xs text-right">Risk</TableHead>
                    <TableHead className="text-xs">Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {reports.records.map((rec) => (
                    <TableRow
                      key={`${rec.source_type}-${rec.record_id}`}
                      onClick={() => setSelectedRecord(rec)}
                      className="cursor-pointer hover:bg-slate-50"
                    >
                      <TableCell className="text-xs font-mono text-slate-600">{rec.record_id}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className="text-[10px] bg-slate-50 text-slate-700 border-slate-200">
                          {rec.source_type}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs">
                        <div className="font-medium text-slate-900">{rec.title}</div>
                        <div className="text-[11px] text-slate-500">{rec.category}</div>
                      </TableCell>
                      <TableCell className="text-xs font-mono text-slate-700">{rec.source_ip}</TableCell>
                      <TableCell className="text-xs text-slate-600">{rec.target}</TableCell>
                      <TableCell>
                        <Badge
                          variant="outline"
                          className={`text-[10px] ${SEVERITY_STYLES[rec.severity] || SEVERITY_STYLES.LOW}`}
                        >
                          {rec.severity}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-right font-semibold text-slate-900">
                        {rec.risk_score_100}/100
                      </TableCell>
                      <TableCell className="text-xs text-slate-600">{rec.status}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>
      )}

      {activeTab === 'metrics' && metrics && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card className="bg-white border-slate-200 shadow-none lg:col-span-2">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Security Posture Pillars (0 - 100 Scale)</CardTitle>
                <CardDescription className="text-xs">
                  Normalized reliability ratings across ML accuracy, forecasting, behavioral control, database connectivity, and API health.
                </CardDescription>
              </CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={metrics.pillars} layout="vertical" margin={{ left: 24, right: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis type="number" domain={[0, 100]} tick={{ fontSize: 10, fill: '#64748b' }} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={175}
                      tick={{ fontSize: 10, fill: '#334155' }}
                    />
                    <Tooltip contentStyle={{ fontSize: 11 }} />
                    <Bar dataKey="score_100" radius={[0, 4, 4, 0]} name="Score (/100)">
                      {metrics.pillars.map((entry) => (
                        <Cell
                          key={entry.key}
                          fill={entry.score_100 >= 90 ? '#059669' : entry.score_100 >= 75 ? '#2563eb' : '#d97706'}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">ML Model Accuracy (/100)</CardTitle>
                <CardDescription className="text-xs">
                  CICIDS2017 held-out multi-class benchmark metrics.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {metrics.model_comparison.map((m) => (
                  <div key={m.model} className="p-3 rounded-lg border border-slate-200 bg-slate-50/70 space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-slate-900">{m.model}</span>
                      <span className="font-mono font-semibold text-emerald-700">{m.accuracy_100} / 100</span>
                    </div>
                    <div className="w-full bg-slate-200 h-1.5 rounded-full overflow-hidden">
                      <div
                        className="bg-emerald-600 h-full rounded-full"
                        style={{ width: `${Math.min(100, m.accuracy_100)}%` }}
                      />
                    </div>
                    <div className="text-[11px] text-slate-500">Macro-F1: {m.macro_f1_100} / 100</div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {metrics.pillars.map((pillar) => (
              <Card key={pillar.key} className="bg-white border-slate-200 shadow-none">
                <CardContent className="p-4 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900">{pillar.name}</span>
                    <Badge
                      variant="outline"
                      className={`text-[10px] ${HEALTH_STYLES[pillar.status] || HEALTH_STYLES.HEALTHY}`}
                    >
                      {pillar.status}
                    </Badge>
                  </div>
                  <div className="flex items-baseline justify-between">
                    <span className="text-2xl font-semibold text-slate-900">{pillar.score_100}</span>
                    <span className="text-xs text-slate-500">out of 100</span>
                  </div>
                  <div className="w-full bg-slate-100 h-1.5 rounded-full overflow-hidden">
                    <div
                      className="bg-blue-600 h-full rounded-full"
                      style={{ width: `${Math.min(100, pillar.score_100)}%` }}
                    />
                  </div>
                  <p className="text-[11px] font-medium text-slate-700">{pillar.source}</p>
                  <p className="text-[11px] text-slate-500 leading-normal">{pillar.detail}</p>
                  <p className="text-[10px] text-slate-400 border-t border-slate-100 pt-2">
                    {pillar.methodology}
                  </p>
                </CardContent>
              </Card>
            ))}
          </div>

          <Card className="bg-white border-slate-200 shadow-none">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">Database & API Connectivity Probes</CardTitle>
              <CardDescription className="text-xs">
                Live operational readiness across storage, inference, and alerting subsystems.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="text-xs">Component</TableHead>
                    <TableHead className="text-xs">Status</TableHead>
                    <TableHead className="text-xs text-right">Latency</TableHead>
                    <TableHead className="text-xs text-right">Health Score</TableHead>
                    <TableHead className="text-xs">Telemetry Notes</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {metrics.subsystems.map((sub) => (
                    <TableRow key={sub.component}>
                      <TableCell className="text-xs font-medium text-slate-900 flex items-center gap-2">
                        {sub.component.includes('PostgreSQL') ? (
                          <Database className="w-3.5 h-3.5 text-slate-400" />
                        ) : sub.component.includes('ML') ? (
                          <BarChart3 className="w-3.5 h-3.5 text-slate-400" />
                        ) : (
                          <Server className="w-3.5 h-3.5 text-slate-400" />
                        )}
                        {sub.component}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant="outline"
                          className={`text-[10px] ${HEALTH_STYLES[sub.status] || HEALTH_STYLES.HEALTHY}`}
                        >
                          {sub.status}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-right font-mono text-slate-600">
                        {sub.latency_ms !== null && sub.latency_ms !== undefined ? `${sub.latency_ms} ms` : 'N/A'}
                      </TableCell>
                      <TableCell className="text-xs text-right font-semibold text-slate-900">
                        {sub.health_score_100} / 100
                      </TableCell>
                      <TableCell className="text-xs text-slate-600">{sub.notes}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>
      )}

      {activeTab === 'trends' && trends && (
        <div className="space-y-6">
          <Card className="bg-white border-slate-200 shadow-none">
            <CardContent className="p-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <TrendingUp className="w-4 h-4 text-rose-600" />
                  <span className="text-xs font-semibold text-slate-900">
                    Recurring Peak Attack Schedule: {trends.peak_day} • {trends.peak_time_window}
                  </span>
                </div>
                <p className="text-xs text-slate-600">
                  Dominant recurring threat vector: <strong>{trends.dominant_attack_category}</strong> across{' '}
                  <strong>{trends.total_tracked_events}</strong> tracked events. Pre-schedule heightened defenses during highlighted peak hours.
                </p>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleRefreshTrends}
                disabled={refreshing}
                className="text-xs h-8 gap-1.5 shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
                Recalculate Trends
              </Button>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">Attack Activity by Day of Week</CardTitle>
                <CardDescription className="text-xs">
                  Aggregated historical CICIDS2017 patterns and live platform threat telemetry.
                </CardDescription>
              </CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={trends.weekday_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="day" tick={{ fontSize: 10, fill: '#64748b' }} />
                    <YAxis tick={{ fontSize: 10, fill: '#64748b' }} />
                    <Tooltip contentStyle={{ fontSize: 11 }} />
                    <Bar dataKey="events" fill="#1e293b" radius={[4, 4, 0, 0]} name="Attack Intensity Index" />
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>

            <Card className="bg-white border-slate-200 shadow-none">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold">24-Hour Recurring Attack Windows (UTC)</CardTitle>
                <CardDescription className="text-xs">
                  Identifies consistent hourly windows (e.g., 17:00 - 20:00) requiring heightened controls.
                </CardDescription>
              </CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trends.hourly_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="hour" interval={2} tick={{ fontSize: 10, fill: '#64748b' }} />
                    <YAxis tick={{ fontSize: 10, fill: '#64748b' }} />
                    <Tooltip contentStyle={{ fontSize: 11 }} />
                    <Area
                      type="monotone"
                      dataKey="events"
                      stroke="#dc2626"
                      fill="#fee2e2"
                      strokeWidth={2}
                      name="Flagged Window Events"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          </div>

          <Card className="bg-white border-slate-200 shadow-none">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-semibold">Tracked Recurring Attack Timeframes</CardTitle>
              <CardDescription className="text-xs">
                Consistent day-and-hour attack clusters paired with recommended preventive hardening controls. Click any pattern for full evidence.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="text-xs">Code</TableHead>
                    <TableHead className="text-xs">Day & Time Window</TableHead>
                    <TableHead className="text-xs">Attack Pattern</TableHead>
                    <TableHead className="text-xs">Category</TableHead>
                    <TableHead className="text-xs text-right">30d Count</TableHead>
                    <TableHead className="text-xs text-right">Avg Risk</TableHead>
                    <TableHead className="text-xs">Trend Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {trends.patterns.map((p) => (
                    <TableRow
                      key={p.id}
                      onClick={() => setSelectedPattern(p)}
                      className="cursor-pointer hover:bg-slate-50"
                    >
                      <TableCell className="text-xs font-mono text-slate-600">{p.pattern_code}</TableCell>
                      <TableCell className="text-xs font-medium text-slate-900">
                        {p.day_of_week} • {p.time_window_utc}
                      </TableCell>
                      <TableCell className="text-xs text-slate-800">{p.title}</TableCell>
                      <TableCell className="text-xs text-slate-600">{p.attack_category}</TableCell>
                      <TableCell className="text-xs text-right font-semibold text-slate-900">
                        {p.occurrences_30d}x
                      </TableCell>
                      <TableCell className="text-xs text-right font-mono text-slate-800">
                        {p.avg_risk_score}/100
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant="outline"
                          className={`text-[10px] ${TREND_STATUS_STYLES[p.trend_status] || TREND_STATUS_STYLES.MONITORED}`}
                        >
                          {p.trend_status}
                        </Badge>
                      </TableCell>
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
                <DialogTitle className="text-sm font-semibold">{selectedRecord.title}</DialogTitle>
                <DialogDescription className="text-xs">
                  {selectedRecord.record_id} • {selectedRecord.source_type} • Severity {selectedRecord.severity}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2 p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div>
                    <span className="text-slate-500">Source IP:</span>{' '}
                    <span className="font-mono text-slate-900">{selectedRecord.source_ip}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Target:</span>{' '}
                    <span className="text-slate-900">{selectedRecord.target}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Risk Score:</span>{' '}
                    <span className="font-semibold text-slate-900">{selectedRecord.risk_score_100} / 100</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Confidence / Prob:</span>{' '}
                    <span className="font-semibold text-slate-900">{selectedRecord.probability_or_confidence_pct}%</span>
                  </div>
                </div>
                <div>
                  <div className="font-semibold text-slate-800 mb-1">Summary</div>
                  <p className="text-slate-600 leading-relaxed">{selectedRecord.summary}</p>
                </div>
                <div>
                  <div className="font-semibold text-slate-800 mb-1">Recommended Action</div>
                  <p className="text-slate-600 leading-relaxed">{selectedRecord.recommended_action}</p>
                </div>
              </div>
              <DialogFooter className="gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    const targetRoute = selectedRecord.source_route;
                    setSelectedRecord(null);
                    onNavigate?.(targetRoute);
                  }}
                  className="text-xs gap-1.5"
                >
                  Open Source Page
                  <ExternalLink className="w-3.5 h-3.5" />
                </Button>
                <Button type="button" size="sm" onClick={() => setSelectedRecord(null)} className="text-xs">
                  Close
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(selectedPattern)} onOpenChange={(open) => !open && setSelectedPattern(null)}>
        <DialogContent className="max-w-lg">
          {selectedPattern && (
            <>
              <DialogHeader>
                <DialogTitle className="text-sm font-semibold">{selectedPattern.title}</DialogTitle>
                <DialogDescription className="text-xs">
                  {selectedPattern.pattern_code} • Every {selectedPattern.day_of_week} ({selectedPattern.time_window_utc})
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-3 gap-2 p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div>
                    <div className="text-slate-500">Occurrences (30d)</div>
                    <div className="font-semibold text-slate-900">{selectedPattern.occurrences_30d}x</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Avg Risk</div>
                    <div className="font-semibold text-slate-900">{selectedPattern.avg_risk_score} / 100</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Confidence</div>
                    <div className="font-semibold text-slate-900">{selectedPattern.confidence_pct}%</div>
                  </div>
                </div>
                <div>
                  <div className="font-semibold text-slate-800 mb-1">Observed Pattern Evidence</div>
                  <p className="text-slate-600 leading-relaxed">{selectedPattern.observed_evidence}</p>
                </div>
                <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200">
                  <div className="font-semibold text-emerald-900 flex items-center gap-1.5 mb-1">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Recommended Window Hardening
                  </div>
                  <p className="text-emerald-800 leading-relaxed">{selectedPattern.recommended_control}</p>
                </div>
              </div>
              <DialogFooter>
                <Button type="button" size="sm" onClick={() => setSelectedPattern(null)} className="text-xs">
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
