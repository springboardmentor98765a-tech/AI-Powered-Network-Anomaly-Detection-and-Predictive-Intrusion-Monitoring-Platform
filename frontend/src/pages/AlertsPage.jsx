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
  ArrowUpRight,
  Bell,
  Briefcase,
  ClipboardList,
  Layers,
  Mail,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  Smartphone,
  X,
} from 'lucide-react';

const PRIORITY_STYLES = {
  CRITICAL: 'bg-rose-50 text-rose-700 border border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-700 border border-amber-200',
  LOW: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
};

const INCIDENT_STATUS_STYLES = {
  OPEN: 'bg-rose-50 text-rose-700 border border-rose-200',
  IN_PROGRESS: 'bg-amber-50 text-amber-700 border border-amber-200',
  COMPLETED: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
};

export default function AlertsPage({ initialFilter, onNavigate }) {
  const { isAdmin, isTeamLead } = useAuth();
  const canManageIncidents = isAdmin || isTeamLead;

  const [activeTab, setActiveTab] = useState(initialFilter?.tab || 'realtime');

  // Data state
  const [overview, setOverview] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [dispatches, setDispatches] = useState([]);
  const [preferences, setPreferences] = useState(null);

  // Filters
  const [search, setSearch] = useState(initialFilter?.search || '');
  const [priorityFilter, setPriorityFilter] = useState(
    initialFilter?.severity ? initialFilter.severity.toUpperCase() : 'ALL'
  );
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [incidentStatusFilter, setIncidentStatusFilter] = useState('ALL');
  const [channelFilter, setChannelFilter] = useState('ALL');

  // UI state
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  // Dialogs
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [showCreateModal, setShowCreateModal] = useState(false);

  // New alert form
  const [newAlert, setNewAlert] = useState({
    title: '',
    attack_category: 'DDoS',
    source_ip: '',
    destination_ip: '10.0.0.5',
    target_port: 80,
    intended_target: '',
    reason_generated: '',
    risk_score_100: 85,
    action_taken: 'Blocked',
  });
  const [creatingAlert, setCreatingAlert] = useState(false);

  // Incident note form
  const [newNoteText, setNewNoteText] = useState('');
  const [savingNote, setSavingNote] = useState(false);
  const [updatingStatus, setUpdatingStatus] = useState(false);

  // Notification preference form
  const [prefForm, setPrefForm] = useState({
    email: '',
    mobile_number: '',
    preferred_channel: 'BOTH',
    push_enabled: true,
    min_priority_for_push: 'MEDIUM',
  });
  const [savingPrefs, setSavingPrefs] = useState(false);

  const loadData = async (isBackground = false) => {
    if (!isBackground) setLoading(true);
    else setRefreshing(true);
    setError('');

    try {
      const requests = [
        api.getAlertsOverview(),
        api.getThreatAlerts({
          priority_tier: priorityFilter,
          status: statusFilter,
          attack_category: initialFilter?.attack_type || undefined,
          action_taken: initialFilter?.action || undefined,
          search,
        }),
        api.getNotificationPreferences(),
        api.getNotificationDispatches({ channel: channelFilter }),
      ];

      if (canManageIncidents) {
        requests.push(api.getSecurityIncidents({ status: incidentStatusFilter }));
      }

      const results = await Promise.all(requests);
      setOverview(results[0]);
      setAlerts(results[1] || []);
      setPreferences(results[2]);
      setDispatches(results[3] || []);
      if (canManageIncidents) {
        setIncidents(results[4] || []);
      }

      if (results[2]) {
        setPrefForm((prev) => ({
          ...prev,
          preferred_channel: results[2].preferred_channel || 'BOTH',
          push_enabled: results[2].push_enabled ?? true,
          min_priority_for_push: results[2].min_priority_for_push || 'MEDIUM',
        }));
      }
    } catch (err) {
      setError(err.message || 'Failed to load alert management data.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [priorityFilter, statusFilter, incidentStatusFilter, channelFilter]);

  const showSuccess = (msg) => {
    setSuccessMsg(msg);
    setTimeout(() => setSuccessMsg(''), 4500);
  };

  const [browserPushPermission, setBrowserPushPermission] = useState(
    typeof window !== 'undefined' && 'Notification' in window ? window.Notification.permission : 'unsupported'
  );
  const [pushToasts, setPushToasts] = useState([]);

  const addInAppPushToast = ({ code, title, priority, riskScore, channels, summary }) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setPushToasts((prev) => [{ id, code, title, priority, riskScore, channels, summary }, ...prev].slice(0, 3));
    setTimeout(() => {
      setPushToasts((prev) => prev.filter((item) => item.id !== id));
    }, 8000);
  };

  const ensureBrowserPermission = async () => {
    if (typeof window === 'undefined' || !('Notification' in window)) return 'unsupported';
    if (window.Notification.permission === 'default') {
      try {
        const perm = await window.Notification.requestPermission();
        setBrowserPushPermission(perm);
        return perm;
      } catch {
        return window.Notification.permission;
      }
    }
    setBrowserPushPermission(window.Notification.permission);
    return window.Notification.permission;
  };

  const fireBrowserNotification = (title, body, toastMeta = null) => {
    if (toastMeta) {
      addInAppPushToast(toastMeta);
    }
    if (typeof window === 'undefined' || !('Notification' in window)) return;
    if (window.Notification.permission === 'granted') {
      try {
        new window.Notification(title, { body, tag: toastMeta?.code || 'netshield-alert' });
      } catch {
        // Fallback already shown via in-app toast
      }
    }
  };

  const handleEnableBrowserPush = async () => {
    if (typeof window === 'undefined' || !('Notification' in window)) {
      setError('Desktop notifications are not supported by this browser.');
      return;
    }
    const perm = await window.Notification.requestPermission();
    setBrowserPushPermission(perm);
    if (perm === 'granted') {
      fireBrowserNotification(
        'NetShield AI Push Enabled',
        'High-priority intrusion alerts will appear here.',
        {
          code: 'PUSH-READY',
          title: 'Browser Push Notifications Enabled',
          priority: 'HIGH',
          riskScore: 'Active',
          channels: ['BROWSER_PUSH'],
          summary: 'Desktop and in-browser push alerts are active.',
        }
      );
      showSuccess('Browser desktop push notifications enabled.');
    } else if (perm === 'denied') {
      setError('Browser notifications are blocked for this site. Allow Notifications in your browser site settings (lock icon near URL).');
    }
  };

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    loadData(true);
  };

  const handleCreateAlert = async (e) => {
    e.preventDefault();
    setCreatingAlert(true);
    setError('');
    await ensureBrowserPermission();
    try {
      const created = await api.createThreatAlert({
        ...newAlert,
        target_port: newAlert.target_port ? parseInt(newAlert.target_port, 10) : null,
        risk_score_100: parseFloat(newAlert.risk_score_100),
      });
      setShowCreateModal(false);
      setNewAlert({
        title: '',
        attack_category: 'DDoS',
        source_ip: '',
        destination_ip: '10.0.0.5',
        target_port: 80,
        intended_target: '',
        reason_generated: '',
        risk_score_100: 85,
        action_taken: 'Blocked',
      });
      fireBrowserNotification(
        `NetShield AI ${created.priority_label}`,
        `${created.title} (${created.risk_score_100}/100) — ${created.source_ip} -> ${created.destination_ip}`,
        {
          code: created.alert_code,
          title: created.title,
          priority: created.priority_tier,
          riskScore: `${created.risk_score_100}/100`,
          channels: ['EMAIL', 'MOBILE_PUSH', 'BROWSER'],
          summary: `${created.source_ip} → ${created.destination_ip}`,
        }
      );
      showSuccess(`Created ${created.alert_code} (${created.priority_label}) and dispatched notifications.`);
      loadData(true);
    } catch (err) {
      setError(err.message || 'Failed to create threat alert.');
    } finally {
      setCreatingAlert(false);
    }
  };

  const handleSendAlertNotification = async (alertItem) => {
    setError('');
    await ensureBrowserPermission();
    try {
      const sent = await api.triggerAlertNotification(alertItem.id);
      fireBrowserNotification(
        `NetShield AI ${alertItem.priority_label}`,
        `${alertItem.title} (${alertItem.risk_score_100}/100) — ${alertItem.source_ip} -> ${alertItem.destination_ip}`,
        {
          code: alertItem.alert_code,
          title: alertItem.title,
          priority: alertItem.priority_tier,
          riskScore: `${alertItem.risk_score_100}/100`,
          channels: sent.map((s) => s.channel),
          summary: `${alertItem.source_ip} → ${alertItem.destination_ip}`,
        }
      );
      showSuccess(
        `Dispatched ${sent.length} push notification(s) for ${alertItem.alert_code} (${sent.map((s) => s.channel).join(', ')}).`
      );
      loadData(true);
    } catch (err) {
      setError(err.message || 'Failed to dispatch push notification.');
    }
  };

  const handleUpdateIncidentStatus = async (incidentId, nextStatus) => {
    setUpdatingStatus(true);
    setError('');
    try {
      const updated = await api.updateIncidentStatus(incidentId, nextStatus);
      setSelectedIncident(updated);
      showSuccess(`Incident ${updated.incident_code} marked ${nextStatus.replace('_', ' ')}.`);
      loadData(true);
    } catch (err) {
      setError(err.message || 'Failed to update incident status.');
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleAddIncidentNote = async (e) => {
    e.preventDefault();
    if (!selectedIncident || !newNoteText.trim()) return;
    setSavingNote(true);
    setError('');
    try {
      const updated = await api.addIncidentNote(selectedIncident.id, newNoteText.trim());
      setSelectedIncident(updated);
      setNewNoteText('');
      showSuccess(`Investigation note added to ${updated.incident_code}.`);
      loadData(true);
    } catch (err) {
      setError(err.message || 'Failed to add investigation note.');
    } finally {
      setSavingNote(false);
    }
  };

  const handleSavePreferences = async (e) => {
    e.preventDefault();
    setSavingPrefs(true);
    setError('');
    try {
      const payload = {
        preferred_channel: prefForm.preferred_channel,
        push_enabled: prefForm.push_enabled,
        min_priority_for_push: prefForm.min_priority_for_push,
        ...(prefForm.email.trim() ? { email: prefForm.email.trim() } : {}),
        ...(prefForm.mobile_number.trim() ? { mobile_number: prefForm.mobile_number.trim() } : {}),
      };
      const updated = await api.updateNotificationPreferences(payload);
      setPreferences(updated);
      setPrefForm((prev) => ({ ...prev, email: '', mobile_number: '' }));
      showSuccess('Notification contact details encrypted and saved.');
    } catch (err) {
      setError(err.message || 'Failed to save notification preferences.');
    } finally {
      setSavingPrefs(false);
    }
  };

  const tabs = [
    { id: 'realtime', label: 'Real-Time Threat Alerts', icon: ShieldAlert },
    { id: 'prioritization', label: 'Alert Prioritization', icon: Layers },
    ...(canManageIncidents
      ? [{ id: 'incidents', label: 'Incident Management', icon: Briefcase }]
      : []),
    { id: 'notifications', label: 'Security Notifications', icon: Bell },
  ];

  const prioritizedCountByTier = (tier) => alerts.filter((a) => a.priority_tier === tier).length;

  return (
    <div className="space-y-5">
      {/* Floating In-Browser Push Notification Toasts */}
      {pushToasts.length > 0 && (
        <div className="fixed top-16 right-5 z-[60] space-y-2 w-80 max-w-[90vw]">
          {pushToasts.map((toast) => (
            <div
              key={toast.id}
              className="p-3.5 rounded-xl border border-slate-200 bg-white shadow-lg text-xs space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Bell className="w-3.5 h-3.5 text-blue-600 shrink-0" />
                  <span className="font-semibold text-slate-900 font-mono">{toast.code}</span>
                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${PRIORITY_STYLES[toast.priority] || 'bg-slate-100 text-slate-700'}`}>
                    {toast.priority}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setPushToasts((prev) => prev.filter((t) => t.id !== toast.id))}
                  className="text-slate-400 hover:text-slate-700"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <p className="font-medium text-slate-800">{toast.title}</p>
              <div className="flex items-center justify-between text-[11px] text-slate-500 font-mono">
                <span>{toast.summary}</span>
                <span>{toast.riskScore}</span>
              </div>
              <div className="text-[10px] text-blue-700 font-medium">
                Push Channels: {toast.channels.join(', ')}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Notifications */}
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

      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-200">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-slate-900">
            Alerts & Incident Management
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Real-time threat alerts, risk-score prioritization, incident lifecycle, and push notifications
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            onClick={() => setShowCreateModal(true)}
            className="h-8 text-xs bg-blue-600 hover:bg-blue-700 text-white font-medium shadow-xs"
          >
            <Plus className="w-3.5 h-3.5 mr-1" />
            <span>New Alert</span>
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

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <Card
          onClick={() => setActiveTab('realtime')}
          className="p-4 cursor-pointer hover:border-slate-300 transition"
        >
          <span className="text-xs font-medium text-slate-500 block">Total Threat Alerts</span>
          <span className="text-2xl font-semibold text-slate-900 mt-1 block font-sans">
            {overview?.total_alerts ?? '-'}
          </span>
          <span className="text-[11px] text-slate-500 mt-0.5 block">
            Prioritized from predicted threats
          </span>
        </Card>

        <Card
          onClick={() => setActiveTab('prioritization')}
          className="p-4 cursor-pointer hover:border-slate-300 transition"
        >
          <span className="text-xs font-medium text-slate-500 block">Critical & High Priority</span>
          <span className="text-2xl font-semibold text-rose-700 mt-1 block font-sans">
            {overview ? overview.critical_priority_count + overview.high_priority_count : '-'}
          </span>
          <span className="text-[11px] text-slate-500 mt-0.5 block">
            {overview ? `${overview.critical_priority_count} critical · ${overview.high_priority_count} high` : 'Loading...'}
          </span>
        </Card>

        <Card
          onClick={() => canManageIncidents && setActiveTab('incidents')}
          className={`p-4 transition ${canManageIncidents ? 'cursor-pointer hover:border-slate-300' : ''}`}
        >
          <span className="text-xs font-medium text-slate-500 block">Active Incidents</span>
          <span className="text-2xl font-semibold text-slate-900 mt-1 block font-sans">
            {overview ? overview.open_incidents_count + overview.in_progress_incidents_count : '-'}
          </span>
          <span className="text-[11px] text-slate-500 mt-0.5 block">
            {overview
              ? `${overview.open_incidents_count} open · ${overview.in_progress_incidents_count} in progress · ${overview.completed_incidents_count} completed`
              : 'Loading...'}
          </span>
        </Card>

        <Card
          onClick={() => setActiveTab('notifications')}
          className="p-4 cursor-pointer hover:border-slate-300 transition"
        >
          <span className="text-xs font-medium text-slate-500 block">Push Notifications Sent</span>
          <span className="text-2xl font-semibold text-slate-900 mt-1 block font-sans">
            {overview?.notifications_sent_count ?? '-'}
          </span>
          <span className="text-[11px] text-slate-500 mt-0.5 block">
            Channel: {preferences?.preferred_channel || 'BOTH'}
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

      {/* Tab 1: Real-Time Threat Alerts */}
      {activeTab === 'realtime' && (
        <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-100">
            <form onSubmit={handleSearchSubmit} className="relative flex-1 max-w-md">
              <Input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by alert ID, IP, attack type, or target..."
                className="pl-8 h-8 text-xs"
              />
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
            </form>

            <div className="flex flex-wrap items-center gap-2">
              <div className="w-36">
                <Select value={priorityFilter} onValueChange={setPriorityFilter}>
                  <SelectTrigger className="h-8 text-xs bg-white border-slate-200">
                    <SelectValue placeholder="All Priorities" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ALL">All Priorities</SelectItem>
                    <SelectItem value="CRITICAL">Critical</SelectItem>
                    <SelectItem value="HIGH">High</SelectItem>
                    <SelectItem value="MEDIUM">Medium</SelectItem>
                    <SelectItem value="LOW">Low</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="w-36">
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger className="h-8 text-xs bg-white border-slate-200">
                    <SelectValue placeholder="All Statuses" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ALL">All Statuses</SelectItem>
                    <SelectItem value="ACTIVE">Active</SelectItem>
                    <SelectItem value="ACKNOWLEDGED">Acknowledged</SelectItem>
                    <SelectItem value="RESOLVED">Resolved</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow className="border-b border-slate-200 text-[11px] text-slate-500">
                  <TableHead>Alert ID</TableHead>
                  <TableHead>Threat Alert</TableHead>
                  <TableHead>Source → Destination</TableHead>
                  <TableHead className="text-right">Risk Score</TableHead>
                  <TableHead>Priority</TableHead>
                  <TableHead>Push Notify</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {alerts.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-center py-8 text-xs text-slate-400">
                      No threat alerts match the active filters.
                    </TableCell>
                  </TableRow>
                ) : (
                  alerts.map((alt) => (
                    <TableRow
                      key={alt.id}
                      onClick={() => setSelectedAlert(alt)}
                      className="hover:bg-slate-50 cursor-pointer text-xs transition group"
                    >
                      <TableCell className="font-mono font-semibold text-blue-600 group-hover:underline">
                        {alt.alert_code}
                      </TableCell>
                      <TableCell className="font-medium text-slate-900">
                        {alt.title}
                        <span className="block text-[10px] text-slate-400 font-normal">
                          {alt.attack_category} · Target: {alt.intended_target}
                        </span>
                      </TableCell>
                      <TableCell className="font-mono text-[11px] text-slate-700">
                        {alt.source_ip} → {alt.destination_ip}
                        {alt.target_port ? `:${alt.target_port}` : ''}
                      </TableCell>
                      <TableCell className="text-right font-mono font-semibold text-slate-900">
                        {alt.risk_score_100}/100
                      </TableCell>
                      <TableCell>
                        <span
                          className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${
                            PRIORITY_STYLES[alt.priority_tier] || 'bg-slate-100 text-slate-700'
                          }`}
                        >
                          {alt.priority_tier}
                        </span>
                      </TableCell>
                      <TableCell className="text-[11px] text-slate-600">
                        {alt.notification_dispatched ? 'Dispatched' : 'Pending'}
                      </TableCell>
                      <TableCell className="text-[11px] font-medium text-slate-700">
                        {alt.status}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </Card>
      )}

      {/* Tab 2: Alert Prioritization (Linked to Intrusion Prediction Risk Score) */}
      {activeTab === 'prioritization' && (
        <div className="space-y-4">
          <div className="px-4 py-3 rounded-xl border border-slate-200 bg-white flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-xs">
            <div className="text-xs text-slate-700">
              <strong className="text-slate-900">Risk-Driven Prioritization:</strong>{' '}
              Every alert is categorized directly from the 0–100 Risk Score calculated on the{' '}
              <strong>Intrusion Prediction</strong> page (Critical ≥ 80, High 60–79, Medium 30–59, Low &lt; 30).
            </div>
            {onNavigate && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onNavigate('prediction')}
                className="h-8 text-xs bg-white border-slate-200 shrink-0"
              >
                <span>Open Intrusion Prediction</span>
                <ArrowUpRight className="w-3.5 h-3.5 ml-1 text-blue-600" />
              </Button>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
            {[
              { tier: 'CRITICAL', label: 'Critical Priority Alert', band: 'Risk 80 – 100', desc: 'Immediate containment & push notify' },
              { tier: 'HIGH', label: 'High Priority Alert', band: 'Risk 60 – 79.9', desc: 'Urgent triage & access audit' },
              { tier: 'MEDIUM', label: 'Medium Priority Alert', band: 'Risk 30 – 59.9', desc: 'Scheduled verification' },
              { tier: 'LOW', label: 'Low Priority Alert', band: 'Risk 0 – 29.9', desc: 'Baseline monitoring log' },
            ].map((item) => (
              <Card key={item.tier} className="p-4 space-y-1">
                <div className="flex items-center justify-between">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${PRIORITY_STYLES[item.tier]}`}>
                    {item.tier}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">{item.band}</span>
                </div>
                <span className="text-2xl font-semibold text-slate-900 block pt-1">
                  {prioritizedCountByTier(item.tier)}
                </span>
                <span className="text-xs font-medium text-slate-800 block">{item.label}</span>
                <span className="text-[11px] text-slate-400 block">{item.desc}</span>
              </Card>
            ))}
          </div>

          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-3">
            <div className="pb-2 border-b border-slate-100">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                Prioritized Alert Queue
              </h2>
            </div>

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                    <TableHead>Rank</TableHead>
                    <TableHead>Alert</TableHead>
                    <TableHead className="text-right">Risk Score</TableHead>
                    <TableHead>Priority Category</TableHead>
                    <TableHead>Source → Target</TableHead>
                    <TableHead>Scoring Source</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {alerts.map((alt, idx) => (
                    <TableRow
                      key={alt.id}
                      onClick={() => setSelectedAlert(alt)}
                      className="text-xs hover:bg-slate-50 cursor-pointer"
                    >
                      <TableCell className="font-mono text-slate-500">#{idx + 1}</TableCell>
                      <TableCell className="font-medium text-slate-900">
                        <span className="font-mono text-blue-600 mr-1.5">{alt.alert_code}</span>
                        {alt.title}
                      </TableCell>
                      <TableCell className="text-right font-mono font-semibold text-slate-900">
                        {alt.risk_score_100}/100 ({alt.risk_score_10}/10)
                      </TableCell>
                      <TableCell>
                        <span className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${PRIORITY_STYLES[alt.priority_tier]}`}>
                          {alt.priority_label}
                        </span>
                      </TableCell>
                      <TableCell className="font-mono text-[11px] text-slate-600">
                        {alt.source_ip} → {alt.destination_ip}
                      </TableCell>
                      <TableCell>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            if (onNavigate) onNavigate('prediction');
                          }}
                          className="text-[11px] text-blue-600 hover:underline font-medium inline-flex items-center gap-0.5 cursor-pointer"
                        >
                          <span>Intrusion Prediction</span>
                          <ArrowUpRight className="w-3 h-3" />
                        </button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </Card>
        </div>
      )}

      {/* Tab 3: Incident Management (Admin & Team Lead ONLY) */}
      {activeTab === 'incidents' && (
        canManageIncidents ? (
          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-100">
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Incident Management
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Investigate root cause, source/destination endpoints, transition lifecycle status, and record investigation notes
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {[
                  { id: 'ALL', label: 'All' },
                  { id: 'OPEN', label: 'Open' },
                  { id: 'IN_PROGRESS', label: 'In Progress' },
                  { id: 'COMPLETED', label: 'Completed' },
                ].map((s) => (
                  <Button
                    key={s.id}
                    type="button"
                    size="sm"
                    variant={incidentStatusFilter === s.id ? 'default' : 'outline'}
                    onClick={() => setIncidentStatusFilter(s.id)}
                    className={`h-7 text-xs ${
                      incidentStatusFilter === s.id
                        ? 'bg-slate-900 text-white'
                        : 'bg-white border-slate-200 text-slate-600'
                    }`}
                  >
                    {s.label}
                  </Button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                    <TableHead>Incident ID</TableHead>
                    <TableHead>Incident</TableHead>
                    <TableHead>Source → Destination</TableHead>
                    <TableHead>Intended Target</TableHead>
                    <TableHead>Priority</TableHead>
                    <TableHead>Lifecycle Status</TableHead>
                    <TableHead className="text-right">Notes</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {incidents.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={7} className="text-center py-8 text-xs text-slate-400">
                        No incidents match the selected lifecycle stage.
                      </TableCell>
                    </TableRow>
                  ) : (
                    incidents.map((inc) => (
                      <TableRow
                        key={inc.id}
                        onClick={() => {
                          setSelectedIncident(inc);
                          setNewNoteText('');
                        }}
                        className="text-xs hover:bg-slate-50 cursor-pointer transition group"
                      >
                        <TableCell className="font-mono font-semibold text-blue-600 group-hover:underline">
                          {inc.incident_code}
                        </TableCell>
                        <TableCell className="font-medium text-slate-900">
                          {inc.title}
                          <span className="block text-[10px] text-slate-400 font-normal">
                            Alert: {inc.alert_code}
                          </span>
                        </TableCell>
                        <TableCell className="font-mono text-[11px] text-slate-700">
                          {inc.source_ip} → {inc.destination_ip}
                          {inc.target_port ? `:${inc.target_port}` : ''}
                        </TableCell>
                        <TableCell className="text-slate-600 max-w-[200px] truncate" title={inc.intended_target}>
                          {inc.intended_target}
                        </TableCell>
                        <TableCell>
                          <span className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${PRIORITY_STYLES[inc.priority_tier]}`}>
                            {inc.priority_tier}
                          </span>
                        </TableCell>
                        <TableCell>
                          <span className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${INCIDENT_STATUS_STYLES[inc.status]}`}>
                            {inc.status.replace('_', ' ')}
                          </span>
                        </TableCell>
                        <TableCell className="text-right font-mono text-slate-600">
                          {inc.notes?.length || 0}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </Card>
        ) : (
          <Card className="p-8 text-center max-w-md mx-auto">
            <ShieldAlert className="w-6 h-6 text-rose-600 mx-auto mb-2" />
            <h2 className="text-sm font-semibold text-slate-900">403 Restricted: Lead & Admin Access Only</h2>
            <p className="text-xs text-slate-500 mt-1">
              Incident Management is restricted to Administrators and Team Leads.
            </p>
          </Card>
        )
      )}

      {/* Tab 4: Security Notifications */}
      {activeTab === 'notifications' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Notification Channel Preferences */}
          <Card className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
            <div className="pb-2 border-b border-slate-100">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                Push Notification Settings
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Contact details are encrypted before storage in the database
              </p>
            </div>

            {preferences && (
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5 text-xs">
                <div className="flex justify-between">
                  <span className="text-slate-500 flex items-center gap-1">
                    <Mail className="w-3 h-3" /> Email (Masked)
                  </span>
                  <span className="font-mono text-slate-800">{preferences.masked_email || 'Not set'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500 flex items-center gap-1">
                    <Smartphone className="w-3 h-3" /> Mobile (Masked)
                  </span>
                  <span className="font-mono text-slate-800">{preferences.masked_mobile || 'Not set'}</span>
                </div>
              </div>
            )}

            <form onSubmit={handleSavePreferences} className="space-y-3 text-xs">
              <div className="space-y-1">
                <Label className="text-xs font-medium text-slate-700">Notification Channel</Label>
                <Select
                  value={prefForm.preferred_channel}
                  onValueChange={(val) => setPrefForm({ ...prefForm, preferred_channel: val })}
                >
                  <SelectTrigger className="h-8 text-xs bg-white border-slate-200">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="BOTH">Both Email & Mobile Push</SelectItem>
                    <SelectItem value="EMAIL">Email Only</SelectItem>
                    <SelectItem value="MOBILE">Mobile Push Only</SelectItem>
                    <SelectItem value="NONE">Disabled</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1">
                <Label className="text-xs font-medium text-slate-700">Update Notification Email (optional)</Label>
                <Input
                  type="email"
                  value={prefForm.email}
                  onChange={(e) => setPrefForm({ ...prefForm, email: e.target.value })}
                  placeholder={preferences?.masked_email || 'analyst@netshield.ai'}
                  className="h-8 text-xs"
                />
              </div>

              <div className="space-y-1">
                <Label className="text-xs font-medium text-slate-700">Update Mobile Number (optional)</Label>
                <Input
                  type="text"
                  value={prefForm.mobile_number}
                  onChange={(e) => setPrefForm({ ...prefForm, mobile_number: e.target.value })}
                  placeholder={preferences?.masked_mobile || '+1-555-0199'}
                  className="h-8 text-xs font-mono"
                />
              </div>

              <div className="space-y-1">
                <Label className="text-xs font-medium text-slate-700">Minimum Alert Priority</Label>
                <Select
                  value={prefForm.min_priority_for_push}
                  onValueChange={(val) => setPrefForm({ ...prefForm, min_priority_for_push: val })}
                >
                  <SelectTrigger className="h-8 text-xs bg-white border-slate-200">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="CRITICAL">Critical Only (≥ 80)</SelectItem>
                    <SelectItem value="HIGH">High & Above (≥ 60)</SelectItem>
                    <SelectItem value="MEDIUM">Medium & Above (≥ 30)</SelectItem>
                    <SelectItem value="LOW">All Alerts (≥ 0)</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={prefForm.push_enabled}
                  onChange={(e) => setPrefForm({ ...prefForm, push_enabled: e.target.checked })}
                  className="rounded border-slate-300"
                />
                <span>Enable offline push notifications</span>
              </label>

              <Button
                type="submit"
                size="sm"
                disabled={savingPrefs}
                className="w-full h-8 text-xs bg-blue-600 hover:bg-blue-700 text-white"
              >
                {savingPrefs ? 'Encrypting & Saving...' : 'Save Preferences'}
              </Button>
            </form>
          </Card>

          {/* Dispatched Notification Delivery Log */}
          <Card className="lg:col-span-2 rounded-xl border border-slate-200 bg-white p-5 shadow-xs space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-slate-100">
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-900">
                  Dispatched Security Notifications
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Delivery log across Email and Mobile Push channels
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {browserPushPermission !== 'unsupported' && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={handleEnableBrowserPush}
                    className="h-7 text-xs bg-white border-slate-200 text-slate-700 mr-1"
                  >
                    <Bell className="w-3 h-3 mr-1 text-blue-600" />
                    <span>
                      {browserPushPermission === 'granted'
                        ? 'Desktop Push Active'
                        : browserPushPermission === 'denied'
                        ? 'Browser Push Blocked'
                        : 'Enable Desktop Push'}
                    </span>
                  </Button>
                )}
                {alerts.length > 0 && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => handleSendAlertNotification(alerts[0])}
                    className="h-7 text-xs bg-white border-slate-200 text-blue-700 mr-1"
                  >
                    <Send className="w-3 h-3 mr-1" />
                    <span>Test Push</span>
                  </Button>
                )}
                {[
                  { id: 'ALL', label: 'All' },
                  { id: 'EMAIL', label: 'Email' },
                  { id: 'MOBILE_PUSH', label: 'Mobile Push' },
                ].map((c) => (
                  <Button
                    key={c.id}
                    type="button"
                    size="sm"
                    variant={channelFilter === c.id ? 'default' : 'outline'}
                    onClick={() => setChannelFilter(c.id)}
                    className={`h-7 text-xs ${
                      channelFilter === c.id ? 'bg-slate-900 text-white' : 'bg-white border-slate-200 text-slate-600'
                    }`}
                  >
                    {c.label}
                  </Button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="text-[11px] text-slate-500 border-b border-slate-200">
                    <TableHead>Alert</TableHead>
                    <TableHead>Recipient</TableHead>
                    <TableHead>Channel</TableHead>
                    <TableHead>Destination</TableHead>
                    <TableHead>Priority</TableHead>
                    <TableHead>Delivery</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {dispatches.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className="text-center py-8 text-xs text-slate-400">
                        No notifications recorded for this filter.
                      </TableCell>
                    </TableRow>
                  ) : (
                    dispatches.map((d) => (
                      <TableRow key={d.id} className="text-xs">
                        <TableCell className="font-mono font-semibold text-blue-600">
                          {d.alert_code}
                        </TableCell>
                        <TableCell className="text-slate-700">@{d.recipient_username}</TableCell>
                        <TableCell className="text-slate-700 font-medium">
                          {d.channel === 'MOBILE_PUSH' ? 'Mobile Push' : 'Email'}
                        </TableCell>
                        <TableCell className="font-mono text-[11px] text-slate-600">
                          {d.recipient_masked}
                        </TableCell>
                        <TableCell>
                          <span className={`inline-flex px-2 py-0.5 rounded text-[10px] font-semibold ${PRIORITY_STYLES[d.priority_tier]}`}>
                            {d.priority_tier}
                          </span>
                        </TableCell>
                        <TableCell className="text-emerald-700 font-medium text-[11px]">
                          {d.delivery_status}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          </Card>
        </div>
      )}

      {/* Alert Detail Dialog */}
      {selectedAlert && (
        <Dialog open={Boolean(selectedAlert)} onOpenChange={() => setSelectedAlert(null)}>
          <DialogContent className="max-w-lg bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900">
                {selectedAlert.alert_code} — {selectedAlert.title}
              </DialogTitle>
            </DialogHeader>

            <div className="space-y-3 py-1 text-xs">
              <div className="grid grid-cols-2 gap-2.5 p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px]">
                <div>
                  <span className="text-slate-400 font-sans block">Source → Destination</span>
                  <span className="text-slate-900 font-semibold">
                    {selectedAlert.source_ip} → {selectedAlert.destination_ip}
                    {selectedAlert.target_port ? `:${selectedAlert.target_port}` : ''}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Intended Target</span>
                  <span className="text-slate-900 font-semibold">{selectedAlert.intended_target}</span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Prioritization</span>
                  <span className="text-rose-700 font-semibold">
                    {selectedAlert.priority_label} ({selectedAlert.risk_score_100}/100)
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Linked Incident</span>
                  <span className="text-slate-800">
                    {selectedAlert.incident_code || 'N/A'} ({selectedAlert.incident_status || 'N/A'})
                  </span>
                </div>
              </div>

              <div>
                <span className="font-semibold text-slate-800 block mb-1">Why Alert Was Generated</span>
                <p className="text-slate-600 leading-relaxed">{selectedAlert.reason_generated}</p>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-700">
                {selectedAlert.risk_source_note}
              </div>
            </div>

            <DialogFooter className="flex flex-wrap gap-2">
              {onNavigate && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setSelectedAlert(null);
                    onNavigate('prediction');
                  }}
                >
                  View in Intrusion Prediction
                </Button>
              )}
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => handleSendAlertNotification(selectedAlert)}
              >
                <Send className="w-3.5 h-3.5 mr-1 text-blue-600" />
                Send Push Notification
              </Button>
              <Button type="button" size="sm" onClick={() => setSelectedAlert(null)}>
                Close
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {/* Incident Management Dialog (4 Stages: Open, In Progress, Completed, Add Notes) */}
      {selectedIncident && canManageIncidents && (
        <Dialog open={Boolean(selectedIncident)} onOpenChange={() => setSelectedIncident(null)}>
          <DialogContent className="max-w-xl bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900">
                {selectedIncident.incident_code} — {selectedIncident.title}
              </DialogTitle>
            </DialogHeader>

            <div className="space-y-4 py-1 text-xs max-h-[75vh] overflow-y-auto pr-1">
              {/* Incident Context */}
              <div className="grid grid-cols-2 gap-2.5 p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px]">
                <div>
                  <span className="text-slate-400 font-sans block">Source IP → Destination IP</span>
                  <span className="text-slate-900 font-semibold">
                    {selectedIncident.source_ip} → {selectedIncident.destination_ip}
                    {selectedIncident.target_port ? `:${selectedIncident.target_port}` : ''}
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Intended Target (Meant For)</span>
                  <span className="text-slate-900 font-semibold">{selectedIncident.intended_target}</span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Priority & Risk Score</span>
                  <span className="text-rose-700 font-semibold">
                    {selectedIncident.priority_tier} ({selectedIncident.risk_score_100}/100)
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 font-sans block">Assigned Handler</span>
                  <span className="text-slate-800">{selectedIncident.assigned_to_name || 'Unassigned'}</span>
                </div>
              </div>

              <div>
                <span className="font-semibold text-slate-800 block mb-1">
                  Why This Alert / Incident Was Generated
                </span>
                <p className="text-slate-600 leading-relaxed">{selectedIncident.reason_generated}</p>
              </div>

              {/* Lifecycle Stages 1-3: Open, In Progress, Completed */}
              <div className="space-y-1.5">
                <span className="font-semibold text-slate-800 block">Incident Status</span>
                <div className="grid grid-cols-3 gap-2">
                  {[
                    { id: 'OPEN', label: '1. Open', desc: 'Created, pending action' },
                    { id: 'IN_PROGRESS', label: '2. In Progress', desc: 'Active investigation' },
                    { id: 'COMPLETED', label: '3. Completed', desc: 'Solution found & resolved' },
                  ].map((stage) => {
                    const active = selectedIncident.status === stage.id;
                    return (
                      <button
                        key={stage.id}
                        type="button"
                        disabled={updatingStatus}
                        onClick={() => handleUpdateIncidentStatus(selectedIncident.id, stage.id)}
                        className={`p-2.5 rounded-lg border text-left transition cursor-pointer ${
                          active
                            ? 'border-blue-600 bg-blue-50/70 text-blue-900'
                            : 'border-slate-200 bg-white hover:bg-slate-50 text-slate-700'
                        }`}
                      >
                        <span className="font-semibold block text-xs">{stage.label}</span>
                        <span className="text-[10px] text-slate-500 block mt-0.5">{stage.desc}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Stage 4: Add Investigation Notes */}
              <div className="space-y-2 pt-2 border-t border-slate-100">
                <span className="font-semibold text-slate-800 flex items-center gap-1.5">
                  <ClipboardList className="w-3.5 h-3.5 text-slate-500" />
                  <span>4. Investigation Notes ({selectedIncident.notes?.length || 0})</span>
                </span>

                <form onSubmit={handleAddIncidentNote} className="space-y-2">
                  <textarea
                    rows={2}
                    required
                    value={newNoteText}
                    onChange={(e) => setNewNoteText(e.target.value)}
                    placeholder="Record investigation findings, affected endpoints, or containment steps..."
                    className="w-full text-xs p-2.5 rounded-lg border border-slate-200 bg-white focus:outline-none focus:ring-1 focus:ring-blue-600 text-slate-800"
                  />
                  <div className="flex justify-end">
                    <Button
                      type="submit"
                      size="sm"
                      disabled={savingNote || !newNoteText.trim()}
                      className="h-7 text-xs bg-slate-900 text-white"
                    >
                      {savingNote ? 'Adding Note...' : 'Add Note'}
                    </Button>
                  </div>
                </form>

                {selectedIncident.notes?.length > 0 && (
                  <div className="space-y-2 max-h-40 overflow-y-auto pt-1">
                    {selectedIncident.notes.map((n) => (
                      <div key={n.id} className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-xs">
                        <div className="flex justify-between text-[10px] text-slate-500 mb-1">
                          <span className="font-semibold text-slate-700">
                            {n.author_name} (@{n.author_username})
                          </span>
                          <span>{new Date(n.created_at).toLocaleString()}</span>
                        </div>
                        <p className="text-slate-700">{n.note_text}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <DialogFooter>
              <Button type="button" size="sm" variant="outline" onClick={() => setSelectedIncident(null)}>
                Close
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {/* Create New Alert Modal */}
      {showCreateModal && (
        <Dialog open={showCreateModal} onOpenChange={setShowCreateModal}>
          <DialogContent className="max-w-lg bg-white border border-slate-200">
            <DialogHeader>
              <DialogTitle className="text-base font-semibold text-slate-900">
                Create Prioritized Threat Alert
              </DialogTitle>
            </DialogHeader>

            <form onSubmit={handleCreateAlert} className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label className="text-xs font-medium text-slate-700">Alert Title *</Label>
                  <Input
                    required
                    value={newAlert.title}
                    onChange={(e) => setNewAlert({ ...newAlert, title: e.target.value })}
                    placeholder="e.g. Outbound Data Exfiltration Spike"
                    className="h-8 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs font-medium text-slate-700">Attack Category *</Label>
                  <Select
                    value={newAlert.attack_category}
                    onValueChange={(val) => setNewAlert({ ...newAlert, attack_category: val })}
                  >
                    <SelectTrigger className="h-8 text-xs bg-white border-slate-200">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="DDoS">DDoS</SelectItem>
                      <SelectItem value="DoS">DoS</SelectItem>
                      <SelectItem value="Brute Force">Brute Force</SelectItem>
                      <SelectItem value="PortScan">PortScan</SelectItem>
                      <SelectItem value="Web Attack">Web Attack</SelectItem>
                      <SelectItem value="Botnet">Botnet</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2.5">
                <div className="space-y-1">
                  <Label className="text-xs font-medium text-slate-700">Source IP *</Label>
                  <Input
                    required
                    value={newAlert.source_ip}
                    onChange={(e) => setNewAlert({ ...newAlert, source_ip: e.target.value })}
                    placeholder="198.51.100.88"
                    className="h-8 text-xs font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs font-medium text-slate-700">Destination IP *</Label>
                  <Input
                    required
                    value={newAlert.destination_ip}
                    onChange={(e) => setNewAlert({ ...newAlert, destination_ip: e.target.value })}
                    className="h-8 text-xs font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs font-medium text-slate-700">Risk Score (0–100) *</Label>
                  <Input
                    type="number"
                    min="0"
                    max="100"
                    step="0.1"
                    required
                    value={newAlert.risk_score_100}
                    onChange={(e) => setNewAlert({ ...newAlert, risk_score_100: e.target.value })}
                    className="h-8 text-xs font-mono"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <Label className="text-xs font-medium text-slate-700">Intended Target Asset *</Label>
                <Input
                  required
                  value={newAlert.intended_target}
                  onChange={(e) => setNewAlert({ ...newAlert, intended_target: e.target.value })}
                  placeholder="e.g. 10.0.0.5 (Core PostgreSQL Cluster)"
                  className="h-8 text-xs"
                />
              </div>

              <div className="space-y-1">
                <Label className="text-xs font-medium text-slate-700">Reason Generated *</Label>
                <textarea
                  rows={2}
                  required
                  value={newAlert.reason_generated}
                  onChange={(e) => setNewAlert({ ...newAlert, reason_generated: e.target.value })}
                  placeholder="Explain the threat prediction trigger and observed indicators..."
                  className="w-full text-xs p-2 rounded-lg border border-slate-200 bg-white text-slate-800"
                />
              </div>

              <DialogFooter className="flex gap-2 pt-2">
                <Button type="button" variant="outline" size="sm" onClick={() => setShowCreateModal(false)}>
                  Cancel
                </Button>
                <Button type="submit" size="sm" disabled={creatingAlert} className="bg-blue-600 text-white">
                  {creatingAlert ? 'Creating & Notifying...' : 'Create Alert & Notify'}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
