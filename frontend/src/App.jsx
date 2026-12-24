import { useEffect, useState, useCallback, useRef } from "react";
import { createPortal } from "react-dom";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bell,
  Boxes,
  CheckCircle,
  ChevronLeft,
  ChevronRight,
  Clock3,
  CircleUserRound,
  Database,
  Filter,
  Flag,
  Gauge,
  Globe,
  LogOut,
  Network,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  TrendingUp,
  Users,
  XCircle,
  Zap,
} from "lucide-react";

const API = "/api";
const CHART_COLORS = ["#35c7a2", "#8d78f6", "#f0ac55", "#46a6ff", "#ef6c89", "#8b9bb4"];
const FLOW_NUMERIC_INPUTS = [
  { key: "dst_port", label: "Destination port", step: "1" },
  { key: "flow_duration", label: "Flow duration (us)", step: "1" },
  { key: "tot_fwd_pkts", label: "Forward packets", step: "1" },
  { key: "tot_bwd_pkts", label: "Backward packets", step: "1" },
  { key: "tot_len_fwd_pkts", label: "Forward bytes", step: "1" },
  { key: "tot_len_bwd_pkts", label: "Backward bytes", step: "1" },
  { key: "flow_byts_s", label: "Flow bytes/sec", step: "any" },
  { key: "flow_pkts_s", label: "Flow packets/sec", step: "any" },
];

async function request(path, options = {}) {
  const response = await fetch(`${API}${path}`, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...options.headers },
    ...options,
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `Request failed (${response.status})`);
  return body;
}

/* ─────────────── Utility helpers ─────────────── */
function formatNumber(value) { return Number(value || 0).toLocaleString(); }
function formatBytes(value) {
  const b = Number(value || 0);
  if (b < 1000) return `${formatNumber(b)} B`;
  if (b < 1_000_000) return `${(b / 1000).toFixed(1)} KB`;
  if (b < 1_000_000_000) return `${(b / 1_000_000).toFixed(1)} MB`;
  return `${(b / 1_000_000_000).toFixed(1)} GB`;
}
function fmt(v, unit = "") {
  const n = Number(v || 0);
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M${unit}`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K${unit}`;
  return `${n}${unit}`;
}

function useDatasetSummary(label = "", refreshKey = 0, enabled = true) {
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [fullLoading, setFullLoading] = useState(false);
  const [error, setError] = useState("");
  const [fullError, setFullError] = useState("");

  useEffect(() => {
    if (!enabled) return undefined;
    let active = true;
    let previewLoaded = false;
    const filters = new URLSearchParams();
    if (label) filters.set("label", label);
    const query = filters.toString();

    setLoading(true);
    setFullLoading(false);
    setError("");
    setFullError("");

    request(`/monitoring/summary?sampled=true${query ? `&${query}` : ""}`)
      .then(preview => {
        if (!active) return null;
        previewLoaded = true;
        setSummary(preview);
        setLoading(false);
        setFullLoading(true);
        return request(`/monitoring/summary${query ? `?${query}` : ""}`);
      })
      .then(fullSummary => {
        if (active && fullSummary) setSummary(fullSummary);
      })
      .catch(reason => {
        if (!active) return;
        if (previewLoaded) setFullError(reason.message);
        else setError(reason.message);
      })
      .finally(() => {
        if (active) {
          setLoading(false);
          setFullLoading(false);
        }
      });

    return () => { active = false; };
  }, [label, refreshKey, enabled]);

  return { summary, loading, fullLoading, error, fullError };
}

/* ─────────────── Login ─────────────── */
function Login({ onLogin }) {
  const [isRegistering, setIsRegistering] = useState(false);
  const [name, setName] = useState("");
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [role, setRole] = useState("security_analyst");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault(); setError("");
    if (isRegistering && password !== confirmPassword) { setError("Passwords do not match."); return; }
    setBusy(true);
    try {
      await request(isRegistering ? "/auth/register" : "/auth/login", {
        method: "POST",
        body: JSON.stringify(isRegistering
          ? { name, email: identifier, password, confirm_password: confirmPassword, role }
          : { identifier, password }),
      });
      await onLogin();
    } catch (r) { setError(r.message); }
    finally { setBusy(false); }
  }

  return (
    <main className="login-shell">
      <div className="login-bg-glow" />
      <section className="login-card">
        <div className="brand-mark"><Shield size={22} /></div>
        <p className="eyebrow">NETSHIELD AI</p>
        <h1>{isRegistering ? "Create your account" : "Welcome back"}</h1>
        <p className="muted">{isRegistering ? "Register to access your network monitoring workspace." : "Sign in to your network monitoring workspace."}</p>
        <form onSubmit={submit} className="login-form">
          {isRegistering && <><label htmlFor="name">Full name</label>
            <input id="name" autoComplete="name" maxLength={100} value={name} onChange={e => setName(e.target.value)} required /></>}
          <label htmlFor="identifier">{isRegistering ? "Email address" : "Email or username"}</label>
          <input id="identifier" type={isRegistering ? "email" : "text"} autoComplete="username"
            value={identifier} onChange={e => setIdentifier(e.target.value)} required />
          <label htmlFor="password">Password</label>
          <input id="password" type="password" autoComplete={isRegistering ? "new-password" : "current-password"}
            minLength={isRegistering ? 8 : undefined} maxLength={isRegistering ? 72 : undefined}
            value={password} onChange={e => setPassword(e.target.value)} required />
          {isRegistering && <><label htmlFor="confirm-password">Confirm password</label>
            <input id="confirm-password" type="password" autoComplete="new-password"
              minLength={8} maxLength={72} value={confirmPassword}
              onChange={e => setConfirmPassword(e.target.value)} required />
            <label htmlFor="role">Job role</label>
            <select id="role" value={role} onChange={e => setRole(e.target.value)} required>
              <option value="security_analyst">Security Analyst</option>
              <option value="team_lead">Team Lead / Supervisor</option>
            </select></>}
          {error && <p className="form-error" role="alert">{error}</p>}
          <button className="primary-button" disabled={busy}>
            {busy ? (isRegistering ? "Creating account…" : "Signing in…") : (isRegistering ? "Create account" : "Sign in")}
          </button>
        </form>
        {isRegistering && <p className="login-footnote">Select one job role. Administrator access can only be assigned by an administrator.</p>}
        <p className="auth-switch">
          {isRegistering ? "Already have an account?" : "Need an account?"}{" "}
          <button type="button" className="auth-switch-button" onClick={() => { setIsRegistering(!isRegistering); setError(""); }}>
            {isRegistering ? "Sign in" : "Sign up"}
          </button>
        </p>
      </section>
    </main>
  );
}

/* ─────────────── Stat Card ─────────────── */
function Stat({ icon: Icon, label, value, tone = "", sub = "" }) {
  return (
    <article className="stat-card">
      <div className={`stat-icon ${tone}`}><Icon size={20} /></div>
      <div>
        <p>{label}</p>
        <strong>{value}</strong>
        {sub && <small className="stat-sub">{sub}</small>}
      </div>
    </article>
  );
}

/* ─────────────── Charts ─────────────── */
function LabelChart({ labels, selected, onSelect, loading, error }) {
  const total = labels.reduce((s, i) => s + i.count, 0);
  const circumference = 2 * Math.PI * 48;
  let offset = 0;
  if (loading) return (
    <div className="analytics-donut-layout chart-loading" role="status">
      <div className="analytics-donut">
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle cx="60" cy="60" r="48" className="donut-track" />
          <circle cx="60" cy="60" r="48" className="chart-skeleton-ring"
            strokeDasharray={`${circumference * 0.28} ${circumference * 0.72}`}
            transform="rotate(-90 60 60)" />
          <text x="60" y="64" className="donut-total">...</text>
        </svg>
      </div>
      <div className="analytics-legend">{[0,1,2,3].map(i => <span className="chart-skeleton-row" key={i} />)}</div>
    </div>
  );
  if (error) return <p className="chart-empty">Label data unavailable.</p>;
  return (
    <div className="analytics-donut-layout">
      <div className="analytics-donut">
        <svg viewBox="0 0 120 120" role="img" aria-label="Flow label distribution">
          <circle cx="60" cy="60" r="48" className="donut-track" />
          {labels.map((item, i) => {
            const length = total ? (item.count / total) * circumference : 0;
            const seg = (
              <circle key={item.name} cx="60" cy="60" r="48" fill="none"
                stroke={CHART_COLORS[i % CHART_COLORS.length]} strokeWidth="14"
                strokeDasharray={`${length} ${circumference - length}`}
                strokeDashoffset={-offset} transform="rotate(-90 60 60)">
                <title>{item.name}: {formatNumber(item.count)} flows</title>
              </circle>
            );
            offset += length; return seg;
          })}
          <text x="60" y="57" className="donut-total">{formatNumber(total)}</text>
          <text x="60" y="74" className="donut-caption">flows</text>
        </svg>
      </div>
      <div className="analytics-legend">
        {labels.map((item, i) => (
          <button type="button" key={item.name}
            className={selected === item.name ? "legend-item selected" : "legend-item"}
            onClick={() => onSelect(selected === item.name ? "" : item.name)}>
            <i style={{ background: CHART_COLORS[i % CHART_COLORS.length] }} />
            <span>{item.name}</span><b>{formatNumber(item.count)}</b>
          </button>
        ))}
        {!labels.length && <span className="chart-empty">No flows match the current selection.</span>}
      </div>
    </div>
  );
}

function TrendChart({ points, loading, error }) {
  if (loading) {
    const heights = [52, 94, 68, 128, 83, 148, 105, 62, 120, 76, 138, 91];
    return (
      <div className="trend-chart-loading" role="status">
        <svg className="analytics-trend" viewBox="0 0 760 235" aria-hidden="true">
          {[18,73,128,184].map(y => <line key={y} x1="0" x2="760" y1={y} y2={y} className="chart-gridline" />)}
          {heights.map((h, i) => <rect key={i} x={i * 62 + 12} y={184 - h} width="24" height={h} rx="3" className="chart-skeleton-bar" />)}
        </svg>
      </div>
    );
  }
  if (error) return <p className="chart-empty">Traffic data unavailable.</p>;
  if (!points.length) return <p className="chart-empty">No timestamped flows available.</p>;
  const W = 760, H = 235, top = 18, baseline = 184;
  const max = Math.max(1, ...points.map(p => p.flows));
  const step = W / points.length;
  const barWidth = Math.max(4, Math.min(21, step * 0.56));
  const labelStep = Math.max(1, Math.ceil(points.length / 6));
  return (
    <svg className="analytics-trend" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Hourly flow counts">
      {[0,1,2,3].map(l => { const y = top + ((baseline - top) / 3) * l; return <line key={l} x1="0" x2={W} y1={y} y2={y} className="chart-gridline" />; })}
      {points.map((pt, i) => {
        const x = step * i + (step - barWidth) / 2;
        const bH = (pt.benign / max) * (baseline - top);
        const tH = (pt.threats / max) * (baseline - top);
        return (
          <g key={`${pt.time}-${i}`}>
            <rect x={x} y={baseline - bH} width={barWidth} height={bH} rx="3" fill="#35c7a2"><title>{pt.time}: {formatNumber(pt.benign)} benign</title></rect>
            <rect x={x} y={baseline - bH - tH} width={barWidth} height={tH} rx="3" fill="#8d78f6"><title>{pt.time}: {formatNumber(pt.threats)} non-benign</title></rect>
            {i % labelStep === 0 && <text x={x + barWidth / 2} y="216" textAnchor="middle" className="chart-axis-label">{pt.time}</text>}
          </g>
        );
      })}
    </svg>
  );
}

function DirectionBar({ incoming, outgoing }) {
  const total = incoming + outgoing || 1;
  const inPct = Math.round((incoming / total) * 100);
  const outPct = 100 - inPct;
  return (
    <div className="direction-bar-wrap">
      <div className="direction-bar">
        <div className="dir-in" style={{ width: `${inPct}%` }} title={`Incoming: ${formatBytes(incoming)}`} />
        <div className="dir-out" style={{ width: `${outPct}%` }} title={`Outgoing: ${formatBytes(outgoing)}`} />
      </div>
      <div className="direction-labels">
        <span><i className="dir-dot in" /> Incoming {inPct}%</span>
        <span><i className="dir-dot out" /> Outgoing {outPct}%</span>
      </div>
    </div>
  );
}

/* ─────────────── Risk Badge ─────────────── */
function RiskBadge({ risk }) {
  const map = { dangerous: "risk-dangerous", moderate: "risk-moderate", mistake: "risk-mistake", benign: "risk-benign" };
  const labels = { dangerous: "🔴 Dangerous", moderate: "🟡 Moderate", mistake: "🟢 Low Risk", benign: "✅ Benign" };
  return <span className={`risk-badge ${map[risk] || "risk-moderate"}`}>{labels[risk] || risk}</span>;
}

/* ─────────────── Filter Bar ─────────────── */
function FilterBar({ filters, onChange, onApply, fields }) {
  return (
    <div className="filter-bar">
      <Filter size={15} className="filter-icon" />
      {fields.map(f => (
        <input key={f.key} className="filter-input" placeholder={f.label}
          value={filters[f.key] || ""} onChange={e => onChange(f.key, e.target.value)} />
      ))}
      <button className="filter-apply-btn" onClick={onApply}><Search size={14} /> Apply</button>
    </div>
  );
}

/* ─────────────── Sub-section 1: Network Behavior Analysis ─────────────── */
function NetworkBehavior({ isLead }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ label: "", q: "", protocol: "", port: "" });
  const [applied, setApplied] = useState({});

  const load = useCallback((pg = 1, f = applied) => {
    setLoading(true);
    const p = new URLSearchParams({ page: pg, ...f });
    request(`/monitoring/behavior?${p}`)
      .then(d => { setData(d); setError(""); })
      .catch(e => setError(e.message))
      .finally(() => setLoading(false));
  }, [applied]);

  useEffect(() => { load(1, {}); }, []);

  function applyFilters() { setApplied({ ...filters }); setPage(1); load(1, { ...filters }); }
  function goPage(p) { setPage(p); load(p, applied); }

  const PROTO_MAP = { 0: "HOPOPT", 6: "TCP", 17: "UDP", 1: "ICMP", 2: "IGMP" };

  return (
    <div className="subsection">
      <div className="subsection-header">
        <div>
          <p className="eyebrow">SUB-SECTION 1</p>
          <h2><Network size={18} /> Network Behavior Analysis</h2>
          <p className="muted">Technical tabular view of all captured network flows from CIC-IDS 2018 dataset.</p>
        </div>
        {data && <span className="count-chip">{formatNumber(data.total)} flows</span>}
      </div>

      <FilterBar
        filters={filters}
        onChange={(k, v) => setFilters(f => ({ ...f, [k]: v }))}
        onApply={applyFilters}
        fields={[
          { key: "label", label: "Filter by Label…" },
          { key: "protocol", label: "Protocol (TCP/UDP)…" },
          { key: "port", label: "Dst Port…" },
          { key: "q", label: "Search any field…" },
        ]}
      />

      {error && <p className="section-error">{error}</p>}
      {loading && <div className="section-loading"><RefreshCw size={18} className="spin" /> Loading flows…</div>}
      {data && !loading && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Dst Port</th>
                  <th>Protocol</th>
                  <th>Flow Duration (μs)</th>
                  <th>Tot Fwd Pkts</th>
                  <th>Tot Bwd Pkts</th>
                  <th>Flow Byts/s</th>
                  <th>Flow Pkts/s</th>
                  <th>Label</th>
                </tr>
              </thead>
              <tbody>
                {data.rows.map((row, i) => (
                  <tr key={i} className={row.label !== "BENIGN" && row.label !== "Benign" ? "row-threat" : ""}>
                    <td className="mono">{row.Timestamp || row.timestamp || "—"}</td>
                    <td><span className="port-chip">{row["Dst Port"] || row.dst_port || "—"}</span></td>
                    <td><span className="proto-chip">{row.protocol_name || PROTO_MAP[Number(row.Protocol)] || row.Protocol || "—"}</span></td>
                    <td className="mono">{row["Flow Duration"] || "—"}</td>
                    <td className="mono">{row["Tot Fwd Pkts"] || "—"}</td>
                    <td className="mono">{row["Tot Bwd Pkts"] || "—"}</td>
                    <td className="mono">{Number(row["Flow Byts/s"] || 0).toFixed(2)}</td>
                    <td className="mono">{Number(row["Flow Pkts/s"] || 0).toFixed(2)}</td>
                    <td><RiskBadge risk={row.Label === "BENIGN" || row.Label === "Benign" ? "benign" : "dangerous"} /></td>
                  </tr>
                ))}
                {!data.rows.length && <tr><td colSpan={9} className="empty-state">No flows match your filters.</td></tr>}
              </tbody>
            </table>
          </div>
          <div className="pagination">
            <button onClick={() => goPage(page - 1)} disabled={page <= 1}><ChevronLeft size={15} /></button>
            <span>Page {data.page} of {data.pages}</span>
            <button onClick={() => goPage(page + 1)} disabled={page >= data.pages}><ChevronRight size={15} /></button>
          </div>
        </>
      )}
    </div>
  );
}

/* ─────────────── Sub-section 2: Suspicious Activity Detection ─────────────── */
function SuspiciousActivity({ user, isLead, canReport }) {
  const [activity, setActivity] = useState(null);
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [repLoading, setRepLoading] = useState(true);
  const [error, setError] = useState("");
  const [reportError, setReportError] = useState("");
  const [reporting, setReporting] = useState(null);
  const [reason, setReason] = useState("");
  const [toast, setToast] = useState("");
  const [actionLoading, setActionLoading] = useState(null);
  const [leadNotes, setLeadNotes] = useState({});
  const [filters, setFilters] = useState({ q: "", label: "", risk: "", protocol: "", port: "" });

  function showToast(msg) { setToast(msg); setTimeout(() => setToast(""), 3000); }

  const loadActivity = useCallback((values = {}) => {
    const params = new URLSearchParams(Object.fromEntries(Object.entries(values).filter(([, value]) => value)));
    setLoading(true);
    request(`/monitoring/suspicious-activity${params.toString() ? `?${params}` : ""}`)
      .then(d => { setActivity(d); setError(""); })
      .catch(e => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  const loadReports = useCallback(() => {
    setRepLoading(true);
    setReportError("");
    request("/monitoring/reports")
      .then(r => setReports(r))
      .catch(e => { setReports([]); setReportError(e.message); })
      .finally(() => setRepLoading(false));
  }, []);

  useEffect(() => {
    loadActivity();
    loadReports();
  }, [loadActivity, loadReports]);

  function applyFilters() { loadActivity(filters); }

  async function submitReport(row) {
    try {
      await request("/monitoring/reports", {
        method: "POST",
        body: JSON.stringify({ flow_id: row.id, flow_snapshot: row, reason }),
      });
      showToast("✅ Reported to Team Lead successfully!");
      setReporting(null); setReason("");
      loadReports();
    } catch (e) { showToast("❌ Failed: " + e.message); }
  }

  async function handleAction(reportId, action, note = "") {
    setActionLoading(reportId);
    try {
      await request(`/monitoring/reports/${reportId}/action`, {
        method: "POST",
        body: JSON.stringify({ action, note }),
      });
      showToast(action === "take_action" ? "✅ Action taken on report." : "🗑️ Report dismissed.");
      loadReports();
    } catch (e) { showToast("❌ " + e.message); }
    finally { setActionLoading(null); }
  }

  return (
    <div className="subsection">
      {toast && <div className="toast-success">{toast}</div>}
      <div className="subsection-header">
        <div>
          <p className="eyebrow">SUB-SECTION 2</p>
          <h2><ShieldAlert size={18} /> Suspicious Activity Detection</h2>
          <p className="muted">
            New/unknown IPs, unauthorized access attempts, and traffic above security clearance thresholds.
            {canReport && " Security Analysts can report flows to their Team Lead."}
            {isLead && " Team Leads can Take Action or Dismiss each alert."}
          </p>
        </div>
        {activity && <span className="count-chip risk-count-dangerous">{formatNumber(activity.total)} suspicious flows</span>}
      </div>

      <FilterBar
        filters={filters}
        onChange={(key, value) => setFilters(current => ({ ...current, [key]: value }))}
        onApply={applyFilters}
        fields={[
          { key: "q", label: "Search activity…" },
          { key: "label", label: "Attack label…" },
          { key: "risk", label: "Risk (dangerous/moderate)…" },
          { key: "protocol", label: "Protocol…" },
          { key: "port", label: "Destination port…" },
        ]}
      />

      {/* Reporting modal */}
      {reporting && (
        <div className="modal-overlay">
          <div className="modal-card">
            <h3><Flag size={16} /> Report Suspicious Activity</h3>
            <p className="muted">Flow: Port <b>{reporting.dst_port}</b> · {reporting.protocol} · <b>{reporting.label}</b></p>
            <label>Reason / Notes for Team Lead</label>
            <textarea className="modal-textarea" value={reason} onChange={e => setReason(e.target.value)}
              placeholder="Describe why this activity is suspicious…" rows={3} />
            <div className="modal-actions">
              <button className="btn-danger" onClick={() => submitReport(reporting)}><Flag size={14} /> Submit Report</button>
              <button className="btn-ghost" onClick={() => { setReporting(null); setReason(""); }}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {error && <p className="section-error">{error}</p>}
      {loading && <div className="section-loading"><RefreshCw size={18} className="spin" /> Scanning for suspicious activity…</div>}

      {activity && !loading && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Src IP (demo)</th>
                <th>Dst IP (demo)</th>
                <th>Dst Port</th>
                <th>Protocol</th>
                <th>Label / Attack Type</th>
                <th>Risk Level</th>
                <th>Bytes</th>
                <th>Reason Flagged</th>
                {canReport && <th>Action</th>}
              </tr>
            </thead>
            <tbody>
              {activity.rows.slice(0, 100).map((row, i) => (
                <tr key={i} className={`row-${row.risk}`}>
                  <td className="mono">{row.timestamp || "—"}</td>
                  <td className="mono ip-cell">{row.src_ip}</td>
                  <td className="mono ip-cell">{row.dst_ip}</td>
                  <td><span className="port-chip">{row.dst_port}</span></td>
                  <td><span className="proto-chip">{row.protocol}</span></td>
                  <td className="strong-cell">{row.label}</td>
                  <td><RiskBadge risk={row.risk} /></td>
                  <td className="mono">{formatBytes(row.bytes)}</td>
                  <td className="reason-cell">{row.reason}</td>
                  {canReport && (
                    <td>
                      <button className="btn-report" onClick={() => setReporting(row)} title="Report to Team Lead">
                        <Flag size={13} /> Report
                      </button>
                    </td>
                  )}
                </tr>
              ))}
              {!activity.rows.length && <tr><td colSpan={canReport ? 10 : 9} className="empty-state">No suspicious activity matches these filters.</td></tr>}
            </tbody>
          </table>
        </div>
      )}

      <div className="reports-panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">{isLead ? "TEAM LEAD REVIEW" : "REPORT TRACKING"}</p>
              <h3>{isLead ? "Analyst Reports" : "My Submitted Reports"}</h3>
            </div>
            <div className="dashboard-actions">
              {isLead && <span className="count-chip">{reports.filter(r => r.status === "pending").length} pending</span>}
              <button className="icon-button refresh-button" type="button" onClick={loadReports}
                aria-label="Refresh reports" title="Refresh reports"><RefreshCw size={16} /></button>
            </div>
          </div>
          {reportError && <p className="section-error" role="alert">Could not load reports: {reportError}</p>}
          {repLoading && <div className="section-loading"><RefreshCw size={16} className="spin" /> Loading reports…</div>}
          {!repLoading && !reportError && reports.length === 0 && (
            <p className="empty-state">{isLead ? "No analyst reports have been submitted yet." : "You have not submitted any reports yet."}</p>
          )}
          {!repLoading && reports.map(rep => (
            <div key={rep.id} className={`report-card status-${rep.status}`}>
              <div className="report-meta">
                {isLead && <span className="report-reporter"><CircleUserRound size={14} /> {rep.reporter}</span>}
                <span className="report-time">{rep.created_at?.split("T")[0]}</span>
                <span className={`pill ${rep.status === "pending" ? "pill-pending" : rep.status === "actioned" ? "success" : "failure"}`}>
                  {rep.status === "actioned" ? "Action taken" : rep.status}
                </span>
              </div>
              <div className="report-flow">
                <b>Label:</b> {rep.flow_snapshot?.label} &nbsp;|&nbsp;
                <b>Port:</b> {rep.flow_snapshot?.dst_port} &nbsp;|&nbsp;
                <b>Protocol:</b> {rep.flow_snapshot?.protocol}
              </div>
              {rep.reason && <p className="report-reason">"{rep.reason}"</p>}
              {rep.lead_note && <p className="report-note">Lead response: {rep.lead_note}</p>}
              {isLead && rep.status === "pending" && (
                <div className="report-actions">
                  <textarea className="modal-textarea" maxLength={500}
                    aria-label={`Response note for report ${rep.id}`}
                    placeholder="Add an update for the analyst (optional)…"
                    value={leadNotes[rep.id] || ""}
                    onChange={e => setLeadNotes(notes => ({ ...notes, [rep.id]: e.target.value }))} />
                  <button className="btn-action" disabled={actionLoading === rep.id}
                    onClick={() => handleAction(rep.id, "take_action", leadNotes[rep.id] || "")}>
                    <CheckCircle size={14} /> Take Action
                  </button>
                  <button className="btn-dismiss" disabled={actionLoading === rep.id}
                    onClick={() => handleAction(rep.id, "dismiss", leadNotes[rep.id] || "")}>
                    <XCircle size={14} /> Dismiss
                  </button>
                </div>
              )}
            </div>
          ))}
      </div>
    </div>
  );
}

/* ─────────────── Sub-section 3: Pattern Recognition ─────────────── */
function PatternRecognition() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [filters, setFilters] = useState({ q: "", protocol: "", port: "" });

  const loadPatterns = useCallback((values = {}) => {
    const params = new URLSearchParams(Object.fromEntries(Object.entries(values).filter(([, value]) => value)));
    setLoading(true);
    request(`/monitoring/patterns${params.toString() ? `?${params}` : ""}`)
      .then(d => { setData(d); setError(""); })
      .catch(e => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { loadPatterns(); }, [loadPatterns]);

  return (
    <div className="subsection">
      <div className="subsection-header">
        <div>
          <p className="eyebrow">SUB-SECTION 3</p>
          <h2><TrendingUp size={18} /> Pattern Recognition</h2>
          <p className="muted">Regular packet transfer baselines, commonly used ports, protocols, and traffic peak hours.</p>
        </div>
        {data && <span className="count-chip">{formatNumber(data.total_benign)} benign flows</span>}
      </div>
      <FilterBar
        filters={filters}
        onChange={(key, value) => setFilters(current => ({ ...current, [key]: value }))}
        onApply={() => loadPatterns(filters)}
        fields={[
          { key: "q", label: "Search baseline…" },
          { key: "protocol", label: "Protocol (TCP/UDP/ICMP)…" },
          { key: "port", label: "Destination port…" },
        ]}
      />
      {error && <p className="section-error">{error}</p>}
      {loading && <div className="section-loading"><RefreshCw size={18} className="spin" /> Analyzing patterns…</div>}
      {data && !loading && (
        <>
          <div className="pattern-grid">
            {/* Common Ports */}
            <div className="pattern-card">
              <h4><Globe size={15} /> Regularly Used Destination Ports</h4>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Port</th><th>Flow Count</th><th>Share</th></tr></thead>
                  <tbody>
                    {data.common_ports.map((p, i) => {
                      const pct = data.total_benign ? ((p.count / data.total_benign) * 100).toFixed(1) : 0;
                      return (
                        <tr key={i}>
                          <td><span className="port-chip">{p.port}</span></td>
                          <td className="mono">{formatNumber(p.count)}</td>
                          <td>
                            <div className="mini-bar-wrap">
                              <div className="mini-bar" style={{ width: `${pct}%` }} />
                              <span>{pct}%</span>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                    {!data.common_ports.length && <tr><td colSpan={3} className="empty-state">No ports match these filters.</td></tr>}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Common Protocols */}
            <div className="pattern-card">
              <h4><Network size={15} /> Common Protocols</h4>
              <div className="proto-dist">
                {data.common_protocols.map((p, i) => {
                  const pct = data.total_benign ? ((p.count / data.total_benign) * 100).toFixed(1) : 0;
                  return (
                    <div key={i} className="proto-row">
                      <span className="proto-chip">{p.protocol}</span>
                      <div className="mini-bar-wrap flex1">
                        <div className="mini-bar proto-bar" style={{ width: `${pct}%`, background: CHART_COLORS[i % CHART_COLORS.length] }} />
                        <span>{formatNumber(p.count)}</span>
                      </div>
                    </div>
                  );
                })}
                {!data.common_protocols.length && <p className="empty-state">No protocols match these filters.</p>}
              </div>
              <h4 style={{ marginTop: 20 }}><Activity size={15} /> Peak Traffic Hours</h4>
              <div className="peak-hours">
                {data.peak_hours.map((h, i) => {
                  const max = Math.max(...data.peak_hours.map(x => x.count), 1);
                  const pct = (h.count / max) * 100;
                  return (
                    <div key={i} className="peak-col">
                      <div className="peak-bar-wrap"><div className="peak-bar" style={{ height: `${pct}%` }} /></div>
                      <span className="peak-label">{h.hour}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Regular Packet Transfers Table */}
          <div style={{ marginTop: 16 }}>
            <h4 style={{ color: "#c8d6ea", marginBottom: 10 }}><Zap size={15} /> Regular Packet Transfer Records (Benign Baseline)</h4>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Dst Port</th>
                    <th>Protocol</th>
                    <th>Fwd Pkts</th>
                    <th>Bwd Pkts</th>
                    <th>Bytes</th>
                    <th>Flow Duration (μs)</th>
                  </tr>
                </thead>
                <tbody>
                  {data.regular_flows.map((r, i) => (
                    <tr key={i}>
                      <td className="mono">{r.timestamp || "—"}</td>
                      <td><span className="port-chip">{r.dst_port}</span></td>
                      <td><span className="proto-chip">{r.protocol}</span></td>
                      <td className="mono">{r.tot_fwd_pkts}</td>
                      <td className="mono">{r.tot_bwd_pkts}</td>
                      <td className="mono">{formatBytes(r.bytes)}</td>
                      <td className="mono">{r.flow_duration}</td>
                    </tr>
                  ))}
                  {!data.regular_flows.length && <tr><td colSpan={7} className="empty-state">No baseline flows match these filters.</td></tr>}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

/* ─────────────── Sub-section 4: Anomaly Classification ─────────────── */
function AnomalyClassification({ canReport }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState("all");
  const [reporting, setReporting] = useState(null);
  const [reportReason, setReportReason] = useState("");
  const [reportBusy, setReportBusy] = useState(false);
  const [reportMessage, setReportMessage] = useState("");

  async function submitAnomalyReport() {
    if (!reporting) return;
    setReportBusy(true);
    setReportMessage("");
    try {
      await request("/monitoring/reports", {
        method: "POST",
        body: JSON.stringify({
          flow_id: reporting.id,
          flow_snapshot: reporting,
          reason: reportReason,
        }),
      });
      setReporting(null);
      setReportReason("");
      setReportMessage("Anomaly report sent to the Team Lead. Track its status in Suspicious Activity.");
    } catch (e) {
      setReportMessage(`Could not submit report: ${e.message}`);
    } finally {
      setReportBusy(false);
    }
  }

  useEffect(() => {
    request("/monitoring/anomaly-classification")
      .then(d => { setData(d); setError(""); })
      .catch(e => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  const tabs = [
    {
      key: "all",
      label: "All Anomalies",
      count: data ? data.counts.dangerous + data.counts.moderate + data.counts.mistake : undefined,
    },
    { key: "dangerous", label: "🔴 Dangerous", count: data?.counts?.dangerous },
    { key: "moderate", label: "🟡 Moderate", count: data?.counts?.moderate },
    { key: "mistake", label: "🟢 Low Risk", count: data?.counts?.mistake },
  ];
  const visibleAnomalies = data
    ? activeTab === "all"
      ? [...data.dangerous, ...data.moderate, ...data.mistake]
      : data[activeTab] || []
    : [];

  return (
    <div className="subsection">
      {reportMessage && <p className="toast-success" role="status">{reportMessage}</p>}
      {reporting && (
        <div className="modal-overlay">
          <div className="modal-card">
            <h3><Flag size={16} /> Report Anomaly to Team Lead</h3>
            <p className="muted">Label: <b>{reporting.label}</b> · Port <b>{reporting.dst_port}</b> · {reporting.protocol}</p>
            <label htmlFor="anomaly-report-reason">What needs investigation?</label>
            <textarea id="anomaly-report-reason" className="modal-textarea" maxLength={500}
              value={reportReason} onChange={e => setReportReason(e.target.value)}
              placeholder="Describe why this anomaly needs review…" rows={3} />
            <div className="modal-actions">
              <button className="btn-danger" disabled={reportBusy}
                onClick={submitAnomalyReport}><Flag size={14} /> {reportBusy ? "Sending…" : "Send Report"}</button>
              <button className="btn-ghost" disabled={reportBusy}
                onClick={() => { setReporting(null); setReportReason(""); }}>Cancel</button>
            </div>
          </div>
        </div>
      )}
      <div className="subsection-header">
        <div>
          <p className="eyebrow">SUB-SECTION 4</p>
          <h2><ShieldX size={18} /> Anomaly Classification</h2>
          <p className="muted">Each detected anomaly is classified by risk — Dangerous, Moderate, or possible Mistake (false positive).</p>
        </div>
      </div>
      {error && <p className="section-error">{error}</p>}
      {loading && <div className="section-loading"><RefreshCw size={18} className="spin" /> Classifying anomalies…</div>}
      {data && !loading && (
        <>
          <p className="info-note">
            {canReport
              ? "To send an anomaly to the Team Lead, use the Report button at the start of its row. This works for Moderate items too."
              : "Only Security Analyst accounts can submit reports. Leads can review them in Suspicious Activity."}
          </p>
          <div className="anomaly-counts">
            <div className="anomaly-count-card dangerous">
              <ShieldX size={22} />
              <div><strong>{formatNumber(data.counts.dangerous)}</strong><span>Dangerous</span></div>
            </div>
            <div className="anomaly-count-card moderate">
              <AlertTriangle size={22} />
              <div><strong>{formatNumber(data.counts.moderate)}</strong><span>Moderate Risk</span></div>
            </div>
            <div className="anomaly-count-card mistake">
              <ShieldCheck size={22} />
              <div><strong>{formatNumber(data.counts.mistake)}</strong><span>Low Risk / Mistake</span></div>
            </div>
          </div>

          {/* Label Risk Map */}
          <div className="label-risk-map">
            <h4>Attack Type → Risk Classification</h4>
            <div className="label-risk-grid">
              {Object.entries(data.label_risk_map).map(([label, risk]) => (
                <div key={label} className="label-risk-pill">
                  <span className="label-name">{label}</span>
                  <RiskBadge risk={risk} />
                </div>
              ))}
            </div>
          </div>

          <div className="anomaly-tabs">
            {tabs.map(t => (
              <button key={t.key} className={`anomaly-tab ${activeTab === t.key ? "active" : ""}`}
                onClick={() => setActiveTab(t.key)}>
                {t.label} <span className="tab-count">{formatNumber(t.count)}</span>
              </button>
            ))}
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  {canReport && <th>Report</th>}
                  <th>Timestamp</th>
                  <th>Dst Port</th>
                  <th>Protocol</th>
                  <th>Label</th>
                  <th>Risk</th>
                  <th>Bytes</th>
                  <th>Packets</th>
                  <th>Assessment</th>
                </tr>
              </thead>
              <tbody>
                {visibleAnomalies.map((row, i) => (
                  <tr key={i} className={`row-${row.risk}`}>
                    {canReport && <td>
                      <button className="btn-report" onClick={() => { setReporting(row); setReportMessage(""); }}
                        aria-label={`Report ${row.risk} anomaly ${row.label} to Team Lead`}
                        title={`Report this ${row.risk} anomaly to the Team Lead`}>
                        <Flag size={13} /> Report
                      </button>
                    </td>}
                    <td className="mono">{row.timestamp || "—"}</td>
                    <td><span className="port-chip">{row.dst_port}</span></td>
                    <td><span className="proto-chip">{row.protocol}</span></td>
                    <td className="strong-cell">{row.label}</td>
                    <td><RiskBadge risk={row.risk} /></td>
                    <td className="mono">{formatBytes(row.bytes)}</td>
                    <td className="mono">{formatNumber(row.packets)}</td>
                    <td className="assessment-cell">{row.assessment}</td>
                  </tr>
                ))}
                {!visibleAnomalies.length && <tr><td colSpan={canReport ? 9 : 8} className="empty-state">No {activeTab === "all" ? "" : `${activeTab} `}anomalies found.</td></tr>}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

/* ─────────────── Task 2: Traffic Monitor Page ─────────────── */
function TrafficMonitor() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [fullLoading, setFullLoading] = useState(false);
  const [error, setError] = useState("");
  const [fullError, setFullError] = useState("");
  const [filters, setFilters] = useState({ ip: "", protocol: "", port: "" });
  const [applied, setApplied] = useState({});
  const requestIdRef = useRef(0);

  const load = useCallback(f => {
    const requestId = ++requestIdRef.current;
    setLoading(true);
    setFullLoading(false);
    setError("");
    setFullError("");
    const params = new URLSearchParams(Object.fromEntries(Object.entries(f).filter(([, v]) => v)));
    const fullQuery = params.toString();
    params.set("sampled", "true");
    let previewLoaded = false;
    request(`/monitoring/traffic?${params}`)
      .then(preview => {
        if (requestId !== requestIdRef.current) return null;
        previewLoaded = true;
        setData(preview);
        setLoading(false);
        setFullLoading(true);
        return request(`/monitoring/traffic${fullQuery ? `?${fullQuery}` : ""}`);
      })
      .then(fullData => {
        if (requestId === requestIdRef.current && fullData) setData(fullData);
      })
      .catch(reason => {
        if (requestId !== requestIdRef.current) return;
        if (previewLoaded) setFullError(reason.message);
        else setError(reason.message);
      })
      .finally(() => {
        if (requestId === requestIdRef.current) {
          setLoading(false);
          setFullLoading(false);
        }
      });
  }, []);

  useEffect(() => {
    load({});
    return () => { requestIdRef.current += 1; };
  }, [load]);
  function applyFilters() {
    const next = { ...filters };
    setApplied(next);
    load(next);
  }

  return (
    <div className="page-content">
      <section className="welcome-row">
        <div>
          <p className="eyebrow">TASK 2 · TRAFFIC ANALYSIS</p>
          <h1>Network Traffic Monitor</h1>
          <p className="muted">Total packets, bytes, top IPs, incoming/outgoing traffic, and timeline analysis.</p>
        </div>
        <button className="icon-button refresh-button" onClick={() => load(applied)} title="Refresh"><RefreshCw size={17} /></button>
      </section>

      <FilterBar
        filters={filters}
        onChange={(k, v) => setFilters(f => ({ ...f, [k]: v }))}
        onApply={applyFilters}
        fields={[
          { key: "ip", label: "Filter by IP address…" },
          { key: "protocol", label: "Protocol (TCP/UDP/ICMP)…" },
          { key: "port", label: "Dst Port…" },
        ]}
      />

      {error && <p className="dashboard-error">{error}</p>}
      {loading && !data && <p className="dashboard-loading-note">Loading traffic preview…</p>}
      {data?.scope === "sample" && fullLoading && (
        <p className="dashboard-loading-note">Showing the first {formatNumber(data.scanned)} flows while full-dataset traffic analysis completes.</p>
      )}
      {data?.scope === "sample" && fullError && (
        <p className="dashboard-error">Full-dataset traffic analysis failed; the preview remains available: {fullError}</p>
      )}

      {data && (
        <>
          {/* Stat Cards */}
          <section className="stats-grid traffic-stats" aria-label="Traffic statistics">
            <Stat icon={Database} label={data.scope === "full" ? "Total Packets Collected" : "Packets in Preview"} value={fmt(data.total_packets)} tone="blue" sub={formatNumber(data.total_packets) + " pkts"} />
            <Stat icon={Activity} label={data.scope === "full" ? "Total Network Traffic" : "Traffic in Preview"} value={formatBytes(data.total_bytes)} tone="green" sub={formatNumber(data.total_flows) + " flows"} />
            <Stat icon={ArrowUpRight} label={data.scope === "full" ? "Outgoing Traffic" : "Outgoing Preview Traffic"} value={formatBytes(data.outgoing_bytes)} tone="amber" sub={formatNumber(data.outgoing_packets) + " pkts"} />
            <Stat icon={Globe} label={data.scope === "full" ? "Incoming Traffic" : "Incoming Preview Traffic"} value={formatBytes(data.incoming_bytes)} tone="" sub={formatNumber(data.incoming_packets) + " pkts"} />
          </section>

          {/* Direction Bar */}
          <div className="panel" style={{ padding: "18px 20px", marginBottom: 15 }}>
            <div className="panel-heading" style={{ padding: 0, marginBottom: 12 }}>
              <div><p className="eyebrow">TRAFFIC DIRECTION</p><h2>Incoming vs Outgoing</h2></div>
            </div>
            <DirectionBar incoming={data.incoming_bytes} outgoing={data.outgoing_bytes} />
            <div className="direction-detail">
              <div><span>⬇ Incoming (Bwd)</span><b>{formatBytes(data.incoming_bytes)}</b><small>{formatNumber(data.incoming_packets)} packets</small></div>
              <div><span>⬆ Outgoing (Fwd)</span><b>{formatBytes(data.outgoing_bytes)}</b><small>{formatNumber(data.outgoing_packets)} packets</small></div>
            </div>
          </div>

          {/* Top IPs */}
          <div className="content-grid">
            <div className="panel">
              <div className="panel-heading"><div><p className="eyebrow">SOURCE IPs</p><h2>Most Active Source IPs</h2></div></div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>#</th><th>IP Address</th><th>Packets</th><th>Share</th></tr></thead>
                  <tbody>
                    {data.top_src_ips.map((r, i) => {
                      const max = data.top_src_ips[0]?.packets || 1;
                      const pct = ((r.packets / max) * 100).toFixed(0);
                      return (
                        <tr key={i}>
                          <td className="mono" style={{ color: "#647187" }}>{i + 1}</td>
                          <td className="mono ip-cell">{r.ip}</td>
                          <td className="mono">{formatNumber(r.packets)}</td>
                          <td><div className="mini-bar-wrap"><div className="mini-bar" style={{ width: `${pct}%` }} /><span>{pct}%</span></div></td>
                        </tr>
                      );
                    })}
                    {!data.top_src_ips.length && <tr><td colSpan={4} className="empty-state">No matching IPs.</td></tr>}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="panel">
              <div className="panel-heading"><div><p className="eyebrow">DESTINATION IPs</p><h2>Most Active Destination IPs</h2></div></div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>#</th><th>IP Address</th><th>Packets</th><th>Share</th></tr></thead>
                  <tbody>
                    {data.top_dst_ips.map((r, i) => {
                      const max = data.top_dst_ips[0]?.packets || 1;
                      const pct = ((r.packets / max) * 100).toFixed(0);
                      return (
                        <tr key={i}>
                          <td className="mono" style={{ color: "#647187" }}>{i + 1}</td>
                          <td className="mono ip-cell">{r.ip}</td>
                          <td className="mono">{formatNumber(r.packets)}</td>
                          <td><div className="mini-bar-wrap"><div className="mini-bar" style={{ width: `${pct}%` }} /><span>{pct}%</span></div></td>
                        </tr>
                      );
                    })}
                    {!data.top_dst_ips.length && <tr><td colSpan={4} className="empty-state">No matching IPs.</td></tr>}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Protocol + Port Distribution */}
          <div className="content-grid">
            <div className="panel" style={{ padding: "18px 20px" }}>
              <p className="eyebrow">PROTOCOL BREAKDOWN</p>
              <h2 style={{ color: "#e5ebf5", marginBottom: 14 }}>Protocol Distribution</h2>
              {data.protocol_distribution.map((p, i) => {
                const max = data.protocol_distribution[0]?.count || 1;
                const pct = ((p.count / max) * 100).toFixed(0);
                return (
                  <div key={i} className="proto-row">
                    <span className="proto-chip" style={{ minWidth: 60 }}>{p.protocol}</span>
                    <div className="mini-bar-wrap flex1">
                      <div className="mini-bar proto-bar" style={{ width: `${pct}%`, background: CHART_COLORS[i % CHART_COLORS.length] }} />
                      <span>{formatNumber(p.count)}</span>
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="panel" style={{ padding: "18px 20px" }}>
              <p className="eyebrow">TOP PORTS</p>
              <h2 style={{ color: "#e5ebf5", marginBottom: 14 }}>Most Used Ports</h2>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Port</th><th>Flow Count</th></tr></thead>
                  <tbody>
                    {data.top_ports.map((p, i) => (
                      <tr key={i}>
                        <td><span className="port-chip">{p.port}</span></td>
                        <td className="mono">{formatNumber(p.count)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {data.note && <p className="info-note">ℹ️ {data.note}</p>}
        </>
      )}
    </div>
  );
}

function IntrusionPrediction({ data, loading, error }) {
  if (loading) return <div className="section-loading" role="status">Training the SGD intrusion classifier on historical flows…</div>;
  if (error) return <div className="section-error" role="alert">Could not load intrusion prediction: {error}</div>;
  if (!data) return null;

  return (
    <section className="subsection prediction-section">
      <div className="subsection-header">
        <div>
          <h2><Gauge size={19} /> Intrusion Prediction &amp; Risk Scoring</h2>
          <p className="muted">SGD logistic classifier scores historical flows and reports held-out validation metrics.</p>
        </div>
        <span className="date-chip">CIC-IDS 2018 · SGD model</span>
      </div>

      <div className="stats-grid prediction-stats">
        <Stat icon={CheckCircle} label="Holdout accuracy" value={`${data.validation.accuracy_pct}%`} tone="green" />
        <Stat icon={ShieldAlert} label="Attack recall" value={`${data.validation.recall_pct}%`} tone="amber" />
        <Stat icon={Gauge} label="Attack precision" value={`${data.validation.precision_pct}%`} tone="blue" />
        <Stat icon={Database} label="Flows scored" value={formatNumber(data.holdout_flows)} sub={`${formatNumber(data.dataset_flows)} total historical flows`} />
      </div>

      <div className="prediction-grid">
        <article className="prediction-card">
          <div className="panel-heading">
            <div><p className="eyebrow">MODEL VALIDATION</p><h3>Held-out flow predictions</h3></div>
            <span className="chart-unit">{formatNumber(data.training_flows)} training flows</span>
          </div>
          {data.sample_predictions.length ? (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Time</th><th>Protocol / Port</th><th>Actual</th><th>Predicted</th><th>Attack probability</th><th>Risk</th></tr></thead>
                <tbody>{data.sample_predictions.map((item, index) => (
                  <tr key={`${item.timestamp}-${item.dst_port}-${index}`}>
                    <td>{item.timestamp || "Unknown"}</td>
                    <td>{item.protocol} / {item.dst_port}</td>
                    <td>{item.actual_class}</td>
                    <td>{item.predicted_class}</td>
                    <td>{item.attack_probability_pct}%</td>
                    <td><RiskBadge risk={item.risk_tier} /> <span className="muted">{item.risk_score}/100</span></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          ) : <p className="empty-state">The holdout set did not contain rows to score.</p>}
        </article>

        <article className="prediction-card">
          <div className="panel-heading">
            <div><p className="eyebrow">MODEL QUALITY</p><h3>Holdout results</h3></div>
          </div>
          <dl className="model-metrics">
            <dt>Training method</dt><dd>SGD logistic regression</dd>
            <dt>Training flows</dt><dd>{formatNumber(data.training_flows)}</dd>
            <dt>Holdout flows</dt><dd>{formatNumber(data.holdout_flows)}</dd>
            <dt>Accuracy</dt><dd>{data.validation.accuracy_pct}%</dd>
            <dt>Precision</dt><dd>{data.validation.precision_pct}%</dd>
            <dt>Recall</dt><dd>{data.validation.recall_pct}%</dd>
            <dt>F1 score</dt><dd>{data.validation.f1_pct}%</dd>
          </dl>
        </article>
      </div>

      <p className="prediction-note"><ShieldCheck size={15} /> {data.note} Scores are probability estimates, not calibrated likelihoods.</p>
    </section>
  );
}

function SingleFlowAnalyzer({ input, result, loading, error, onChange, onSubmit }) {
  return (
    <article className="prediction-card flow-analyzer-card">
      <div className="panel-heading">
        <div>
          <p className="eyebrow">INDIVIDUAL FLOW SCORING</p>
          <h3>Predict and score one flow</h3>
        </div>
        <span className="chart-unit">SGD model</span>
      </div>
      <p className="muted">Enter CIC-IDS flow features. Example values are prefilled; replace them with one flow's telemetry.</p>

      <form className="flow-analyzer-form" onSubmit={onSubmit}>
        <label className="flow-analyzer-field" htmlFor="flow-protocol">
          <span>Protocol number</span>
          <select id="flow-protocol" name="protocol" value={input.protocol} onChange={onChange} required>
            <option value="6">6 - TCP</option>
            <option value="17">17 - UDP</option>
            <option value="1">1 - ICMP</option>
            <option value="2">2 - IGMP</option>
            <option value="0">0 - HOPOPT</option>
          </select>
        </label>
        {FLOW_NUMERIC_INPUTS.map(field => (
          <label className="flow-analyzer-field" htmlFor={`flow-${field.key}`} key={field.key}>
            <span>{field.label}</span>
            <input
              id={`flow-${field.key}`}
              name={field.key}
              type="number"
              min="0"
              max={field.key === "dst_port" ? "65535" : undefined}
              step={field.step}
              value={input[field.key]}
              onChange={onChange}
              required
            />
          </label>
        ))}
        <button className="primary-button flow-analyzer-submit" type="submit" disabled={loading}>
          <Gauge size={16} /> {loading ? "Scoring flow…" : "Predict and score"}
        </button>
      </form>

      {error && <p className="dashboard-error" role="alert">Could not score this flow: {error}</p>}
      {result && (
        <div className="flow-score-result" aria-live="polite">
          <div className="flow-score-heading">
            <div><p className="eyebrow">PREDICTED CLASS</p><h3>{result.predicted_class}</h3></div>
            <RiskBadge risk={result.risk_tier} />
          </div>
          <div className="flow-score-metrics">
            <div><span>Attack probability</span><strong>{result.attack_probability_pct}%</strong></div>
            <div><span>Risk score</span><strong>{result.risk_score}/100</strong></div>
          </div>
          <div className="flow-score-outlook">
            <h4>Likely outcome</h4>
            <p>{result.next_outlook}</p>
            <h4>Recommended next step</h4>
            <p>{result.recommended_action}</p>
          </div>
          <p className="prediction-note"><ShieldCheck size={15} /> {result.note}</p>
        </div>
      )}
    </article>
  );
}

function AttackProbabilityAnalysis({ data, loading, error }) {
  if (loading) return <div className="section-loading" role="status">Analyzing historical attack probabilities…</div>;
  if (error) return <div className="section-error" role="alert">Could not load attack probability analysis: {error}</div>;
  if (!data) return null;

  return (
    <section className="subsection prediction-section">
      <div className="subsection-header">
        <div>
          <h2><Activity size={19} /> Attack Probability Analysis</h2>
          <p className="muted">Historical attack prevalence across the full CIC-IDS dataset, broken down by label.</p>
        </div>
        <span className="date-chip">CIC-IDS 2018 · historical data</span>
      </div>

      <div className="stats-grid prediction-stats">
        <Stat icon={ShieldAlert} label="Historical attack probability" value={`${data.attack_probability_pct}%`} tone="amber" />
        <Stat icon={Shield} label="Attack flows" value={formatNumber(data.threat_flows)} tone="blue" />
        <Stat icon={Database} label="Total historical flows" value={formatNumber(data.dataset_flows)} />
      </div>

      <article className="prediction-card">
        <div className="panel-heading">
          <div><p className="eyebrow">ATTACK LABEL BREAKDOWN</p><h3>Probability by label</h3></div>
        </div>
        {data.threat_labels.length ? (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Threat label</th><th>Flows</th><th>Probability of all flows</th></tr></thead>
              <tbody>{data.threat_labels.map(item => (
                <tr key={item.label}>
                  <td className="strong-cell">{item.label}</td>
                  <td>{formatNumber(item.flows)}</td>
                  <td>{item.attack_probability_pct}%</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        ) : <p className="empty-state">No attack labels were found in the dataset.</p>}
      </article>

      <p className="prediction-note"><ShieldCheck size={15} /> {data.note} Method: {data.method}.</p>
    </section>
  );
}

function RiskScoring({ data, loading, error }) {
  if (loading) return <div className="section-loading" role="status">Calculating historical risk scores…</div>;
  if (error) return <div className="section-error" role="alert">Could not load risk scoring: {error}</div>;
  if (!data) return null;

  const tierLabel = data.risk_tier === "high" ? "High" : data.risk_tier === "elevated" ? "Elevated" : "Low";

  return (
    <section className="subsection prediction-section">
      <div className="subsection-header">
        <div>
          <h2><Gauge size={19} /> Risk Scoring</h2>
          <p className="muted">Severity-weighted risk scores derived from historical attack prevalence.</p>
        </div>
        <span className="date-chip">CIC-IDS 2018 · offline scoring</span>
      </div>

      <div className="stats-grid prediction-stats">
        <Stat icon={Gauge} label="Composite risk score" value={`${data.risk_score} / 100`} sub={`${tierLabel} risk`} tone="amber" />
        <Stat icon={ShieldAlert} label="Average threat severity" value={`${data.average_threat_severity} / 100`} tone="blue" />
        <Stat icon={Shield} label="Threat flows" value={formatNumber(data.threat_flows)} />
        <Stat icon={Database} label="Dataset flows" value={formatNumber(data.dataset_flows)} />
      </div>

      <article className="prediction-card">
        <div className="panel-heading">
          <div><p className="eyebrow">LABEL RISK SCORES</p><h3>Severity-weighted threat ranking</h3></div>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Threat label</th><th>Flows</th><th>Probability</th><th>Risk score</th><th>Severity</th></tr></thead>
            <tbody>{data.threat_labels.map(item => (
              <tr key={item.label}>
                <td className="strong-cell">{item.label}</td>
                <td>{formatNumber(item.flows)}</td>
                <td>{item.attack_probability_pct}%</td>
                <td>{item.risk_score}/100</td>
                <td><RiskBadge risk={item.risk_tier} /></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </article>

      <p className="prediction-note"><ShieldCheck size={15} /> Scores are historical triage indicators, not live risk measurements.</p>
    </section>
  );
}

function IntrusionForecast({ data, loading, error }) {
  if (loading) return <div className="section-loading" role="status">Building the historical intrusion forecast…</div>;
  if (error) return <div className="section-error" role="alert">Could not load intrusion forecast: {error}</div>;
  if (!data) return null;

  const projectedThreats = data.forecasts.reduce((total, point) => total + point.projected_threat_flows, 0);
  const tierLabel = data.risk_tier === "high" ? "High" : data.risk_tier === "elevated" ? "Elevated" : "Low";

  return (
    <section className="subsection prediction-section">
      <div className="subsection-header">
        <div>
          <h2><Clock3 size={19} /> Intrusion Forecast</h2>
          <p className="muted">A six-hour empirical baseline forecast from historical hourly traffic.</p>
        </div>
        <span className="date-chip">CIC-IDS 2018 · offline forecast</span>
      </div>

      <div className="stats-grid prediction-stats">
        <Stat icon={ShieldAlert} label="Historical attack probability" value={`${data.attack_probability_pct}%`} tone="amber" />
        <Stat icon={Shield} label="Composite risk score" value={`${data.risk_score} / 100`} sub={`${tierLabel} risk`} />
        <Stat icon={Activity} label="Projected threat flows" value={formatNumber(projectedThreats)} tone="blue" sub="Across six forecast hours" />
        <Stat icon={Clock3} label="Forecast horizon" value={`${data.forecast_horizon_hours} hours`} tone="green" sub={`${formatNumber(data.dataset_flows)} historical flows`} />
      </div>

      <article className="prediction-card">
        <div className="panel-heading">
          <div><p className="eyebrow">INTRUSION FORECAST</p><h3>Hourly attack likelihood</h3></div>
          <span className="chart-unit">After {data.last_observed_at || "available history"}</span>
        </div>
        {data.forecasts.length ? (
          <div className="forecast-list">
            {data.forecasts.map(point => (
              <div className="forecast-row" key={point.time}>
                <div className="forecast-time">
                  <b>{point.time.slice(0, 10)}</b>
                  <small>{point.hour} · Score {point.risk_score} · {point.historical_observations} prior bins</small>
                </div>
                <div className="forecast-meter" role="img" aria-label={`${point.attack_probability_pct}% historical attack likelihood`}>
                  <span style={{ width: `${point.attack_probability_pct}%` }} />
                </div>
                <strong>{point.attack_probability_pct}%</strong>
              </div>
            ))}
          </div>
        ) : <p className="empty-state">No timestamped flows are available to build an hourly forecast.</p>}
      </article>

      <p className="prediction-note"><ShieldCheck size={15} /> {data.note} Method: {data.method}.</p>
    </section>
  );
}

function IntrusionPredictionPage() {
  const [activeSection, setActiveSection] = useState("threat");
  const [modelState, setModelState] = useState({ data: null, loading: false, error: "" });
  const [analysisState, setAnalysisState] = useState({ data: null, loading: false, error: "" });
  const [flowInput, setFlowInput] = useState({
    protocol: "6",
    dst_port: "443",
    flow_duration: "100000",
    tot_fwd_pkts: "8",
    tot_bwd_pkts: "8",
    tot_len_fwd_pkts: "1500",
    tot_len_bwd_pkts: "1500",
    flow_byts_s: "30000",
    flow_pkts_s: "160",
  });
  const [flowResult, setFlowResult] = useState(null);
  const [flowLoading, setFlowLoading] = useState(false);
  const [flowError, setFlowError] = useState("");
  const sections = [
    { key: "threat", label: "Threat Prediction", icon: ShieldAlert },
    { key: "probability", label: "Attack Probability Analysis", icon: Activity },
    { key: "risk", label: "Risk Scoring", icon: Gauge },
    { key: "forecast", label: "Intrusion Forecast", icon: Clock3 },
  ];

  async function submitFlow(event) {
    event.preventDefault();
    setFlowResult(null);
    setFlowError("");
    setFlowLoading(true);
    try {
      const result = await request("/monitoring/prediction/score", {
        method: "POST",
        body: JSON.stringify(flowInput),
      });
      setFlowResult(result);
    } catch (reason) {
      setFlowError(reason.message);
    } finally {
      setFlowLoading(false);
    }
  }

  useEffect(() => {
    if (activeSection !== "threat" || modelState.data) return undefined;
    let active = true;
    setModelState({ data: null, loading: true, error: "" });
    request("/monitoring/prediction")
      .then(data => { if (active) setModelState({ data, loading: false, error: "" }); })
      .catch(reason => { if (active) setModelState({ data: null, loading: false, error: reason.message }); });
    return () => { active = false; };
  }, [activeSection, modelState.data]);

  useEffect(() => {
    if (activeSection === "threat" || analysisState.data) return undefined;
    let active = true;
    setAnalysisState({ data: null, loading: true, error: "" });
    request("/monitoring/forecast")
      .then(data => { if (active) setAnalysisState({ data, loading: false, error: "" }); })
      .catch(reason => { if (active) setAnalysisState({ data: null, loading: false, error: reason.message }); });
    return () => { active = false; };
  }, [activeSection, analysisState.data]);

  return (
    <div className="page-content">
      <section className="welcome-row">
        <div>
          <p className="eyebrow">PREDICTIVE SECURITY</p>
          <h1>Intrusion Prediction</h1>
          <p className="muted">Threat prediction, attack probability, risk scoring, and historical intrusion forecasting.</p>
        </div>
        <span className="date-chip">CIC-IDS 2018 · offline analysis</span>
      </section>

      <div className="section-tabs prediction-tabs" role="tablist" aria-label="Intrusion prediction sections">
        {sections.map(section => (
          <button
            key={section.key}
            className={`section-tab ${activeSection === section.key ? "active" : ""}`}
            onClick={() => setActiveSection(section.key)}
            role="tab"
            aria-selected={activeSection === section.key}
          >
            <section.icon size={16} />{section.label}
          </button>
        ))}
      </div>

      {(activeSection === "threat" || activeSection === "risk") && (
        <SingleFlowAnalyzer
          input={flowInput}
          result={flowResult}
          loading={flowLoading}
          error={flowError}
          onChange={event => setFlowInput(current => ({
            ...current,
            [event.target.name]: event.target.value,
          }))}
          onSubmit={submitFlow}
        />
      )}

      {activeSection === "threat" && <IntrusionPrediction {...modelState} />}
      {activeSection === "probability" && <AttackProbabilityAnalysis {...analysisState} />}
      {activeSection === "risk" && <RiskScoring {...analysisState} />}
      {activeSection === "forecast" && <IntrusionForecast {...analysisState} />}
    </div>
  );
}

function AnalyticsDashboard({ initialSection = "traffic", refreshKey, onRefresh, onSectionChange }) {
  const [activeSection, setActiveSection] = useState(initialSection);
  const [selectedLabel, setSelectedLabel] = useState("");
  const {
    summary, loading, fullLoading, error, fullError,
  } = useDatasetSummary("", refreshKey);
  const sections = [
    { key: "traffic", label: "Traffic Analytics", icon: Globe },
    { key: "reports", label: "Threat Intelligence Reports", icon: ShieldAlert },
    { key: "metrics", label: "Security Metrics", icon: Gauge },
    { key: "trends", label: "Attack Trend Monitoring", icon: TrendingUp },
  ];
  const threatShare = summary?.total_flows
    ? ((summary.threat_flows / summary.total_flows) * 100).toFixed(1)
    : "0.0";
  const benignShare = summary?.total_flows
    ? ((summary.benign_flows / summary.total_flows) * 100).toFixed(1)
    : "0.0";

  useEffect(() => { setActiveSection(initialSection); }, [initialSection]);

  return (
    <div className="page-content analytics-dashboard-page">
      <section className="welcome-row">
        <div>
          <p className="eyebrow">SECURITY INTELLIGENCE</p>
          <h1>Analytics Dashboard</h1>
          <p className="muted">Explore network traffic, threat reports, security metrics, and attack trends.</p>
        </div>
        <div className="dashboard-actions">
          <span className="date-chip">CIC-IDS 2018 · historical data</span>
          <button className="icon-button refresh-button" type="button" onClick={onRefresh}
            aria-label="Refresh analytics" title="Refresh analytics" disabled={loading}>
            <RefreshCw size={17} className={loading ? "spin" : ""} />
          </button>
        </div>
      </section>

      <p className="alert-source-note">
        Analytics use the historical CIC-IDS 2018 dataset. This dashboard is not a live monitoring or external threat-intelligence feed.
      </p>

      <nav className="section-tabs analytics-section-tabs" aria-label="Analytics Dashboard sections">
        {sections.map(section => (
          <button key={section.key}
            className={`section-tab ${activeSection === section.key ? "active" : ""}`}
            type="button" aria-pressed={activeSection === section.key}
              onClick={() => {
                setActiveSection(section.key);
                onSectionChange(section.key);
              }}>
            <section.icon size={16} />{section.label}
          </button>
        ))}
      </nav>

      {error && <p className="section-error" role="alert">Could not load analytics: {error}</p>}
      {fullLoading && <p className="dashboard-loading-note">Showing a preview while full-dataset analytics finish loading.</p>}
      {fullError && <p className="dashboard-error">Full-dataset analytics failed; the preview remains available: {fullError}</p>}
      {loading && !summary && !error && <div className="section-loading"><RefreshCw size={18} className="spin" /> Loading historical analytics…</div>}

      {summary && activeSection === "traffic" && (
        <>
          <section className="stats-grid traffic-stats" aria-label="Traffic analytics">
            <Stat icon={Activity} label="Network flows" value={formatNumber(summary.total_flows)} />
            <Stat icon={Database} label="Packets observed" value={formatNumber(summary.total_packets)} tone="blue" />
            <Stat icon={Globe} label="Traffic volume" value={formatBytes(summary.total_bytes)} tone="green" />
            <Stat icon={ArrowUpRight} label="Outgoing traffic" value={formatBytes(summary.outgoing_bytes)} tone="amber" />
          </section>
          <section className="analytics-grid">
            <article className="analytics-panel trend-panel">
              <div className="analytics-heading">
                <div><p className="eyebrow">FLOW VOLUME</p><h2>Traffic over time</h2></div>
                <span className="chart-unit">Historical hourly flows</span>
              </div>
              <div className="chart-key"><span><i className="key-benign" /> Benign</span><span><i className="key-threat" /> Non-benign</span></div>
              <TrendChart points={summary.trend} loading={loading && !summary} error={false} />
            </article>
            <article className="analytics-panel">
              <div className="analytics-heading">
                <div><p className="eyebrow">TRAFFIC DIRECTION</p><h2>Incoming vs outgoing</h2></div>
              </div>
              <div className="analytics-panel-body">
                <DirectionBar incoming={summary.incoming_bytes} outgoing={summary.outgoing_bytes} />
                <div className="direction-detail">
                  <div><span>Incoming</span><b>{formatBytes(summary.incoming_bytes)}</b><small>{formatNumber(summary.incoming_packets)} packets</small></div>
                  <div><span>Outgoing</span><b>{formatBytes(summary.outgoing_bytes)}</b><small>{formatNumber(summary.outgoing_packets)} packets</small></div>
                </div>
              </div>
            </article>
          </section>
          <section className="panel">
            <div className="panel-heading"><div><p className="eyebrow">PORT ACTIVITY</p><h2>Most active destination ports</h2></div></div>
            <div className="table-wrap">
              <table><thead><tr><th>Port</th><th>Flows</th><th>Bytes</th><th>Packets</th></tr></thead>
                <tbody>{summary.top_ports.slice(0, 10).map(port => (
                  <tr key={port.port}><td className="mono">{port.port}</td>
                    <td>{formatNumber(port.flows)}</td><td>{formatBytes(port.bytes)}</td><td>{formatNumber(port.packets)}</td></tr>
                ))}{!summary.top_ports.length && <tr><td colSpan={4} className="empty-state">No port data available.</td></tr>}</tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {summary && activeSection === "reports" && (
        <>
          {selectedLabel && <p className="chart-filter-note">
            Report filtered to <b>{selectedLabel}</b>.
            <button type="button" onClick={() => setSelectedLabel("")}>Show all labels</button>
          </p>}
          <section className="analytics-grid">
            <article className="analytics-panel distribution-panel">
              <div className="analytics-heading">
                <div><p className="eyebrow">HISTORICAL CLASSIFICATIONS</p><h2>Threat label distribution</h2></div>
                <span className="chart-unit">Select a label to filter</span>
              </div>
              <LabelChart labels={summary.labels} selected={selectedLabel} onSelect={setSelectedLabel}
                loading={loading && !summary} error={false} />
            </article>
            <article className="analytics-panel">
              <div className="analytics-heading">
                <div><p className="eyebrow">DATASET SCOPE</p><h2>Threat report summary</h2></div>
              </div>
              <div className="analytics-panel-body report-summary">
                <p><span>Records analyzed</span><b>{formatNumber(summary.total_flows)}</b></p>
                <p><span>Non-benign records</span><b>{formatNumber(summary.threat_flows)}</b></p>
                <p><span>Historical threat share</span><b>{threatShare}%</b></p>
                <small>Reports are derived from CIC-IDS 2018 labels; no external threat-intelligence service is connected.</small>
              </div>
            </article>
          </section>
          <section className="panel">
            <div className="panel-heading"><div><p className="eyebrow">THREAT INTELLIGENCE REPORTS</p><h2>Historical attack categories</h2></div></div>
            <div className="table-wrap">
              <table><thead><tr><th>Dataset label</th><th>Records</th><th>Share</th></tr></thead>
                <tbody>{summary.labels.filter(item => !selectedLabel || item.name === selectedLabel).map(item => (
                  <tr key={item.name}><td className="strong-cell">{item.name}</td>
                    <td>{formatNumber(item.count)}</td>
                    <td>{summary.total_flows ? `${((item.count / summary.total_flows) * 100).toFixed(2)}%` : "0.00%"}</td></tr>
                ))}{!summary.labels.length && <tr><td colSpan={3} className="empty-state">No threat labels available.</td></tr>}</tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {summary && activeSection === "metrics" && (
        <>
          <section className="stats-grid dataset-stats" aria-label="Security metrics">
            <Stat icon={Activity} label="Total flows" value={formatNumber(summary.total_flows)} />
            <Stat icon={ShieldAlert} label="Non-benign flows" value={formatNumber(summary.threat_flows)} tone="amber" />
            <Stat icon={ShieldCheck} label="Benign flows" value={formatNumber(summary.benign_flows)} tone="green" />
            <Stat icon={Gauge} label="Threat share" value={`${threatShare}%`} tone="blue" />
          </section>
          <section className="content-grid">
            <article className="panel">
              <div className="panel-heading"><div><p className="eyebrow">NETWORK VOLUME</p><h2>Observed traffic</h2></div></div>
              <div className="analytics-panel-body report-summary">
                <p><span>Total packets</span><b>{formatNumber(summary.total_packets)}</b></p>
                <p><span>Total bytes</span><b>{formatBytes(summary.total_bytes)}</b></p>
                <p><span>Incoming bytes</span><b>{formatBytes(summary.incoming_bytes)}</b></p>
                <p><span>Outgoing bytes</span><b>{formatBytes(summary.outgoing_bytes)}</b></p>
              </div>
            </article>
            <article className="panel">
              <div className="panel-heading"><div><p className="eyebrow">CLASSIFICATION</p><h2>Benign vs non-benign</h2></div></div>
              <div className="analytics-panel-body">
                <div className="direction-bar-wrap">
                  <div className="direction-bar">
                    <div className="dir-in" style={{ width: `${benignShare}%` }} title={`Benign: ${benignShare}%`} />
                    <div className="dir-out" style={{ width: `${threatShare}%` }} title={`Non-benign: ${threatShare}%`} />
                  </div>
                  <div className="direction-labels">
                    <span><i className="dir-dot in" /> Benign {benignShare}%</span>
                    <span><i className="dir-dot out" /> Non-benign {threatShare}%</span>
                  </div>
                </div>
                <div className="direction-detail">
                  <div><span>Benign flows</span><b>{formatNumber(summary.benign_flows)}</b></div>
                  <div><span>Non-benign flows</span><b>{formatNumber(summary.threat_flows)}</b></div>
                </div>
              </div>
            </article>
          </section>
        </>
      )}

      {summary && activeSection === "trends" && (
        <>
          <section className="panel">
            <div className="panel-heading">
              <div><p className="eyebrow">ATTACK TREND MONITORING</p><h2>Hourly non-benign activity</h2></div>
              <span className="chart-unit">Historical observations · not a forecast</span>
            </div>
            <div className="chart-key"><span><i className="key-benign" /> Benign</span><span><i className="key-threat" /> Non-benign</span></div>
            <TrendChart points={summary.trend} loading={loading && !summary} error={false} />
          </section>
          <section className="panel">
            <div className="panel-heading"><div><p className="eyebrow">HOURLY BREAKDOWN</p><h2>Observed attack trends</h2></div></div>
            <div className="table-wrap">
              <table><thead><tr><th>Hour</th><th>Total flows</th><th>Non-benign</th><th>Benign</th><th>Threat share</th></tr></thead>
                <tbody>{summary.trend.map(point => (
                  <tr key={point.time}><td>{point.time}</td><td>{formatNumber(point.flows)}</td>
                    <td>{formatNumber(point.threats)}</td><td>{formatNumber(point.benign)}</td>
                    <td>{point.flows ? `${((point.threats / point.flows) * 100).toFixed(1)}%` : "0.0%"}</td></tr>
                ))}{!summary.trend.length && <tr><td colSpan={5} className="empty-state">No timestamped flows are available for trends.</td></tr>}</tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}

function ModelMetricChart({ models, selectedModelId, onModelChange }) {
  const metrics = [
    { key: "accuracy", label: "Accuracy", color: "#35c7a2" },
    { key: "precision_macro", label: "Macro precision", color: "#46a6ff" },
    { key: "recall_macro", label: "Macro recall", color: "#f0ac55" },
    { key: "f1_macro", label: "Macro F1", color: "#8d78f6" },
  ];
  const selectedModel = models.find(model => model.id === selectedModelId) || models[0];
  if (!selectedModel) return null;

  const chart = { width: 900, height: 245, left: 210, right: 60, top: 34, rowGap: 44 };
  const plotWidth = chart.width - chart.left - chart.right;

  return (
    <div className="ai-metric-chart">
      <div className="ai-chart-controls">
        <p>Metrics are shown together in one color-coded chart for the selected algorithm.</p>
        <label className="ai-target-select ai-chart-model-select">Algorithm
          <select value={selectedModel.id} onChange={event => onModelChange(event.target.value)}>
            {models.map(model => <option key={model.id} value={model.id}>{model.name}</option>)}
          </select>
        </label>
      </div>
      <div className="ai-chart-legend">
        {metrics.map(metric => {
          return <span key={metric.key}><i style={{ background: metric.color }} />{metric.label}</span>;
        })}
      </div>
      <div className="ai-line-chart-scroll">
        <svg
          className="ai-line-chart"
          viewBox={`0 0 ${chart.width} ${chart.height}`}
          role="img"
          aria-label={`${selectedModel.name} classifier metric line chart`}
        >
          <title>{`${selectedModel.name} classifier metrics`}</title>
          {[0, 0.5, 1].map(tick => {
            const x = chart.left + tick * plotWidth;
            return (
              <g key={tick}>
                <line className="ai-line-grid" x1={x} x2={x} y1={chart.top - 14} y2={chart.top + chart.rowGap * metrics.length - 22} />
                <text className="ai-line-axis-label" x={x} y={chart.top + chart.rowGap * metrics.length - 4} textAnchor="middle">
                  {Math.round(tick * 100)}%
                </text>
              </g>
            );
          })}
          {metrics.map((metric, index) => {
            const score = selectedModel[metric.key];
            const y = chart.top + index * chart.rowGap;
            const x = chart.left + score * plotWidth;
            return (
              <g key={metric.key}>
                <text className="ai-line-metric-label" x="12" y={y + 4}>{metric.label}</text>
                <line className="ai-metric-line-track" x1={chart.left} x2={chart.width - chart.right} y1={y} y2={y} />
                <line className="ai-metric-line-value" style={{ stroke: metric.color }} x1={chart.left} x2={x} y1={y} y2={y} />
                <circle className="ai-metric-line-point" style={{ stroke: metric.color }} cx={x} cy={y} r="5">
                  <title>{`${metric.label}: ${(score * 100).toFixed(1)}%`}</title>
                </circle>
                <text className="ai-line-value-label" x={x} y={y - 11} textAnchor="middle">
                  {(score * 100).toFixed(1)}%
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

function AIDetectionModule({ initialSection = "training", onSectionChange }) {
  const [activeSection, setActiveSection] = useState(initialSection);
  const [overview, setOverview] = useState(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [overviewError, setOverviewError] = useState("");
  const [target, setTarget] = useState("binary");
  const [trainingResult, setTrainingResult] = useState(null);
  const [training, setTraining] = useState(false);
  const [trainingError, setTrainingError] = useState("");
  const [selectedModelId, setSelectedModelId] = useState("");
  const [chartModelId, setChartModelId] = useState("");
  const [selectedSampleIndex, setSelectedSampleIndex] = useState("");
  const [behavior, setBehavior] = useState(null);
  const [behaviorLoading, setBehaviorLoading] = useState(false);
  const [behaviorError, setBehaviorError] = useState("");

  const sections = [
    { key: "training", label: "Machine Learning Model Training", icon: Boxes },
    { key: "classification", label: "Attack Classification", icon: ShieldAlert },
    { key: "behavior", label: "Behavioral Analysis", icon: Activity },
    { key: "workflows", label: "Prediction Workflows", icon: Zap },
  ];

  useEffect(() => { setActiveSection(initialSection); }, [initialSection]);

  useEffect(() => {
    let active = true;
    request("/ai-detection/overview")
      .then(data => { if (active) setOverview(data); })
      .catch(error => { if (active) setOverviewError(error.message); })
      .finally(() => { if (active) setOverviewLoading(false); });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;
    request(`/ai-detection/results?target=${target}`)
      .then(result => {
        if (!active || !result.available) return;
        setTrainingResult(result);
        setSelectedModelId(result.best_model.id);
        setChartModelId(result.best_model.id);
        setSelectedSampleIndex(String(result.sample_predictions[0]?.sample_index ?? ""));
      })
      .catch(error => { if (active) setTrainingError(error.message); });
    return () => { active = false; };
  }, [target]);

  useEffect(() => {
    if (activeSection !== "behavior" || behavior || behaviorLoading) return undefined;
    let active = true;
    setBehaviorLoading(true);
    setBehaviorError("");
    request("/ai-detection/behavior")
      .then(data => { if (active) setBehavior(data); })
      .catch(error => { if (active) setBehaviorError(error.message); })
      .finally(() => { if (active) setBehaviorLoading(false); });
    return () => { active = false; };
  }, [activeSection, behavior]);

  async function trainModels() {
    setTraining(true);
    setTrainingError("");
    try {
      const result = await request("/ai-detection/train", {
        method: "POST",
        body: JSON.stringify({ target, force: true }),
      });
      setTrainingResult(result);
      setSelectedModelId(result.best_model.id);
      setChartModelId(result.best_model.id);
      setSelectedSampleIndex(String(result.sample_predictions[0]?.sample_index ?? ""));
      setActiveSection("training");
      onSectionChange("training");
    } catch (error) {
      setTrainingError(error.message);
    } finally {
      setTraining(false);
    }
  }

  const selectedModel = trainingResult?.models.find(model => model.id === selectedModelId)
    || trainingResult?.models[0];
  const selectedSample = trainingResult?.sample_predictions.find(
    sample => String(sample.sample_index) === selectedSampleIndex,
  ) || trainingResult?.sample_predictions[0];

  return (
    <div className="page-content ai-detection-page">
      <section className="welcome-row">
        <div>
          <p className="eyebrow">MACHINE-LEARNING SECURITY</p>
          <h1>AI Detection Module</h1>
          <p className="muted">Train and compare classifiers, inspect attack behavior, and review held-out flow predictions.</p>
        </div>
        <span className="date-chip"><span className="status-dot" /> UNSW-NB15 · offline benchmark</span>
      </section>

      <p className="alert-source-note">
        Results use the provided UNSW-NB15 train/test files. This is a reproducible offline evaluation, not live network detection.
      </p>

      {overviewLoading && <div className="section-loading"><RefreshCw size={18} className="spin" /> Checking UNSW-NB15 files…</div>}
      {overviewError && <p className="section-error" role="alert">Could not load UNSW-NB15: {overviewError}</p>}

      {overview && (
        <>
          <section className="stats-grid dataset-stats" aria-label="UNSW-NB15 dataset details">
            <Stat icon={Database} label="Dataset flows" value={formatNumber(overview.total_rows)} />
            <Stat icon={Activity} label="Training flows" value={formatNumber(overview.training_rows)} tone="blue" />
            <Stat icon={ShieldAlert} label="Test flows" value={formatNumber(overview.testing_rows)} tone="amber" />
            <Stat icon={Boxes} label="Model features" value={formatNumber(overview.feature_count)} tone="green" />
          </section>
          {overview.split_note && <p className="dashboard-loading-note">{overview.split_note}</p>}
        </>
      )}

      <nav className="section-tabs ai-detection-tabs" aria-label="AI Detection Module sections">
        {sections.map(section => (
          <button key={section.key}
            className={`section-tab ${activeSection === section.key ? "active" : ""}`}
            type="button" aria-pressed={activeSection === section.key}
            onClick={() => {
              setActiveSection(section.key);
              onSectionChange(section.key);
            }}>
            <section.icon size={16} />{section.label}
          </button>
        ))}
      </nav>

      {trainingError && <p className="section-error" role="alert">Model evaluation failed: {trainingError}</p>}
      {training && <div className="section-loading" role="status"><RefreshCw size={18} className="spin" /> Training and evaluating models on the UNSW-NB15 split…</div>}

      {activeSection === "training" && (
        <>
          <section className="panel ai-training-controls">
            <div className="panel-heading">
              <div><p className="eyebrow">SUPERVISED MODEL COMPARISON</p><h2>Train and evaluate classifiers</h2></div>
              <div className="ai-training-actions">
                <label className="ai-target-select">Prediction target
                  <select value={target} onChange={event => setTarget(event.target.value)}>
                    <option value="binary">Normal vs attack</option>
                    <option value="attack_category">Attack category</option>
                  </select>
                </label>
                <button className="primary-button" type="button" onClick={trainModels}
                  disabled={training || overviewLoading || Boolean(overviewError)}>
                  {training ? "Training…" : "Train & compare models"}
                </button>
              </div>
            </div>
            <div className="ai-training-note">
              <p>Logistic Regression, Decision Tree, Random Forest, Extra Trees, and KNN are compared on the same stratified held-out test sample.</p>
              <p>Numeric and categorical features are preprocessed using training data only; the `id` column is excluded. KNN is trained on a capped, stratified sample for practical runtime.</p>
              <p>Models are ranked by macro F1, then attack recall and accuracy. K-Means is reported separately because clustering has no direct classifier accuracy.</p>
            </div>
          </section>

          {trainingResult && trainingResult.target === target && (
            <>
              <section className="ai-winner-grid">
                <article className="ai-winner-card">
                  <p className="eyebrow">TOP MODEL · MACRO F1</p>
                  <h2>{trainingResult.best_model.name}</h2>
                  <div className="ai-winner-values">
                    <span>Macro F1 <b>{(trainingResult.best_model.f1_macro * 100).toFixed(1)}%</b></span>
                    <span>Accuracy <b>{(trainingResult.best_model.accuracy * 100).toFixed(1)}%</b></span>
                    <span>Attack recall <b>{(trainingResult.best_model.attack_recall * 100).toFixed(1)}%</b></span>
                  </div>
                </article>
                <article className="ai-winner-card">
                  <p className="eyebrow">HIGHEST ACCURACY</p>
                  <h2>{trainingResult.highest_accuracy_model.name}</h2>
                  <div className="ai-winner-values">
                    <span>Accuracy <b>{(trainingResult.highest_accuracy_model.accuracy * 100).toFixed(1)}%</b></span>
                    <span>Macro F1 <b>{(trainingResult.highest_accuracy_model.f1_macro * 100).toFixed(1)}%</b></span>
                  </div>
                </article>
              </section>

              <section className="panel">
                <div className="panel-heading">
                  <div><p className="eyebrow">HELD-OUT MODEL METRICS</p><h2>Classifier comparison</h2></div>
                  <span className="chart-unit">{formatNumber(trainingResult.evaluation_rows)} test rows</span>
                </div>
                <div className="ai-chart-wrap">
                  <ModelMetricChart
                    models={trainingResult.models}
                    selectedModelId={chartModelId}
                    onModelChange={setChartModelId}
                  />
                </div>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Algorithm</th><th>Accuracy</th><th>Macro precision</th><th>Macro recall</th><th>Macro F1</th><th>Attack recall</th><th>ROC-AUC</th><th>Fit rows</th><th>Train time</th></tr></thead>
                    <tbody>{trainingResult.models.map(model => (
                      <tr key={model.id} className={model.id === trainingResult.best_model.id ? "row-threat" : ""}>
                        <td className="strong-cell">{model.name}{model.id === trainingResult.best_model.id ? " · Top macro F1" : ""}</td>
                        <td>{(model.accuracy * 100).toFixed(1)}%</td>
                        <td>{(model.precision_macro * 100).toFixed(1)}%</td>
                        <td>{(model.recall_macro * 100).toFixed(1)}%</td>
                        <td>{(model.f1_macro * 100).toFixed(1)}%</td>
                        <td>{(model.attack_recall * 100).toFixed(1)}%</td>
                        <td>{model.roc_auc_ovr == null ? "—" : `${(model.roc_auc_ovr * 100).toFixed(1)}%`}</td>
                        <td>{formatNumber(model.training_rows)}{model.training_sampled ? " · sampled" : ""}</td>
                        <td>{model.training_seconds}s</td>
                      </tr>
                    ))}</tbody>
                  </table>
                </div>
              </section>

              <section className="panel ai-clustering-panel">
                <div className="panel-heading">
                  <div><p className="eyebrow">UNSUPERVISED BEHAVIOR GROUPING</p><h2>{trainingResult.clustering.name}</h2></div>
                  <span className="chart-unit">{trainingResult.clustering.clusters} clusters</span>
                </div>
                <p className="ai-training-note">
                  Adjusted Rand Index: <b>{(trainingResult.clustering.adjusted_rand_index * 100).toFixed(1)}%</b>
                  <span> · </span>
                  Silhouette: <b>{trainingResult.clustering.silhouette_score == null
                    ? "not available" : trainingResult.clustering.silhouette_score}</b>
                  <span> · {trainingResult.clustering.note}</span>
                </p>
              </section>
            </>
          )}
          {trainingResult && trainingResult.target !== target && (
            <p className="dashboard-loading-note">The saved results use the other target. Run training to compare this target.</p>
          )}
        </>
      )}

      {activeSection === "classification" && (
        <section className="panel">
          {!trainingResult && <p className="empty-state">Train the models in Machine Learning Model Training to view attack classification results.</p>}
          {trainingResult && selectedModel && (
            <>
              <div className="panel-heading">
                <div><p className="eyebrow">HELD-OUT CLASS REPORT</p><h2>Attack classification</h2></div>
                <label className="ai-target-select">Model
                  <select value={selectedModel.id} onChange={event => setSelectedModelId(event.target.value)}>
                    {trainingResult.models.map(model => <option key={model.id} value={model.id}>{model.name}</option>)}
                  </select>
                </label>
              </div>
              <div className="table-wrap">
                <table><thead><tr><th>Actual class</th><th>Precision</th><th>Recall</th><th>F1 score</th><th>Test support</th></tr></thead>
                  <tbody>{selectedModel.per_class.map(row => (
                    <tr key={row.label}><td className="strong-cell">{row.label}</td>
                      <td>{(row.precision * 100).toFixed(1)}%</td><td>{(row.recall * 100).toFixed(1)}%</td>
                      <td>{(row.f1 * 100).toFixed(1)}%</td><td>{formatNumber(row.support)}</td></tr>
                  ))}</tbody>
                </table>
              </div>
              <div className="panel-heading ai-confusion-heading">
                <div><p className="eyebrow">ROWS = ACTUAL · COLUMNS = PREDICTED</p><h2>Confusion matrix</h2></div>
              </div>
              <div className="table-wrap">
                <table className="ai-confusion-table">
                  <thead><tr><th>Actual \\ Predicted</th>{selectedModel.labels.map(label => <th key={label}>{label}</th>)}</tr></thead>
                  <tbody>{selectedModel.confusion_matrix.map((row, rowIndex) => (
                    <tr key={selectedModel.labels[rowIndex]}><th>{selectedModel.labels[rowIndex]}</th>
                      {row.map((count, colIndex) => <td key={selectedModel.labels[colIndex]}>{formatNumber(count)}</td>)}</tr>
                  ))}</tbody>
                </table>
              </div>
            </>
          )}
        </section>
      )}

      {activeSection === "behavior" && (
        <>
          {behaviorLoading && <div className="section-loading"><RefreshCw size={18} className="spin" /> Summarizing flow behaviors…</div>}
          {behaviorError && <p className="section-error" role="alert">Could not load behavioral analysis: {behaviorError}</p>}
          {behavior && (
            <>
              <section className="panel">
                <div className="panel-heading"><div><p className="eyebrow">BEHAVIOR BY LABELED CATEGORY</p><h2>Flow characteristics</h2></div>
                  <span className="chart-unit">{formatNumber(behavior.total_flows)} train + test flows</span></div>
                <div className="table-wrap">
                  <table><thead><tr><th>Category</th><th>Flows</th><th>Share</th><th>Mean duration</th><th>Mean bytes</th><th>Mean packets</th><th>Common protocols</th><th>Common services</th></tr></thead>
                    <tbody>{behavior.categories.map(category => (
                      <tr key={category.name}>
                        <td className="strong-cell">{category.name}</td><td>{formatNumber(category.count)}</td>
                        <td>{(category.share * 100).toFixed(1)}%</td><td>{category.mean_duration_seconds.toFixed(4)} s</td>
                        <td>{formatNumber(Math.round(category.mean_bytes))}</td><td>{category.mean_packets.toFixed(1)}</td>
                        <td>{category.top_protocols.map(item => item.name).join(", ") || "—"}</td>
                        <td>{category.top_services.map(item => item.name).join(", ") || "—"}</td>
                      </tr>
                    ))}</tbody>
                  </table>
                </div>
              </section>
              <section className="ai-behavior-grid">
                {[["Protocol mix", behavior.protocols], ["Service mix", behavior.services]].map(([title, items]) => {
                  const max = Math.max(1, ...items.map(item => item.count));
                  return <article className="panel ai-behavior-panel" key={title}>
                    <div className="panel-heading"><div><p className="eyebrow">NETWORK PROFILE</p><h2>{title}</h2></div></div>
                    <div className="ai-behavior-bars">{items.map(item => (
                      <div className="ai-behavior-row" key={item.name}>
                        <span>{item.name}</span><div><i style={{ width: `${(item.count / max) * 100}%` }} /></div>
                        <b>{formatNumber(item.count)}</b>
                      </div>
                    ))}</div>
                  </article>;
                })}
              </section>
            </>
          )}
        </>
      )}

      {activeSection === "workflows" && (
        <section className="panel">
          {!trainingResult && <p className="empty-state">Train the models first. This workflow will compare their predictions on the same held-out flow records.</p>}
          {trainingResult && selectedSample && (
            <>
              <div className="panel-heading">
                <div><p className="eyebrow">HELD-OUT FLOW REVIEW</p><h2>Prediction workflow</h2></div>
                <label className="ai-target-select">Test sample
                  <select value={selectedSample.sample_index}
                    onChange={event => setSelectedSampleIndex(event.target.value)}>
                    {trainingResult.sample_predictions.map(sample => (
                      <option key={sample.sample_index} value={sample.sample_index}>Test row {formatNumber(sample.sample_index + 1)}</option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="ai-workflow-steps">
                <span><b>1</b> Load flow features</span><span><b>2</b> Apply training-fitted preprocessing</span>
                <span><b>3</b> Compare classifiers</span><span><b>4</b> Review true label vs prediction</span>
              </div>
              <div className="ai-flow-feature-list">
                {Object.entries(selectedSample.features).map(([name, value]) => (
                  <div key={name}><span>{name.replaceAll("_", " ")}</span><b>{typeof value === "number" ? formatNumber(value) : value}</b></div>
                ))}
                <div><span>Actual label</span><b>{selectedSample.actual}</b></div>
              </div>
              <div className="table-wrap">
                <table><thead><tr><th>Algorithm</th><th>Prediction</th><th>Result</th></tr></thead>
                  <tbody>{trainingResult.models.map(model => {
                    const prediction = selectedSample.predictions[model.id];
                    return <tr key={model.id}>
                      <td className="strong-cell">{model.name}</td><td>{prediction}</td>
                      <td><span className={prediction === selectedSample.actual ? "pill success" : "pill failure"}>
                        {prediction === selectedSample.actual ? "Correct" : "Mismatch"}
                      </span></td>
                    </tr>;
                  })}</tbody>
                </table>
              </div>
            </>
          )}
        </section>
      )}
    </div>
  );
}

/* ─────────────── Main Analysis Page ─────────────── */
function AnalysisPage({ user, isLead, canReport, initialSection }) {
  const [activeSection, setActiveSection] = useState(initialSection);
  const [selectedLabel, setSelectedLabel] = useState("");
  const {
    summary, loading: summaryLoading, fullLoading: fullSummaryLoading,
    error: summaryError, fullError: fullSummaryError,
  } = useDatasetSummary(selectedLabel);

  useEffect(() => { setActiveSection(initialSection); }, [initialSection]);

  const sections = [
    { key: "behavior", label: "Network Behavior", icon: Network },
    { key: "suspicious", label: "Suspicious Activity", icon: ShieldAlert },
    { key: "patterns", label: "Pattern Recognition", icon: TrendingUp },
    { key: "anomaly", label: "Anomaly Classification", icon: ShieldX },
  ];

  return (
    <div className="page-content">
      <section className="welcome-row">
        <div>
          <p className="eyebrow">NETWORK ANALYSIS · SINGLE PAGE</p>
          <h1>Network Security Analysis</h1>
          <p className="muted">Network behavior, suspicious activity, pattern recognition, and anomaly classification.</p>
        </div>
        <span className="date-chip"><span className="status-dot" /> CIC-IDS 2018 · {summary?.scope === "full" ? "full dataset" : "historical analysis"}</span>
      </section>

      {summaryLoading && !summary && <p className="dashboard-loading-note">Preparing a quick dataset preview…</p>}
      {summaryError && <p className="dashboard-error">Could not load the dataset summary: {summaryError}</p>}
      {fullSummaryLoading && <p className="dashboard-loading-note">Showing a quick preview while full-dataset analysis completes.</p>}
      {fullSummaryError && <p className="dashboard-error">Full-dataset summary failed; the preview remains available: {fullSummaryError}</p>}

      {/* Summary Stats */}
      {summary && (
        <section className="stats-grid dataset-stats">
          <Stat icon={Activity} label={summary.scope === "full" ? "Total flows" : "Flows in preview"} value={formatNumber(summary.total_flows)} />
          <Stat icon={Shield} label="Benign Flows" value={formatNumber(summary.benign_flows)} tone="green" />
          <Stat icon={ShieldAlert} label="Threat Flows" value={formatNumber(summary.threat_flows)} tone="amber" />
          <Stat icon={Database} label="Total Data" value={formatBytes(summary.total_bytes)} tone="blue" />
        </section>
      )}

      {/* Section Navigation Tabs */}
      <div className="section-tabs">
        {sections.map(s => (
          <button key={s.key} className={`section-tab ${activeSection === s.key ? "active" : ""}`}
            onClick={() => setActiveSection(s.key)}>
            <s.icon size={16} />{s.label}
          </button>
        ))}
      </div>

      {activeSection === "behavior" && <NetworkBehavior isLead={isLead} />}
      {activeSection === "suspicious" && <SuspiciousActivity user={user} isLead={isLead} canReport={canReport} />}
      {activeSection === "patterns" && <PatternRecognition />}
      {activeSection === "anomaly" && <AnomalyClassification canReport={canReport} />}
    </div>
  );
}

/* ─────────────── Dashboard (original) ─────────────── */
function pageFromLocation() {
  const page = new URLSearchParams(window.location.search).get("page");
  return page === "analysis" || page === "traffic" || page === "prediction" || page === "alerts"
    || page === "analytics" || page === "ai-detection"
    ? page : "dashboard";
}

function analysisSectionFromLocation() {
  const section = new URLSearchParams(window.location.search).get("section");
  return ["behavior", "suspicious", "patterns", "anomaly"].includes(section) ? section : "behavior";
}

function incidentSectionFromLocation() {
  const section = new URLSearchParams(window.location.search).get("section");
  return ["threats", "prioritization", "incidents"].includes(section) ? section : "threats";
}

function analyticsSectionFromLocation() {
  const section = new URLSearchParams(window.location.search).get("section");
  return ["traffic", "reports", "metrics", "trends"].includes(section) ? section : "traffic";
}

function aiDetectionSectionFromLocation() {
  const section = new URLSearchParams(window.location.search).get("section");
  return ["training", "classification", "behavior", "workflows"].includes(section) ? section : "training";
}

function AlertManagementPage({ initialSection = "threats" }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [priorityFilter, setPriorityFilter] = useState("all");
  const [activeSection, setActiveSection] = useState(initialSection);
  const [search, setSearch] = useState("");
  const [edits, setEdits] = useState({});
  const [savingId, setSavingId] = useState(null);
  const [toast, setToast] = useState("");
  const [notificationPermission, setNotificationPermission] = useState(
    typeof window !== "undefined" && "Notification" in window ? window.Notification.permission : "unsupported",
  );
  const seenAlertIds = useRef(null);
  const hasLoadedRef = useRef(false);

  useEffect(() => setActiveSection(initialSection), [initialSection]);

  const loadAlerts = useCallback(async (notifyOnNew = false) => {
    if (hasLoadedRef.current) setRefreshing(true);
    else setLoading(true);
    try {
      const result = await request("/monitoring/alerts");
      const nextIds = new Set(result.alerts.map(alert => alert.id));
      if (notifyOnNew && seenAlertIds.current) {
        const newAlerts = result.alerts.filter(alert => !seenAlertIds.current.has(alert.id));
        if (newAlerts.length) {
          const message = `${newAlerts.length} new threat incident${newAlerts.length === 1 ? "" : "s"} detected.`;
          setToast(message);
          if ("Notification" in window && window.Notification.permission === "granted") {
            new window.Notification("NetShield security alert", { body: message });
          }
          window.setTimeout(() => setToast(""), 5000);
        }
      }
      seenAlertIds.current = nextIds;
      setData(result);
      setError("");
    } catch (reason) {
      setError(reason.message);
    } finally {
      hasLoadedRef.current = true;
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadAlerts();
    const timer = window.setInterval(() => loadAlerts(true), 30_000);
    return () => window.clearInterval(timer);
  }, [loadAlerts]);

  async function enableNotifications() {
    if (!("Notification" in window)) return;
    const permission = await window.Notification.requestPermission();
    setNotificationPermission(permission);
  }

  function editAlert(id, key, value) {
    setEdits(current => ({ ...current, [id]: { ...current[id], [key]: value } }));
  }

  async function saveIncident(alert) {
    const edit = edits[alert.id] || {};
    const status = edit.status ?? alert.status;
    const assignedToId = edit.assignedToId ?? String(alert.assigned_to_id ?? "");
    const resolutionMessage = (edit.resolutionMessage ?? "").trim();
    if (status === "resolved" && alert.status !== "resolved") {
      if (!assignedToId) {
        setError("Select an analyst or team lead before resolving this incident.");
        return;
      }
      if (!resolutionMessage) {
        setError("Add a resolution message for the selected analyst or team lead.");
        return;
      }
    }

    setSavingId(alert.id);
    try {
      await request(`/monitoring/alerts/${alert.id}/incident`, {
        method: "PUT",
        body: JSON.stringify({
          status,
          priority: edit.priority ?? alert.priority,
          assignment: edit.assignedToId === undefined
            ? "keep"
            : assignedToId ? "select_user" : "unassigned",
          assigned_to_id: assignedToId ? Number(assignedToId) : null,
          note: edit.note ?? alert.note,
          resolution_message: resolutionMessage,
        }),
      });
      setEdits(current => {
        const next = { ...current };
        delete next[alert.id];
        return next;
      });
      setToast(`Incident #${alert.id} updated.`);
      window.setTimeout(() => setToast(""), 4000);
      await loadAlerts();
    } catch (reason) {
      setError(`Could not update incident #${alert.id}: ${reason.message}`);
    } finally {
      setSavingId(null);
    }
  }

  const alerts = (data?.alerts || []).filter(alert => {
    const query = search.trim().toLowerCase();
    return !query || [
      alert.label, alert.src_ip, alert.dst_ip, alert.protocol, alert.dst_port, alert.reason,
      alert.assigned_to,
    ].some(value => String(value || "").toLowerCase().includes(query));
  }).sort((a, b) => {
    const statusOrder = { open: 0, investigating: 1, resolved: 2 };
    const priorityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    return statusOrder[a.status] - statusOrder[b.status]
      || priorityOrder[a.priority] - priorityOrder[b.priority]
      || a.id - b.id;
  });

  return (
    <div className="page-content alert-page">
      {toast && <div className="toast-success alert-toast" role="status">{toast}</div>}
      <section className="welcome-row">
        <div>
          <p className="eyebrow">SECURITY OPERATIONS</p>
          <h1>Incident Management</h1>
          <p className="muted">Review every detected threat, set priority, assign ownership, and track investigation status.</p>
        </div>
        <div className="dashboard-actions alert-page-actions">
          <span className="date-chip"><span className="status-dot" /> Auto-refresh · 30 sec</span>
          <button className="btn-ghost notification-button" type="button"
            disabled={notificationPermission === "unsupported" || notificationPermission === "granted"}
            onClick={enableNotifications}>
            <Bell size={15} />
            {notificationPermission === "granted" ? "Desktop notifications on"
              : notificationPermission === "denied" ? "Notifications blocked" : "Enable notifications"}
          </button>
          <button className="icon-button refresh-button" type="button" onClick={() => loadAlerts(true)}
            aria-label="Refresh incidents" title="Refresh incidents" disabled={refreshing}>
            <RefreshCw size={17} className={refreshing ? "spin" : ""} />
          </button>
        </div>
      </section>

      <p className="alert-source-note">
        Live telemetry is not connected. These alerts come from up to 200 suspicious records in the first {formatNumber(data?.scanned)} historical CIC-IDS 2018 flows. The page refreshes every 30 seconds, but the data is not real-time.
      </p>

      {data && (
        <section className="stats-grid alert-stats">
          <Stat icon={AlertTriangle} label="Incidents in queue" value={formatNumber(data.summary.total)} tone="amber" />
          <Stat icon={ShieldAlert} label="High / critical" value={formatNumber(data.summary.high + data.summary.critical)} />
          <Stat icon={Clock3} label="Investigating" value={formatNumber(data.summary.investigating)} tone="blue" />
          <Stat icon={CheckCircle} label="Resolved" value={formatNumber(data.summary.resolved)} tone="green" />
        </section>
      )}

      <nav className="incident-tabs" aria-label="Incident management sections">
        <button type="button" className={activeSection === "threats" ? "incident-tab active" : "incident-tab"}
          aria-pressed={activeSection === "threats"} onClick={() => setActiveSection("threats")}>
          <AlertTriangle size={16} /> Real-Time Threat Alerts
        </button>
        <button type="button" className={activeSection === "prioritization" ? "incident-tab active" : "incident-tab"}
          aria-pressed={activeSection === "prioritization"} onClick={() => setActiveSection("prioritization")}>
          <ShieldAlert size={16} /> Alert Prioritization
        </button>
        <button type="button" className={activeSection === "incidents" ? "incident-tab active" : "incident-tab"}
          aria-pressed={activeSection === "incidents"} onClick={() => setActiveSection("incidents")}>
          <CheckCircle size={16} /> Incident Management
        </button>
      </nav>

      {error && <p className="section-error alert-error" role="alert">{error}</p>}
      {loading && <div className="section-loading"><RefreshCw size={18} className="spin" /> Loading incident data…</div>}

      {!loading && data && activeSection === "threats" && (
        <section className="panel alert-panel">
          <div className="panel-heading alert-heading">
            <div>
              <p className="eyebrow">DETECTION FEED</p>
              <h2>Real-Time Threat Alerts <span className="chart-unit">· {data.source}</span></h2>
            </div>
            <span className="count-chip">{formatNumber(alerts.length)} shown</span>
          </div>
          <div className="alert-filters">
            <input className="filter-input" type="search" aria-label="Search threat alerts"
              placeholder="Search threat, IP, protocol…" value={search}
              onChange={event => setSearch(event.target.value)} />
          </div>
          <div className="table-wrap">
            <table className="alert-table">
              <thead><tr><th>Threat / Observed</th><th>Network flow</th><th>Protocol</th><th>Risk</th><th>Status</th></tr></thead>
              <tbody>
                {alerts.map(alert => {
                  return (
                    <tr key={alert.id}>
                      <td><b className="strong-cell">{alert.label}</b><small className="alert-time">{alert.timestamp || "Time unavailable"}</small></td>
                      <td><span className="mono ip-cell">{alert.src_ip} → {alert.dst_ip}</span>
                        <small className="alert-time">port {alert.dst_port}</small></td>
                      <td>{alert.protocol}</td>
                      <td><span className={`priority-badge priority-${alert.risk === "dangerous" ? "high" : "medium"}`}>{alert.risk}</span></td>
                      <td><span className={`incident-status status-${alert.status}`}>{alert.status}</span></td>
                    </tr>
                  );
                })}
                {!alerts.length && <tr><td colSpan={5} className="empty-state">No threat alerts match this search.</td></tr>}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {!loading && data && activeSection === "prioritization" && (
        <section className="panel alert-panel">
          <div className="panel-heading alert-heading">
            <div>
              <p className="eyebrow">TRIAGE BY SEVERITY</p>
              <h2>Alert Prioritization</h2>
            </div>
            <span className="count-chip">{formatNumber(alerts.filter(alert => priorityFilter === "all" || alert.priority === priorityFilter).length)} shown</span>
          </div>
          <div className="alert-filters">
            <input className="filter-input" type="search" aria-label="Search alerts to prioritize"
              placeholder="Search threat, IP, protocol…" value={search}
              onChange={event => setSearch(event.target.value)} />
            <select className="alert-select" aria-label="Filter by priority"
              value={priorityFilter} onChange={event => setPriorityFilter(event.target.value)}>
              <option value="all">All priorities</option>
              <option value="critical">Critical</option><option value="high">High</option>
              <option value="medium">Medium</option><option value="low">Low</option>
            </select>
          </div>
          <div className="table-wrap">
            <table className="alert-table">
              <thead><tr><th>Threat</th><th>Risk / Reason</th><th>Current priority</th><th>Set priority</th><th>Action</th></tr></thead>
              <tbody>
                {alerts.filter(alert => priorityFilter === "all" || alert.priority === priorityFilter).map(alert => {
                  const edit = edits[alert.id] || {};
                  return (
                    <tr key={alert.id}>
                      <td><b className="strong-cell">{alert.label}</b><small className="alert-time">Incident #{alert.id}</small></td>
                      <td><span className={`priority-badge priority-${alert.risk === "dangerous" ? "high" : "medium"}`}>{alert.risk}</span>
                        <small className="alert-time">{alert.reason}</small></td>
                      <td><span className={`priority-badge priority-${alert.priority}`}>{alert.priority}</span></td>
                      <td><select className={`alert-select priority-${edit.priority ?? alert.priority}`}
                        aria-label={`Priority for alert ${alert.id}`}
                        value={edit.priority ?? alert.priority}
                        onChange={event => editAlert(alert.id, "priority", event.target.value)}>
                        <option value="critical">Critical</option><option value="high">High</option>
                        <option value="medium">Medium</option><option value="low">Low</option>
                      </select></td>
                      <td><button className="btn-action alert-save-button" type="button"
                        disabled={savingId === alert.id} onClick={() => saveIncident(alert)}>
                        <CheckCircle size={14} /> {savingId === alert.id ? "Saving…" : "Save priority"}
                      </button></td>
                    </tr>
                  );
                })}
                {!alerts.some(alert => priorityFilter === "all" || alert.priority === priorityFilter)
                  && <tr><td colSpan={5} className="empty-state">No alerts match this priority filter.</td></tr>}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {!loading && data && activeSection === "incidents" && (
        <section className="panel alert-panel">
          <div className="panel-heading alert-heading">
            <div>
              <p className="eyebrow">INVESTIGATION WORKFLOW</p>
              <h2>Incident Management</h2>
            </div>
            <span className="count-chip">{formatNumber(alerts.filter(alert => statusFilter === "all" || alert.status === statusFilter).length)} shown</span>
          </div>
          <div className="alert-filters">
            <input className="filter-input" type="search" aria-label="Search incidents"
              placeholder="Search threat, IP, protocol…" value={search}
              onChange={event => setSearch(event.target.value)} />
            <select className="alert-select" aria-label="Filter by incident status"
              value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
              <option value="all">All statuses</option>
              <option value="open">Open</option><option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
          <div className="table-wrap">
            <table className="alert-table">
              <thead><tr><th>Incident</th><th>Priority</th><th>Status</th><th>Assigned to</th><th>Resolution message</th><th>Action</th></tr></thead>
              <tbody>
                {alerts.filter(alert => statusFilter === "all" || alert.status === statusFilter).map(alert => {
                  const edit = edits[alert.id] || {};
                  return (
                    <tr key={alert.id}>
                      <td><b className="strong-cell">{alert.label}</b><small className="alert-time">#{alert.id} · {alert.timestamp || "Time unavailable"}</small></td>
                      <td><span className={`priority-badge priority-${edit.priority ?? alert.priority}`}>{edit.priority ?? alert.priority}</span></td>
                      <td><select className="alert-select" aria-label={`Status for incident ${alert.id}`}
                        value={edit.status ?? alert.status}
                        onChange={event => editAlert(alert.id, "status", event.target.value)}>
                        <option value="open">Open</option><option value="investigating">Investigating</option>
                        <option value="resolved">Resolved</option>
                      </select></td>
                      <td>
                        <small className="assigned-name">{alert.assigned_to || "Unassigned"}</small>
                        <select className="alert-select assignment-select" aria-label={`Assignment for incident ${alert.id}`}
                          value={edit.assignedToId ?? String(alert.assigned_to_id ?? "")}
                          onChange={event => editAlert(alert.id, "assignedToId", event.target.value)}>
                          <option value="">Unassigned</option>
                          {alert.assigned_to_id && !data.assignees.some(person => person.id === alert.assigned_to_id) && (
                            <option value={String(alert.assigned_to_id)}>
                              Current assignment: {alert.assigned_to || "Unavailable user"}
                            </option>
                          )}
                          {data.assignees.map(person => (
                            <option key={person.id} value={String(person.id)}>
                              {person.name} ({person.roles.map(role => role === "team_lead" ? "Team Lead" : "Analyst").join(" / ")}) · {person.email}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td><input className="alert-note-input" maxLength={500}
                        aria-label={`Resolution message for incident ${alert.id}`}
                        placeholder="Message to selected person on resolution…"
                        value={edit.resolutionMessage ?? ""}
                        onChange={event => editAlert(alert.id, "resolutionMessage", event.target.value)} /></td>
                      <td><button className="btn-action alert-save-button" type="button"
                        disabled={savingId === alert.id} onClick={() => saveIncident(alert)}>
                        <CheckCircle size={14} /> {savingId === alert.id ? "Saving…" : "Save incident"}
                      </button></td>
                    </tr>
                  );
                })}
                {!alerts.some(alert => statusFilter === "all" || alert.status === statusFilter)
                  && <tr><td colSpan={6} className="empty-state">No incidents match this status filter.</td></tr>}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

function SecurityNotifications({ user, onOpenNotification }) {
  const [permission, setPermission] = useState(
    "Notification" in window ? window.Notification.permission : "unsupported",
  );
  const [popup, setPopup] = useState(null);
  const [error, setError] = useState("");
  const [notifications, setNotifications] = useState([]);
  const [unreadIds, setUnreadIds] = useState(() => new Set());
  const [panelOpen, setPanelOpen] = useState(false);
  const [loadingInbox, setLoadingInbox] = useState(false);
  const cursorRef = useRef(null);
  const storageKey = `netshield-alert-notification-cursor:${user.id}`;

  function mergeNotifications(incoming, markUnread = false) {
    if (!incoming.length) return;
    setNotifications(current => {
      const merged = new Map(current.map(item => [item.id, item]));
      incoming.forEach(item => merged.set(item.id, item));
      return [...merged.values()]
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .slice(0, 30);
    });
    if (markUnread) {
      setUnreadIds(current => new Set([...current, ...incoming.map(item => item.id)]));
    }
  }

  const pollNotifications = useCallback(async () => {
    try {
      if (!cursorRef.current) {
        const savedCursor = window.localStorage.getItem(storageKey);
        cursorRef.current = savedCursor || new Date().toISOString();
        if (!savedCursor) window.localStorage.setItem(storageKey, cursorRef.current);
      }

      const requestStartedAt = new Date().toISOString();
      const result = await request(
        `/monitoring/notifications?since=${encodeURIComponent(cursorRef.current)}`,
      );
      if (result.notifications.length) {
        mergeNotifications(result.notifications, true);
        const newest = result.notifications[result.notifications.length - 1];
        const summary = result.notifications.length === 1
          ? newest.message
          : `${result.notifications.length} security updates. Latest: ${newest.message}`;
        setPopup({ title: newest.title, message: summary, notification: newest });
        if ("Notification" in window && window.Notification.permission === "granted") {
          const desktopNotification = new window.Notification(newest.title, { body: summary });
          desktopNotification.onclick = () => {
            window.focus();
            onOpenNotification(newest);
          };
        }
        window.setTimeout(() => setPopup(null), 8000);
      }

      cursorRef.current = requestStartedAt;
      window.localStorage.setItem(storageKey, requestStartedAt);
      setError("");
    } catch (reason) {
      setError(reason.message);
    }
  }, [onOpenNotification, storageKey]);

  useEffect(() => {
    pollNotifications();
    const timer = window.setInterval(pollNotifications, 30_000);
    return () => window.clearInterval(timer);
  }, [pollNotifications]);

  async function enableNotifications() {
    if (!("Notification" in window)) return;
    try {
      setPermission(await window.Notification.requestPermission());
    } catch (reason) {
      setError(`Could not enable desktop notifications: ${reason.message}`);
    }
  }

  async function toggleInbox() {
    if (panelOpen) {
      setPanelOpen(false);
      return;
    }
    setPanelOpen(true);
    setUnreadIds(new Set());
    setLoadingInbox(true);
    try {
      const result = await request("/monitoring/notifications");
      mergeNotifications(result.notifications);
      setError("");
    } catch (reason) {
      setError(reason.message);
    } finally {
      setLoadingInbox(false);
    }
  }

  function openNotification(notification) {
    setUnreadIds(current => {
      const next = new Set(current);
      next.delete(notification.id);
      return next;
    });
    setPopup(null);
    setPanelOpen(false);
    onOpenNotification(notification);
  }

  return (
    <div className="notification-center">
      <button className={`icon-button notification-toggle ${permission === "granted" ? "enabled" : ""}`}
        type="button" onClick={toggleInbox} aria-expanded={panelOpen} aria-controls="security-notification-inbox"
        aria-label={`Open notifications${unreadIds.size ? `, ${unreadIds.size} unread` : ""}`}
        title="Open security notifications">
        <Bell size={18} />
        {unreadIds.size > 0
          ? <span className="notification-badge">{unreadIds.size > 9 ? "9+" : unreadIds.size}</span>
          : permission === "granted" && <span className="notification-enabled-dot" />}
      </button>
      {error && <span className="notification-error" role="status" title={error}>Security notifications unavailable</span>}
      {panelOpen && (
        <section className="notification-inbox" id="security-notification-inbox" aria-label="Security notifications">
          <div className="notification-inbox-heading">
            <div><b>Security notifications</b><small>Recent incidents and report updates</small></div>
            <button type="button" aria-label="Close notifications" onClick={() => setPanelOpen(false)}>×</button>
          </div>
          <div className="notification-permission">
            <span>{permission === "granted" ? "Desktop popups enabled"
              : permission === "denied" ? "Popups blocked in browser settings"
                : permission === "unsupported" ? "Desktop popups unavailable"
                  : "Enable desktop popups for new security events"}</span>
            {permission === "default" && (
              <button type="button" onClick={enableNotifications}>Enable</button>
            )}
          </div>
          {error && <p className="notification-inbox-error" role="alert">{error}</p>}
          {loadingInbox && <p className="notification-inbox-empty">Checking recent notifications…</p>}
          {!loadingInbox && notifications.length === 0 && (
            <p className="notification-inbox-empty">No recent notifications. High/critical incidents and reviewed reports will appear here.</p>
          )}
          <div className="notification-list">
            {notifications.map(notification => (
              <button key={notification.id} type="button"
                className={`notification-item ${unreadIds.has(notification.id) ? "unread" : ""}`}
                onClick={() => openNotification(notification)}>
                <span className="notification-item-icon"><Bell size={15} /></span>
                <span className="notification-item-content">
                  <b>{notification.title}</b><span>{notification.message}</span>
                  <small>{new Date(notification.created_at).toLocaleString()}</small>
                </span>
                {unreadIds.has(notification.id) && <i>New</i>}
              </button>
            ))}
          </div>
        </section>
      )}
      {popup && createPortal(
        <div className="security-notification-popup" role="status">
          <Bell size={17} />
          <button type="button" className="notification-popup-content"
            onClick={() => openNotification(popup.notification)}>
            <b>{popup.title}</b><span>{popup.message}</span>
          </button>
          <button type="button" aria-label="Dismiss notification" onClick={() => setPopup(null)}>×</button>
        </div>,
        document.body,
      )}
    </div>
  );
}

function Dashboard({ data, onLogout }) {
  const { user, nav, teams, stats, events, actions, roles } = data;
  const [selectedLabel, setSelectedLabel] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);
  const [currentPage, setCurrentPage] = useState(pageFromLocation);
  const [analysisSection, setAnalysisSection] = useState(analysisSectionFromLocation);
  const [incidentSection, setIncidentSection] = useState(incidentSectionFromLocation);
  const [analyticsSection, setAnalyticsSection] = useState(analyticsSectionFromLocation);
  const [aiDetectionSection, setAIDetectionSection] = useState(aiDetectionSectionFromLocation);
  const {
    summary, loading: summaryLoading, fullLoading: fullSummaryLoading,
    error: summaryError, fullError: fullSummaryError,
  } = useDatasetSummary(selectedLabel, refreshKey, currentPage === "dashboard");

  const isLead = roles.includes("Team Lead / Supervisor") || roles.includes("Administrator");
  const canReport = roles.includes("Security Analyst");

  useEffect(() => {
    function syncPageFromLocation() {
      setCurrentPage(pageFromLocation());
      setAnalysisSection(analysisSectionFromLocation());
      setIncidentSection(incidentSectionFromLocation());
      setAnalyticsSection(analyticsSectionFromLocation());
      setAIDetectionSection(aiDetectionSectionFromLocation());
    }

    window.addEventListener("popstate", syncPageFromLocation);
    return () => window.removeEventListener("popstate", syncPageFromLocation);
  }, []);

  const navigateToPage = useCallback((page, section) => {
    const url = new URL(window.location.href);
    url.pathname = "/";
    url.searchParams.delete("page");
    url.searchParams.delete("section");
    if (page !== "dashboard") url.searchParams.set("page", page);
    if (page === "analysis" || page === "alerts" || page === "analytics" || page === "ai-detection") {
      const defaultSection = page === "analysis" ? "behavior"
        : page === "alerts" ? "threats"
          : page === "ai-detection" ? "training" : "traffic";
      const nextSection = section || defaultSection;
      url.searchParams.set("section", nextSection);
      if (page === "analysis") setAnalysisSection(nextSection);
      else if (page === "alerts") setIncidentSection(nextSection);
      else if (page === "analytics") setAnalyticsSection(nextSection);
      else setAIDetectionSection(nextSection);
    }
    window.history.pushState({}, "", `${url.pathname}${url.search}`);
    setCurrentPage(page);
  }, []);

  useEffect(() => {
    if (currentPage === "alerts" && !isLead) navigateToPage("dashboard");
  }, [currentPage, isLead, navigateToPage]);

  const openSecurityNotification = useCallback(
    notification => notification.kind === "incident_assigned" || notification.kind === "incident_resolved"
      ? navigateToPage("alerts", "incidents")
      : navigateToPage("analysis", "suspicious"),
    [navigateToPage],
  );

  // Intercept nav clicks to handle SPA navigation
  function handleNavClick(e, href) {
    if (href === "/monitoring/analysis") { e.preventDefault(); navigateToPage("analysis"); return; }
    if (href === "/monitoring/analytics-dashboard") { e.preventDefault(); navigateToPage("analytics"); return; }
    if (href === "/monitoring/traffic") { e.preventDefault(); navigateToPage("traffic"); return; }
    if (href === "/monitoring/prediction") { e.preventDefault(); navigateToPage("prediction"); return; }
    if (href === "/monitoring/ai-detection") { e.preventDefault(); navigateToPage("ai-detection"); return; }
    if (href === "/monitoring/alerts") { e.preventDefault(); navigateToPage("alerts"); return; }
    if (href === "/dashboard") { e.preventDefault(); navigateToPage("dashboard"); return; }
  }

  const firstName = user.name.trim().split(/\s+/)[0] || user.name;

  const navIconFor = label => label.includes("Team") ? Users : label.includes("Activity") ? Activity
    : label.includes("Incident") || label.includes("Alert") ? ShieldAlert : label.includes("User") ? CircleUserRound
      : label.includes("Audit") ? ShieldAlert : label.includes("Analysis") ? Network
        : label.includes("Analytics") ? TrendingUp : label.includes("Traffic") ? Globe
          : label.includes("AI Detection") ? Zap : label.includes("Prediction") ? Gauge : Boxes;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="/" aria-label="NetShield AI home">
          <span className="brand-mark"><Shield size={20} /></span>
          <span><b>NetShield</b><small>AI SECURITY PLATFORM</small></span>
        </a>
        <p className="nav-caption">WORKSPACE</p>
        <nav>
          {nav.map(item => {
            const Icon = navIconFor(item.label);
            const isActive = (item.href === "/dashboard" && currentPage === "dashboard")
              || (item.href === "/monitoring/analytics-dashboard" && currentPage === "analytics")
              || (item.href === "/monitoring/analysis" && currentPage === "analysis")
              || (item.href === "/monitoring/traffic" && currentPage === "traffic")
              || (item.href === "/monitoring/prediction" && currentPage === "prediction")
              || (item.href === "/monitoring/ai-detection" && currentPage === "ai-detection")
              || (item.href === "/monitoring/alerts" && currentPage === "alerts");
            return (
              <a className={isActive ? "nav-link active" : "nav-link"} href={item.href}
                key={item.href} onClick={e => handleNavClick(e, item.href)}>
                <Icon size={18} /><span>{item.label}</span>
                {item.href !== "/dashboard" && item.href !== "/monitoring/analytics-dashboard" && item.href !== "/monitoring/analysis" && item.href !== "/monitoring/traffic"
                  && item.href !== "/monitoring/prediction" && item.href !== "/monitoring/ai-detection" && item.href !== "/monitoring/alerts"
                  && <ArrowUpRight size={15} className="nav-arrow" />}
              </a>
            );
          })}
        </nav>
        <div className="sidebar-note">
          <span className="status-dot" />
          <div><b>Dataset ready</b><small>{currentPage === "ai-detection" ? "UNSW-NB15 benchmark" : "Full CIC-IDS 2018 CSV"}</small></div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumbs">
            Workspace <span>/</span>
            {currentPage === "dashboard" && "Overview"}
            {currentPage === "analytics" && "Analytics Dashboard"}
            {currentPage === "analysis" && "Network Analysis"}
            {currentPage === "traffic" && "Traffic Monitor"}
            {currentPage === "prediction" && "Intrusion Prediction"}
            {currentPage === "ai-detection" && "AI Detection Module"}
            {currentPage === "alerts" && "Incident Management"}
          </div>
          <div className="account">
            <div className="avatar">{user.name.trim().charAt(0).toUpperCase()}</div>
            <div className="account-name"><b>{user.name}</b><small>{data.role_label}</small></div>
            {(canReport || isLead) && <SecurityNotifications user={user}
              onOpenNotification={openSecurityNotification} />}
            <button className="icon-button" onClick={onLogout} aria-label="Log out" title="Log out"><LogOut size={18} /></button>
          </div>
        </header>

        {/* ── Dashboard Page ── */}
        {currentPage === "dashboard" && (
          <div className="page-content">
            <section className="welcome-row">
              <div>
                <p className="eyebrow">SECURITY OVERVIEW</p>
                <h1>Good to see you, {firstName}</h1>
                <p className="muted">Here's a summary of your network monitoring workspace.</p>
              </div>
              <div className="dashboard-actions">
                <span className="date-chip"><span className="status-dot" /> CIC-IDS 2018 · {summary?.scope === "full" ? "full dataset" : "historical data"}</span>
                <button className="icon-button refresh-button" type="button" onClick={() => setRefreshKey(k => k + 1)}
                  aria-label="Refresh" title="Refresh"><RefreshCw size={17} /></button>
              </div>
            </section>

            {stats && (
              <section className="stats-grid">
                <Stat icon={Users} label="Total users" value={formatNumber(stats.total_users)} />
                <Stat icon={CircleUserRound} label="Active users" value={formatNumber(stats.active_users)} tone="green" />
                <Stat icon={Boxes} label="Teams" value={formatNumber(stats.teams)} tone="blue" />
                <Stat icon={ShieldAlert} label="Failed logins (24h)" value={formatNumber(stats.failed_logins_24h)} tone="amber" />
              </section>
            )}

            {summaryError && <p className="dashboard-error">Could not load charts: {summaryError}</p>}
            {summaryLoading && !summary && !summaryError && (
              <p className="dashboard-loading-note">Preparing a quick overview from the first 50,000 CIC-IDS records…</p>
            )}
            {fullSummaryLoading && (
              <p className="dashboard-loading-note">Showing the quick preview while full-dataset analysis completes. Charts and totals will update automatically.</p>
            )}
            {fullSummaryError && (
              <p className="dashboard-error">Full-dataset analysis failed; the preview remains available: {fullSummaryError}</p>
            )}
            {summary && (
              <section className="stats-grid dataset-stats">
                <Stat icon={Activity} label={summary.scope === "full" ? "Total dataset flows" : "Flows in preview"} value={formatNumber(summary.total_flows)} />
                <Stat icon={Shield} label="Benign flows" value={formatNumber(summary.benign_flows)} tone="green" />
                <Stat icon={ShieldAlert} label="Non-benign flows" value={formatNumber(summary.threat_flows)} tone="amber" />
                <Stat icon={Database} label="Observed bytes" value={formatBytes(summary.total_bytes)} tone="blue" />
              </section>
            )}

            {summary && selectedLabel && (
              <div className="chart-filter-note">
                Showing <b>{selectedLabel}</b> flows.
                <button type="button" onClick={() => setSelectedLabel("")}>Show all labels</button>
              </div>
            )}

            <section className="analytics-grid" aria-busy={summaryLoading}>
              <article className="analytics-panel trend-panel">
                <div className="analytics-heading">
                  <div><p className="eyebrow">FLOW VOLUME</p><h2>Traffic over time</h2></div>
                  <span className="chart-unit">Flows per hour</span>
                </div>
                <div className="chart-key">
                  <span><i className="key-benign" /> Benign</span>
                  <span><i className="key-threat" /> Non-benign</span>
                </div>
                <TrendChart points={summary?.trend ?? []} loading={summaryLoading && !summary} error={Boolean(summaryError && !summary)} />
              </article>
              <article className="analytics-panel distribution-panel">
                <div className="analytics-heading">
                  <div><p className="eyebrow">CLASSIFICATION</p><h2>Label distribution</h2></div>
                  <span className="chart-unit">Click a label to filter</span>
                </div>
                <LabelChart labels={summary?.labels ?? []} selected={selectedLabel} onSelect={setSelectedLabel}
                  loading={summaryLoading && !summary} error={Boolean(summaryError && !summary)} />
              </article>
            </section>

            {/* Quick links to new sections */}
            <div className="quick-links">
              <button className="quick-link-card" onClick={() => navigateToPage("analysis")}>
                <Network size={24} />
                <div><b>Network Analysis</b><span>4 sections: behavior, suspicious activity, patterns, and anomaly classification</span></div>
                <ArrowUpRight size={16} />
              </button>
              <button className="quick-link-card" onClick={() => navigateToPage("traffic")}>
                <Globe size={24} />
                <div><b>Traffic Monitor</b><span>Total packets, bytes, top IPs, in/out direction, filters</span></div>
                <ArrowUpRight size={16} />
              </button>
            </div>

            <section className="content-grid">
              <article className="panel profile-panel">
                <div className="panel-heading"><div><p className="eyebrow">YOUR ACCOUNT</p><h2>Profile</h2></div>
                  <CircleUserRound className="heading-icon" size={21} /></div>
                <div className="profile-identity">
                  <div className="avatar large">{user.name.trim().charAt(0).toUpperCase()}</div>
                  <div><b>{user.name}</b><span>{user.email}</span></div>
                </div>
                <dl className="profile-list">
                  <div><dt>Role</dt><dd>{roles.join(", ")}</dd></div>
                  <div><dt>Account status</dt><dd><span className="pill success">{user.status}</span></dd></div>
                  <div><dt>Member since</dt><dd>{user.member_since}</dd></div>
                  <div><dt>Last sign-in</dt><dd>{user.last_login}</dd></div>
                </dl>
              </article>
              <article className="panel actions-panel">
                <div className="panel-heading"><div><p className="eyebrow">ACCESS</p><h2>Your capabilities</h2></div>
                  <Shield className="heading-icon" size={21} /></div>
                <ul className="action-list">
                  {actions.map(a => <li key={a}><span className="check-mark">✓</span>{a}</li>)}
                </ul>
              </article>
            </section>

            <section className="panel">
              <div className="panel-heading"><div><p className="eyebrow">TEAM ACCESS</p>
                <h2>{stats ? "All teams" : "Your teams"}</h2></div>
                <span className="count-chip">{teams.length} {teams.length === 1 ? "team" : "teams"}</span></div>
              {teams.length ? (
                <div className="table-wrap"><table>
                  <thead><tr><th>Team</th><th>Description</th><th>Members</th>
                    {data.can_see_members && <th>Roster</th>}</tr></thead>
                  <tbody>{teams.map(team => <tr key={team.name}>
                    <td className="strong-cell">{team.name}</td><td>{team.description || "—"}</td>
                    <td>{team.member_count}</td>
                    {data.can_see_members && <td><div className="roster">
                      {team.members.map(m => <span className="member-chip" key={m.name}>{m.name}</span>)}
                    </div></td>}
                  </tr>)}</tbody>
                </table></div>
              ) : <p className="empty-state">You haven't been assigned to a team yet.</p>}
            </section>

            {events && <section className="panel">
              <div className="panel-heading"><div><p className="eyebrow">SECURITY TRAIL</p><h2>Recent activity</h2></div>
                <a className="text-link" href="/admin/audit-logs">View audit logs <ArrowUpRight size={15} /></a></div>
              <div className="table-wrap"><table>
                <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Result</th></tr></thead>
                <tbody>{events.map((ev, i) => <tr key={`${ev.time}-${i}`}>
                  <td>{ev.time}</td><td>{ev.actor}</td><td>{ev.action}</td>
                  <td><span className={`pill ${ev.status === "success" ? "success" : "failure"}`}>{ev.status}</span></td>
                </tr>)}</tbody>
              </table></div>
            </section>}

            <footer className="footer-note">NetShield AI <span>·</span> {summary?.scope === "full" ? "Charts use the full historical CSV and do not represent live traffic." : "A 50,000-record preview displays while full historical analysis completes."}</footer>
          </div>
        )}

        {currentPage === "analysis" && <AnalysisPage user={user} isLead={isLead} canReport={canReport}
          initialSection={analysisSection} />}
        {currentPage === "analytics" && <AnalyticsDashboard initialSection={analyticsSection}
          refreshKey={refreshKey} onRefresh={() => setRefreshKey(key => key + 1)}
          onSectionChange={section => navigateToPage("analytics", section)} />}
        {currentPage === "traffic" && <TrafficMonitor />}
        {currentPage === "prediction" && <IntrusionPredictionPage />}
        {currentPage === "ai-detection" && <AIDetectionModule initialSection={aiDetectionSection}
          onSectionChange={section => navigateToPage("ai-detection", section)} />}
        {currentPage === "alerts" && <AlertManagementPage initialSection={incidentSection} />}
      </main>
    </div>
  );
}

/* ─────────────── App Root ─────────────── */
export default function App() {
  const [dashboard, setDashboard] = useState(null);
  const [checking, setChecking] = useState(true);
  const [error, setError] = useState("");

  async function loadDashboard() {
    const result = await request("/dashboard");
    setDashboard(result);
    setError("");
  }

  useEffect(() => {
    let active = true;
    request("/auth/me")
      .then(() => request("/dashboard"))
      .then(result => { if (active) setDashboard(result); })
      .catch(() => { if (active) setDashboard(null); })
      .finally(() => { if (active) setChecking(false); });
    return () => { active = false; };
  }, []);

  async function logout() {
    try { await request("/auth/logout", { method: "POST" }); setDashboard(null); }
    catch (r) { setError(r.message); }
  }

  if (checking) return <main className="loading-screen">Loading your secure workspace…</main>;
  if (dashboard) return <><Dashboard data={dashboard} onLogout={logout} />{error && <div className="toast-error">{error}</div>}</>;
  return <Login onLogin={loadDashboard} />;
}
