import { useEffect, useState } from "react";
import { useAuth } from "../../context/AuthContext";
import { createReport, decideReport, getReportTeams, getReports, getSuspicious } from "../../api/anomaly";
import { formatBytes, formatDateTime, formatNumber, getErrorMessage } from "../monitoring/format";
import { CATEGORY_LABELS } from "./config";
import {
  Card, DataTable, Donut, ErrorBanner, LevelBadge, Modal, Note, ScopeBadge, usePolled,
} from "./ui";

const COMPOSITION_COLORS = { new_ips: "#20C5F5", port_sweeps: "#F87171", host_fanouts: "#FBBF24", access_denials: "#A78BFA" };

/* ---------------------------------------------------------------- report modal */

function ReportModal({ target, hours, onClose, onDone }) {
  const [teams, setTeams] = useState([]);
  const [teamId, setTeamId] = useState("");
  const [title, setTitle] = useState(target.title);
  const [description, setDescription] = useState(target.description);
  const [error, setError] = useState("");
  const [loadingTeams, setLoadingTeams] = useState(true);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    getReportTeams()
      .then((res) => {
        const list = res.data.teams || [];
        setTeams(list);
        const first = list.find((t) => t.has_team_lead);
        if (first) setTeamId(String(first.id));
      })
      .catch((err) => setError(getErrorMessage(err)))
      .finally(() => setLoadingTeams(false));
  }, []);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await createReport({
        finding_id: target.finding_id,
        team_id: Number(teamId),
        title: title.trim(),
        description: description.trim(),
        hours: Number(hours),
      });
      onDone();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal eyebrow="Analyst escalation" title="Report suspicious activity" onClose={onClose}>
      {error && <Note tone="danger">{error}</Note>}
      <form onSubmit={submit}>
        <label className="an-field">
          Assigned team
          <select className="an-select" style={{ width: "100%" }} value={teamId} onChange={(e) => setTeamId(e.target.value)} required>
            <option value="" disabled>
              {loadingTeams ? "Loading teams…" : "Choose a team"}
            </option>
            {teams.map((t) => (
              <option key={t.id} value={t.id} disabled={!t.has_team_lead}>
                {t.name}
                {t.has_team_lead ? ` (lead: ${t.team_leads.join(", ")})` : " (no team lead)"}
              </option>
            ))}
          </select>
        </label>
        {!loadingTeams && teams.length === 0 && (
          <Note tone="warn">You are not a member of any team. Ask an administrator to add you to one.</Note>
        )}
        <label className="an-field">
          Report title
          <input className="an-input" value={title} onChange={(e) => setTitle(e.target.value)} minLength={5} maxLength={200} required />
        </label>
        <label className="an-field">
          Activity description
          <textarea className="an-textarea" value={description} onChange={(e) => setDescription(e.target.value)} minLength={10} maxLength={2000} required />
        </label>
        <div className="mono" style={{ color: "#8DA6CA" }}>
          Source IP: {target.source_ip || "—"} · Destination IP: {target.target_ip || "—"}
        </div>
        <div className="an-modal-foot">
          <button type="button" className="an-btn an-btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="an-btn an-btn-good" disabled={busy || !teamId}>
            {busy ? "Sending…" : "Send to team lead"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/* ---------------------------------------------------------------- decision modal */

function DecisionModal({ report, decision, onClose, onDone }) {
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const dismissing = decision === "dismissed";

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await decideReport(report.id, { decision, note: note.trim() || null });
      onDone();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal eyebrow="Team-lead decision" title={dismissing ? "Dismiss report" : "Take action"} onClose={onClose}>
      <p style={{ marginTop: 0, color: "#AFC4E5", fontSize: 13 }}>
        <strong style={{ color: "#fff" }}>{report.title}</strong>
        <br />
        Risk {report.risk_score}/100 ({report.risk_level})
      </p>
      {error && <Note tone="danger">{error}</Note>}
      <form onSubmit={submit}>
        <label className="an-field">
          {dismissing ? "Reason for dismissing (required)" : "Action taken (optional)"}
          <textarea
            className="an-textarea"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            maxLength={1000}
            required={dismissing}
            minLength={dismissing ? 5 : 0}
            placeholder={dismissing ? "e.g. Known maintenance account, expected traffic." : "e.g. Blocked the address on the firewall."}
          />
        </label>
        <div className="an-modal-foot">
          <button type="button" className="an-btn an-btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className={`an-btn ${dismissing ? "an-btn-ghost" : "an-btn-good"}`} disabled={busy}>
            {busy ? "Saving…" : dismissing ? "Dismiss" : "Confirm action"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/* ---------------------------------------------------------------- the tab */

export default function SuspiciousTab({ hours, tick, onChanged }) {
  const { hasRole } = useAuth();
  const canReport = hasRole("administrator", "security_analyst");

  const [reportTarget, setReportTarget] = useState(null);
  const [decision, setDecision] = useState(null); // { report, decision }
  const [statusFilter, setStatusFilter] = useState("");
  const [message, setMessage] = useState("");

  const main = usePolled(() => getSuspicious(Number(hours)), [hours, tick], 20000);
  const reports = usePolled(() => getReports({ status: statusFilter || undefined }), [statusFilter, tick], 20000);

  const d = main.data;

  const afterChange = (text) => {
    setReportTarget(null);
    setDecision(null);
    setMessage(text);
    onChanged();
    reports.reload();
  };

  const reportButton = (target) =>
    canReport ? (
      <button className="an-btn an-btn-ghost an-btn-small" onClick={() => setReportTarget(target)}>
        Report to team lead
      </button>
    ) : (
      <span style={{ color: "#8DA6CA", fontSize: 12 }}>View only</span>
    );

  const composition = d
    ? [
        { label: "First-seen IPs", value: d.composition.new_ips, color: COMPOSITION_COLORS.new_ips },
        { label: "Port sweeps", value: d.composition.port_sweeps, color: COMPOSITION_COLORS.port_sweeps },
        { label: "Host fan-out", value: d.composition.host_fanouts, color: COMPOSITION_COLORS.host_fanouts },
        { label: "Access denials", value: d.composition.access_denials, color: COMPOSITION_COLORS.access_denials },
      ]
    : [];

  const ipColumns = [
    { label: "IP address", render: (r) => <span className="mono">{r.ip_address}</span> },
    { label: "Scope", render: (r) => <ScopeBadge scope={r.scope} /> },
    { label: "First seen", render: (r) => formatDateTime(r.first_seen_at) },
    { label: "Source obs.", align: "right", render: (r) => formatNumber(r.source_observations) },
    { label: "Destination obs.", align: "right", render: (r) => formatNumber(r.destination_observations) },
    { label: "Observed bytes", align: "right", render: (r) => formatBytes(r.observed_bytes) },
    {
      label: "Action",
      render: (r) =>
        reportButton({
          finding_id: `new_ip:${r.ip_address}`,
          title: `New IP address observed: ${r.ip_address}`,
          description:
            `${r.ip_address} (${r.scope}) was first seen at ${formatDateTime(r.first_seen_at)} with ` +
            `${formatNumber(r.source_observations + r.destination_observations)} packets (${formatBytes(r.observed_bytes)}). ` +
            "Please review whether this endpoint is expected.",
          source_ip: r.ip_address,
          target_ip: null,
        }),
    },
  ];

  const accessColumns = [
    { label: "Actor", render: (r) => r.actor_name || (r.actor_id ? `User #${r.actor_id}` : "Unknown") },
    { label: "Role", render: (r) => r.actor_role || "—" },
    { label: "Client IP", render: (r) => <span className="mono">{r.client_ip || "—"}</span> },
    { label: "Protected endpoint", render: (r) => <span className="mono">{r.protected_endpoint}</span> },
    { label: "Attempts", align: "right", render: (r) => r.attempts },
    { label: "Required roles", render: (r) => r.required_roles || "—" },
    { label: "Last attempt", render: (r) => formatDateTime(r.last_attempt) },
    {
      label: "Action",
      render: (r) =>
        reportButton({
          finding_id: `access_denied:${r.actor_id ?? "None"}:${r.protected_endpoint}`,
          title: `${r.attempts > 1 ? "Repeated access denials" : "Access denied"} at ${r.protected_endpoint}`.slice(0, 200),
          description:
            `A user with role '${r.actor_role || "unknown"}' was refused ${r.attempts} time(s) at ` +
            `${r.protected_endpoint} from ${r.client_ip || "an unknown address"}. ` +
            (r.likely_mistake ? "A single denial is often a mistake; please verify with the user." : "Please review whether this access was expected."),
          source_ip: r.client_ip,
          target_ip: null,
        }),
    },
  ];

  const reportColumns = [
    { label: "Report", render: (r) => <span title={r.description}>{r.title}</span> },
    { label: "Team", render: (r) => r.assigned_team?.name || "—" },
    { label: "Risk", render: (r) => <><LevelBadge level={r.risk_level} /> {r.risk_score}/100</> },
    { label: "Status", render: (r) => <span className={`an-badge an-status-${r.status}`}>{r.status.replace("_", " ").toUpperCase()}</span> },
    { label: "Reported by", render: (r) => r.reported_by?.name || "—" },
    { label: "Created", render: (r) => formatDateTime(r.created_at) },
    { label: "Decision", className: "wrap", render: (r) => (r.decided_by?.name ? `${r.decided_by.name}: ${r.decision_note || "—"}` : "—") },
    {
      label: "Action",
      render: (r) =>
        r.can_decide ? (
          <span className="an-actions">
            <button className="an-btn an-btn-good an-btn-small" onClick={() => setDecision({ report: r, decision: "action_taken" })}>
              Take action
            </button>
            <button className="an-btn an-btn-ghost an-btn-small" onClick={() => setDecision({ report: r, decision: "dismissed" })}>
              Dismiss
            </button>
          </span>
        ) : (
          "—"
        ),
    },
  ];

  return (
    <div>
      {message && (
        <Note tone="info">
          <span className="an-row">
            <span>{message}</span>
            <button className="an-btn an-btn-ghost an-btn-small" onClick={() => setMessage("")}>
              Dismiss
            </button>
          </span>
        </Note>
      )}
      <ErrorBanner message={main.error} onRetry={main.reload} />
      {d && <Note tone="info">{d.note}</Note>}

      <div className="an-grid an-grid-2">
        <Card title="Suspicious-signal composition" subtitle="Counts from first-seen observations, RBAC denial groups and the analyst review queue.">
          <Donut items={composition} />
        </Card>
        <Card title="Alert review" subtitle="Highest-risk traffic patterns. An alert is a reason to investigate, not a confirmed attack.">
          {d?.alerts?.length ? (
            d.alerts.slice(0, 4).map((a) => (
              <div className="an-alert" key={a.id}>
                <div className="an-row">
                  <h4>{a.classification}</h4>
                  <span>
                    <LevelBadge level={a.risk_level} /> {a.risk_score}/100
                  </span>
                </div>
                <p>{a.summary}</p>
                <div className="an-kv">
                  <div><span>Source IP</span><strong className="mono">{a.source_ip}</strong></div>
                  <div><span>Target IP</span><strong className="mono">{a.target_ip || "multiple hosts"}</strong></div>
                  <div>
                    <span>{a.category === "port_sweep" ? "Destination ports" : "Destination IPs"}</span>
                    <strong>{a.evidence.unique_destination_ports ?? a.evidence.unique_destination_ips}</strong>
                  </div>
                  <div><span>Observation window</span><strong>{a.evidence.observation_seconds} seconds · {a.evidence.packet_count} observations</strong></div>
                </div>
                {reportButton({
                  finding_id: a.id,
                  title: `${a.classification} from ${a.source_ip}`.slice(0, 200),
                  description: a.summary,
                  source_ip: a.source_ip,
                  target_ip: a.target_ip,
                })}
              </div>
            ))
          ) : (
            <p className="an-empty">No port-sweep or fan-out alerts in this window.</p>
          )}
        </Card>
      </div>

      <Card title="Newly observed IP addresses" subtitle="First occurrence in the locally retained packet history." right={<span className="an-badge">{d?.new_ips?.count ?? 0} records</span>}>
        <DataTable columns={ipColumns} rows={d?.new_ips?.items} rowKey={(r) => r.ip_address} empty={main.loading ? "Loading…" : "No new IP addresses in this window."} />
        {d?.new_ips?.note && <p className="an-footnote">{d.new_ips.note}</p>}
      </Card>

      <Card title="Unauthorized access attempts" subtitle="Requests rejected by the existing role-based access controls." right={<span className="an-badge">{d?.access_attempts?.count ?? 0} groups</span>}>
        <DataTable
          columns={accessColumns}
          rows={d?.access_attempts?.items}
          rowKey={(r) => `${r.actor_id}|${r.client_ip}|${r.protected_endpoint}`}
          empty={main.loading ? "Loading…" : "No role-based access denials recorded in this window."}
        />
      </Card>

      <Card
        title="Analyst reports and team-lead decisions"
        subtitle="Team-scoped suspicious-activity reporting workflow."
        right={
          <select className="an-select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All statuses</option>
            <option value="pending">Pending</option>
            <option value="action_taken">Action taken</option>
            <option value="dismissed">Dismissed</option>
          </select>
        }
      >
        <ErrorBanner message={reports.error} onRetry={reports.reload} />
        <DataTable columns={reportColumns} rows={reports.data?.items} rowKey={(r) => r.id} empty={reports.loading ? "Loading…" : "No reports yet."} />
        {reports.data && (
          <p className="an-footnote">
            {reports.data.summary.pending} pending · {reports.data.summary.action_taken} action taken · {reports.data.summary.dismissed} dismissed
          </p>
        )}
      </Card>

      {reportTarget && (
        <ReportModal target={reportTarget} hours={hours} onClose={() => setReportTarget(null)} onDone={() => afterChange("Report sent to the team lead.")} />
      )}
      {decision && (
        <DecisionModal report={decision.report} decision={decision.decision} onClose={() => setDecision(null)} onDone={() => afterChange("Decision saved.")} />
      )}
    </div>
  );
}