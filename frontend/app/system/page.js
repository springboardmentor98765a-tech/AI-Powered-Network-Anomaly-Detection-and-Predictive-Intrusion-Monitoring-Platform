// NetShield AI — Weeks 7 & 8: model validation, performance and deployment status
// Developed by Krish | SKK Projects
"use client";
import AppShell from "@/components/AppShell";
import { Empty, ErrorNote, LiveIndicator, Panel, Stat } from "@/components/ui";
import { api, fmtDateTime } from "@/lib/api";
import { usePolling } from "@/lib/usePolling";

const pct = (v) => (v === null || v === undefined ? "—" : `${(v * 100).toFixed(1)}%`);
const ms = (v) => `${Number(v).toFixed(1)} ms`;

function uptime(seconds) {
  if (seconds < 3600) return `${Math.max(1, Math.round(seconds / 60))} min`;
  return `${Math.floor(seconds / 3600)} h ${Math.round((seconds % 3600) / 60)} min`;
}

export default function SystemPage() {
  const check = usePolling(() => api("/api/detection/validation"), 60000);
  const perf = usePolling(() => api("/api/system/performance"), 5000);
  const v = check.data;
  const p = perf.data;
  const b = p?.benchmark;

  return (
    <AppShell title="Testing & performance" actions={<LiveIndicator label="Updates every 5 seconds" />}>
      <div className="space-y-4">
      <ErrorNote message={check.error || perf.error} />

      <div className="soc-section-label">Is the AI right on traffic it has never seen?</div>
      <p className="text-sm text-muted">
        Real CICIDS2017 flows were kept out of training. The AI in use judges each one, and its answer is compared with the correct one.
      </p>
      {!v ? !check.error && <Empty>Loading validation…</Empty> : v.flows === 0 ? (
        <Empty>No validation flows yet. Train the models on CICIDS2017 first.</Empty>
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <Stat label="Flows checked" value={v.flows} hint="Kept out of training" />
            <Stat label="AI was right" value={pct(v.accuracy)} tone="signal" hint="Exact type of traffic" />
            <Stat label="Attacks caught" value={pct(v.detection_rate)} tone="low" hint="Threat detection rate" />
            <Stat label="False alarms" value={pct(v.false_positive_rate)} tone="medium" hint="Normal flows wrongly flagged" />
          </div>
          <Panel title="Result per traffic type">
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>Real type</th><th>Flows</th><th>Correct</th><th>Share correct</th></tr></thead>
                <tbody>
                  {Object.entries(v.per_class).sort((a, c) => c[1].flows - a[1].flows).map(([name, r]) => (
                    <tr key={name}><td>{name}</td><td className="tabular-nums">{r.flows.toLocaleString()}</td>
                      <td className="tabular-nums">{r.correct.toLocaleString()}</td><td>{pct(r.correct / r.flows)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      <div className="soc-section-label">How fast is the platform?</div>
      {b ? (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <Stat label="AI speed" value={b.pipeline.ai_flows_per_second} tone="signal" hint="Flows judged per second" />
            <Stat label="Full pipeline" value={b.pipeline.pipeline_flows_per_second} hint="Flows per second, saved with alerts" />
            <Stat label="Alert delay" value={ms(b.pipeline.alert_latency_p50_ms)} tone="low" hint={`95% within ${ms(b.pipeline.alert_latency_p95_ms)}`} />
            <Stat label="Most users tested" value={Math.max(...b.api.map((r) => r.users))} hint="Clicking at the same moment" />
          </div>
          <Panel title="Dashboard response time with several users"
            subtitle={`Load test of ${fmtDateTime(b.measured_at)} on ${b.machine}, ${b.database}. Repeat it with: python -m app.benchmark`}>
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>Users at once</th><th>Requests</th><th>Failed</th><th>Requests per second</th><th>Typical time</th><th>95% within</th></tr></thead>
                <tbody>
                  {b.api.map((r) => (
                    <tr key={r.users}><td className="tabular-nums">{r.users}</td><td className="tabular-nums">{r.requests.toLocaleString()}</td>
                      <td className="tabular-nums">{r.errors}</td><td className="tabular-nums">{r.requests_per_second.toLocaleString()}</td>
                      <td className="tabular-nums">{ms(r.p50_ms)}</td><td className="tabular-nums">{ms(r.p95_ms)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      ) : p && <Empty>No load test saved yet. Run it in the backend folder: python -m app.benchmark</Empty>}

      {p && (
        <div className="grid lg:grid-cols-3 gap-4">
          <Panel title="Response times right now" className="lg:col-span-2"
            subtitle={`${p.requests_measured.toLocaleString()} recent requests on this server. Typical ${ms(p.p50_ms)}, 95% within ${ms(p.p95_ms)}.`}>
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>Slowest endpoints</th><th>Requests</th><th>Typical</th><th>95% within</th></tr></thead>
                <tbody>
                  {p.endpoints.map((e) => (
                    <tr key={e.route}><td className="ip">{e.route}</td><td className="tabular-nums">{e.requests}</td>
                      <td className="tabular-nums">{ms(e.p50_ms)}</td><td className="tabular-nums">{ms(e.p95_ms)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
          <Panel title="Deployment status">
            <table className="table">
              <tbody>
                {[
                  ["Backend API", `Running for ${uptime(p.uptime_seconds)}`],
                  ["Database", p.database === "postgresql" ? "PostgreSQL" : "SQLite (local)"],
                  ["AI model", p.model_loaded ? "Loaded" : "Loads on first use"],
                  ["Live sensor", p.live_sensor_running ? "Running" : "Stopped"],
                  ["Mode", p.environment],
                  ["Python", p.python],
                ].map(([k, value]) => <tr key={k}><th scope="row" className="text-left text-muted font-normal">{k}</th><td>{value}</td></tr>)}
              </tbody>
            </table>
          </Panel>
        </div>
      )}
      </div>
    </AppShell>
  );
}
