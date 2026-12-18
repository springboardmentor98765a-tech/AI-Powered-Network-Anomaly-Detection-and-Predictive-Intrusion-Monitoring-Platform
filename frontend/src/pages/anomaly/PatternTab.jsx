import { useState } from "react";
import { getPatterns } from "../../api/anomaly";
import { formatDateTime, formatNumber } from "../monitoring/format";
import { LOOKBACKS } from "./config";
import { Card, DataTable, Donut, ErrorBanner, MeterRow, Note, ScopeBadge, StatCard, usePolled } from "./ui";

export default function PatternTab({ tick }) {
  const [days, setDays] = useState("30");
  const { data, error, loading, reload } = usePolled(() => getPatterns(Number(days)), [days, tick], 30000);
  const s = data?.summary;
  const top = data?.top_endpoints || [];
  const maxObs = top.length ? top[0].observations : 0;

  const ipColumns = [
    { label: "IP address", render: (r) => <span className="mono">{r.ip_address}</span> },
    { label: "Scope", render: (r) => <ScopeBadge scope={r.scope} /> },
    { label: "Observations", align: "right", render: (r) => formatNumber(r.observations) },
    { label: "Source packets", align: "right", render: (r) => formatNumber(r.source_packets) },
    { label: "Destination packets", align: "right", render: (r) => formatNumber(r.destination_packets) },
    { label: "Active days", align: "right", render: (r) => r.active_days },
    { label: "Capture sessions", align: "right", render: (r) => r.capture_sessions },
    { label: "Avg obs / session", align: "right", render: (r) => formatNumber(r.avg_observations_per_session) },
    { label: "Last seen", render: (r) => formatDateTime(r.last_seen) },
  ];

  const flowColumns = [
    { label: "Source IP", render: (r) => <span className="mono">{r.source_ip}</span> },
    { label: "Destination IP", render: (r) => <span className="mono">{r.destination_ip}</span> },
    { label: "Protocol", render: (r) => `${r.protocol} (${r.transport})` },
    { label: "Dst port", align: "right", render: (r) => r.destination_port ?? "—" },
    { label: "Packets", align: "right", render: (r) => formatNumber(r.packets) },
    { label: "Active days", align: "right", render: (r) => r.active_days },
    { label: "Sessions", align: "right", render: (r) => r.capture_sessions },
    { label: "Avg pkts / active day", align: "right", render: (r) => formatNumber(r.avg_packets_per_active_day) },
    { label: "Last seen", render: (r) => formatDateTime(r.last_seen) },
  ];

  return (
    <div>
      <ErrorBanner message={error} onRetry={reload} />
      <div className="an-row" style={{ marginBottom: 14 }}>
        <p style={{ margin: 0, color: "#AFC4E5", fontSize: 14 }}>
          Identify recurring endpoints and communication flows using historical packet counts across capture sessions and active days.
        </p>
        <select className="an-select" value={days} onChange={(e) => setDays(e.target.value)}>
          {LOOKBACKS.map((l) => (
            <option key={l.value} value={l.value}>
              {l.label}
            </option>
          ))}
        </select>
      </div>

      {data && <Note tone="info">{data.rule}</Note>}

      <div className="an-grid an-grid-4">
        <StatCard label="Recurring flows" value={formatNumber(s?.recurring_flows)} hint="Seen on 2+ days or in 2+ sessions" />
        <StatCard label="Provisional flows" value={formatNumber(s?.provisional_flows)} hint="Single session, single day" />
        <StatCard label="Regular IP addresses" value={formatNumber(s?.regular_ips)} hint="Recurring endpoints" />
        <StatCard label="History covered" value={`${s?.days_with_data ?? 0} days`} hint={`${s?.capture_sessions_covered ?? 0} capture sessions`} />
      </div>

      <div className="an-grid an-grid-2">
        <Card title="Flow-baseline maturity" subtitle="Recurring and provisional flow-pattern records in the lookback.">
          <Donut
            items={[
              { label: "Recurring flows", value: s?.recurring_flows || 0, color: "#34D399" },
              { label: "Provisional flows", value: s?.provisional_flows || 0, color: "#FBBF24" },
            ]}
            emptyText={loading ? "Loading…" : "No history yet. Capture traffic on different days to build a baseline."}
          />
        </Card>
        <Card title="Most frequently observed endpoints" subtitle="Recurring endpoints ranked by packet observations, with active-day and session context.">
          {top.length === 0 ? (
            <p className="an-empty">No recurring endpoints yet.</p>
          ) : (
            top.map((e) => (
              <MeterRow
                key={e.ip_address}
                label={e.ip_address}
                value={e.observations}
                max={maxObs}
                valueText={`${formatNumber(e.observations)} observations`}
                sub={`${e.active_days} active days · ${e.capture_sessions} capture sessions`}
              />
            ))
          )}
        </Card>
      </div>

      <Card title="Regularly communicating IP addresses" subtitle="Endpoint frequency, traffic volume and recurrence across captures." right={<span className="an-badge">{s?.regular_ips ?? 0} recurring IPs</span>}>
        <DataTable columns={ipColumns} rows={data?.regular_ips} rowKey={(r) => r.ip_address} empty={loading ? "Loading…" : "No recurring IP addresses yet."} />
      </Card>

      <Card title="Regular packet transfers (recurring flows)" subtitle="Flows grouped by source, destination, protocol and destination port." right={<span className="an-badge">{s?.recurring_flows ?? 0} recurring flows</span>}>
        <DataTable
          columns={flowColumns}
          rows={data?.regular_flows}
          rowKey={(r) => `${r.source_ip}|${r.destination_ip}|${r.protocol}|${r.destination_port}`}
          empty={loading ? "Loading…" : "No recurring flows yet."}
        />
        {data && <p className="an-footnote">{data.note}</p>}
      </Card>
    </div>
  );
}