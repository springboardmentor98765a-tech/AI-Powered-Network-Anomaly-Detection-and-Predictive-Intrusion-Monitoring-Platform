import { useState } from "react";
import { getBehavior } from "../../api/anomaly";
import { formatBytes, formatDateTime, formatNumber } from "../monitoring/format";
import { Card, DataTable, ErrorBanner, Note, StatCard, usePolled } from "./ui";

const SORTS = [
  { value: "bytes", label: "Most bytes" },
  { value: "packets", label: "Most packets" },
  { value: "last_seen", label: "Most recent" },
];

export default function BehaviorTab({ hours, tick }) {
  const [draft, setDraft] = useState({ sort: "bytes", limit: "100", ip: "", protocol: "" });
  const [applied, setApplied] = useState(draft);

  const { data, error, loading, reload } = usePolled(
    () =>
      getBehavior({
        hours: Number(hours),
        limit: Number(applied.limit),
        sort: applied.sort,
        ...(applied.ip.trim() ? { ip: applied.ip.trim() } : {}),
        ...(applied.protocol.trim() ? { protocol: applied.protocol.trim() } : {}),
      }),
    [hours, tick, applied],
    20000
  );

  const s = data?.summary;
  const submit = (e) => {
    e.preventDefault();
    setApplied(draft);
  };
  const clear = () => {
    const blank = { sort: "bytes", limit: "100", ip: "", protocol: "" };
    setDraft(blank);
    setApplied(blank);
  };

  const columns = [
    { label: "Source IP", render: (r) => <span className="mono">{r.source_ip}</span> },
    { label: "Destination IP", render: (r) => <span className="mono">{r.destination_ip}</span> },
    { label: "Protocol", render: (r) => `${r.protocol} (${r.transport})` },
    { label: "Src port", align: "right", render: (r) => r.source_port ?? "—" },
    { label: "Dst port", align: "right", render: (r) => r.destination_port ?? "—" },
    { label: "Packets", align: "right", render: (r) => formatNumber(r.packets) },
    { label: "Bytes", align: "right", render: (r) => formatBytes(r.bytes) },
    { label: "Avg size", align: "right", render: (r) => `${r.avg_packet_size} B` },
    { label: "Avg pkt/s", align: "right", render: (r) => r.avg_packets_per_second },
    { label: "Duration", align: "right", render: (r) => `${r.duration_seconds} s` },
    { label: "First seen", render: (r) => formatDateTime(r.first_seen) },
    { label: "Last seen", render: (r) => formatDateTime(r.last_seen) },
  ];

  return (
    <div>
      <ErrorBanner message={error} onRetry={reload} />

      <div className="an-grid an-grid-4">
        <StatCard label="Observation window" value={`${hours} hour${hours === "1" ? "" : "s"}`} hint="Ends now" />
        <StatCard label="Traffic volume" value={formatBytes(s?.traffic_bytes)} hint={`${formatNumber(s?.packets_analyzed)} packets`} />
        <StatCard label="Destination IPs" value={formatNumber(s?.unique_destination_ips)} hint={`${formatNumber(s?.unique_source_ips)} source IPs`} />
        <StatCard label="Data source" value="PostgreSQL / TShark" hint={`${formatNumber(s?.flows)} flows · ${formatNumber(s?.protocols)} protocols`} />
      </div>

      <Card
        title="Network behavior analysis"
        subtitle="Flow-level telemetry grouped by source IP, destination IP, protocol, source port and destination port."
      >
        <form className="an-filters" onSubmit={submit}>
          <label className="an-field">
            Sort by
            <select className="an-select" value={draft.sort} onChange={(e) => setDraft({ ...draft, sort: e.target.value })}>
              {SORTS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
          </label>
          <label className="an-field">
            Rows
            <select className="an-select" value={draft.limit} onChange={(e) => setDraft({ ...draft, limit: e.target.value })}>
              {[50, 100, 200, 500].map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
          <label className="an-field">
            IP address (source or destination)
            <input className="an-input" value={draft.ip} onChange={(e) => setDraft({ ...draft, ip: e.target.value })} placeholder="e.g. 192.168.1.5" />
          </label>
          <label className="an-field">
            Protocol
            <input className="an-input" value={draft.protocol} onChange={(e) => setDraft({ ...draft, protocol: e.target.value })} placeholder="e.g. DNS" />
          </label>
          <button className="an-btn an-btn-primary" type="submit">
            Apply
          </button>
          <button className="an-btn an-btn-ghost" type="button" onClick={clear}>
            Clear
          </button>
        </form>

        {data?.truncated && (
          <Note tone="warn">
            Showing {data.returned} of {formatNumber(s?.flows)} flows. Raise the row limit or add a filter to see the rest.
          </Note>
        )}

        <DataTable
          columns={columns}
          rows={data?.items}
          rowKey={(r) => `${r.source_ip}|${r.destination_ip}|${r.protocol}|${r.source_port}|${r.destination_port}`}
          empty={loading ? "Loading…" : "No traffic in this window. Start a capture in Network Monitoring."}
          maxHeight={520}
        />
        {data && <p className="an-footnote">{data.note}</p>}
      </Card>
    </div>
  );
}