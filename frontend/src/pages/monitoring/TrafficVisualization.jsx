import { useState } from "react";
import { formatBytes, formatNumber } from "./format";
import { useMonitoring } from "./MonitoringContext";
import usePackets, { useDebounced } from "./usePackets";
import { DirectionChart, ProtocolDoughnut, TrafficLine } from "./charts";
import { Badge, Card, Empty, NoSession, PacketTable, SectionHeader, Stat, TopIpTable } from "./ui";

export default function TrafficVisualization() {
  const { selectedSession, running, minutes, summary, protocols, timeline, indicators, flows } = useMonitoring();

  const [protocolFilter, setProtocolFilter] = useState("");
  const [ipSearch, setIpSearch] = useState("");
  const ip = useDebounced(ipSearch, 500);

  const { result, loading, error } = usePackets({
    sessionId: selectedSession,
    minutes,
    filters: { protocol: protocolFilter, ip },
    page: 1,
    pageSize: 15,
    live: running,
  });

  const totals = summary?.totals ?? {};
  const direction = summary?.direction ?? {};
  const points = timeline?.points ?? [];
  const bucket = timeline?.bucket_seconds ?? 10;
  const protocolList = protocols?.protocols ?? [];

  // Time spans of detected spikes, so the line chart can mark them in red
  const spikes = (indicators?.indicators ?? [])
    .filter((i) => i.kind === "traffic_spike")
    .map((i) => ({ start: Date.parse(i.start) / 1000, end: Date.parse(i.end) / 1000 }));

  const tcp = flows?.active?.by_transport?.TCP ?? 0;
  const udp = flows?.active?.by_transport?.UDP ?? 0;

  return (
    <>
      <SectionHeader
        title="Traffic Visualization"
        description="A live picture of the traffic: who talks, which protocols dominate, and how the load changes over time. All charts are drawn from real captured packets."
        chips={["Refreshes every 2–6 seconds", "Red dots = unusual spikes"]}
      />

      {!selectedSession ? (
        <NoSession />
      ) : (
        <>
          <div className="mon-grid mon-grid-5">
            <Stat label="Total packets captured" value={formatNumber(totals.packets)} hint="In the selected time range" />
            <Stat label="Incoming traffic" value={formatBytes(direction.incoming?.bytes)} hint={`${formatNumber(direction.incoming?.packets)} packets`} />
            <Stat label="Outgoing traffic" value={formatBytes(direction.outgoing?.bytes)} hint={`${formatNumber(direction.outgoing?.packets)} packets`} />
            <Stat label="Total data transferred" value={formatBytes(totals.bytes)} hint="All directions" />
            <Stat label="Active connections" value={flows ? formatNumber(flows.active.total) : "—"} hint={flows ? `Flows in the last ${flows.active_seconds} s · TCP ${tcp} · UDP ${udp}` : "Calculating…"} />
          </div>

          <div className="mon-grid mon-grid-2">
            <Card title="Protocol distribution" subtitle="Share of packets per protocol">
              {protocolList.length ? <ProtocolDoughnut protocols={protocolList} /> : <Empty>No packets yet.</Empty>}
            </Card>
            <Card title="Network traffic over time" subtitle={`Throughput in ${bucket}-second steps. The newest step is still filling.`}>
              {points.length ? <TrafficLine points={points} bucketSeconds={bucket} spikes={spikes} /> : <Empty>The timeline appears once packets are captured.</Empty>}
            </Card>
          </div>

          <Card title="Incoming vs outgoing traffic" subtitle="Download and upload speed over time">
            {points.length ? <DirectionChart points={points} bucketSeconds={bucket} /> : <Empty>No traffic to draw yet.</Empty>}
          </Card>

          <div className="mon-grid mon-grid-2">
            <Card title="Top source IP addresses" subtitle="Who sent the most data">
              <TopIpTable rows={summary?.top_sources} />
            </Card>
            <Card title="Top destination IP addresses" subtitle="Who received the most data">
              <TopIpTable rows={summary?.top_destinations} />
            </Card>
          </div>

          <Card
            title="Live packet monitoring"
            subtitle="The newest packets, filtered by protocol or IP address"
            action={running ? <Badge tone="success">Live</Badge> : <Badge>Saved data</Badge>}
          >
            <div className="mon-filters">
              <label className="mon-field">
                Protocol
                <select value={protocolFilter} onChange={(e) => setProtocolFilter(e.target.value)}>
                  <option value="">All protocols</option>
                  {protocolList.map((p) => (
                    <option key={p.protocol} value={p.protocol}>
                      {p.protocol}
                    </option>
                  ))}
                </select>
              </label>
              <label className="mon-field">
                IP address search
                <input value={ipSearch} onChange={(e) => setIpSearch(e.target.value)} placeholder="192.168.1.5 or the start, such as 192.168." />
              </label>
            </div>
            {error && <div className="mon-banner mon-banner-warn">{error}</div>}
            {loading && !result ? <Empty>Loading packets…</Empty> : result?.items?.length ? <PacketTable items={result.items} /> : <Empty>{running ? "Waiting for matching packets…" : "No packets match."}</Empty>}
          </Card>
        </>
      )}
    </>
  );
}