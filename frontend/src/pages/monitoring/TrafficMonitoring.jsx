import { DIRECTIONS, TRAFFIC_KINDS } from "./config";
import { formatBytes, formatDateTime, formatEndpoint, formatNumber, formatRate, formatTime, percent } from "./format";
import { useMonitoring } from "./MonitoringContext";
import { Badge, Card, Empty, IndicatorPanel, Meter, NoSession, SectionHeader, Stat, TopIpTable } from "./ui";

export default function TrafficMonitoring() {
  const { selectedSession, summary, flows, indicators, health } = useMonitoring();

  const totals = summary?.totals ?? {};
  const direction = summary?.direction ?? {};
  const unique = summary?.unique ?? {};
  const rates = summary?.rates;
  const byTransport = flows?.active?.by_transport ?? {};
  const tcp = byTransport.TCP ?? 0;
  const udp = byTransport.UDP ?? 0;
  const otherFlows = (flows?.active?.total ?? 0) - tcp - udp;

  return (
    <>
      <SectionHeader
        title="Traffic Monitoring"
        description="Measures how much traffic flows in and out of this computer, how fast, between whom, and when it is unusual. Every number is calculated from the packets that were really captured."
        chips={["Rates in bits per second", "Calculated from stored packets"]}
      />

      {!selectedSession ? (
        <NoSession />
      ) : (
        <>
          <div className="mon-grid mon-grid-4">
            <Stat label="Total packets" value={formatNumber(totals.packets)} hint="Captured in the selected time range" />
            <Stat label="Total data transferred" value={formatBytes(totals.bytes)} hint={`Average packet: ${formatBytes(totals.average_packet_bytes)}`} />
            <Stat label="Incoming traffic" value={formatBytes(direction.incoming?.bytes)} hint={`${formatNumber(direction.incoming?.packets)} packets to this computer`} />
            <Stat label="Outgoing traffic" value={formatBytes(direction.outgoing?.bytes)} hint={`${formatNumber(direction.outgoing?.packets)} packets from this computer`} />
            <Stat label="Download rate" value={rates ? formatRate(rates.download_bps) : "—"} hint={rates ? `Average of the last ${rates.window_seconds} seconds` : "Shown while monitoring runs"} />
            <Stat label="Upload rate" value={rates ? formatRate(rates.upload_bps) : "—"} hint={rates ? `Average of the last ${rates.window_seconds} seconds` : "Shown while monitoring runs"} />
            <Stat label="Active flows" value={flows ? formatNumber(flows.active.total) : "—"} hint={flows ? `Seen in the last ${flows.active_seconds} s · TCP ${tcp} · UDP ${udp} · other ${otherFlows}` : "Calculating…"} />
            <Stat label="Unique hosts" value={formatNumber(unique.hosts)} hint={`${formatNumber(unique.sources)} sources · ${formatNumber(unique.destinations)} destinations`} />
          </div>

          <Card title="Traffic direction" subtitle="Where each packet is going, judged from this computer's own IP addresses">
            <div className="mon-table-wrap">
              <table className="mon-table">
                <thead>
                  <tr>
                    <th>Direction</th>
                    <th>Meaning</th>
                    <th>Packets</th>
                    <th>Data</th>
                    <th>Share of data</th>
                  </tr>
                </thead>
                <tbody>
                  {DIRECTIONS.map((d) => (
                    <tr key={d.value}>
                      <td>
                        <strong>{d.label}</strong>
                      </td>
                      <td>{d.help}</td>
                      <td>{formatNumber(direction[d.value]?.packets)}</td>
                      <td>{formatBytes(direction[d.value]?.bytes)}</td>
                      <td>{percent(direction[d.value]?.bytes, totals.bytes).toFixed(1)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mon-note">Direction is an estimate. On a VPN or behind NAT the addresses you see may differ from the ones on the internet.</p>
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
            title="Top conversations"
            subtitle={`${formatNumber(flows?.total_conversations)} conversations in this time range. A conversation is one pair of addresses and ports.`}
          >
            {flows?.conversations?.length ? (
              <div className="mon-table-wrap">
                <table className="mon-table">
                  <thead>
                    <tr>
                      <th>Endpoint A</th>
                      <th>Endpoint B</th>
                      <th>Protocol</th>
                      <th>Packets</th>
                      <th>Data</th>
                      <th>In / out</th>
                      <th>Last seen</th>
                      <th>State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {flows.conversations.map((c, i) => (
                      <tr key={i}>
                        <td className="mono">
                          {formatEndpoint(c.a.ip, c.a.port)} {c.a.is_local && <Badge tone="info">You</Badge>}
                        </td>
                        <td className="mono">
                          {formatEndpoint(c.b.ip, c.b.port)} {c.b.is_local && <Badge tone="info">You</Badge>}
                        </td>
                        <td>
                          {c.protocol} <small>({c.transport})</small>
                        </td>
                        <td>{formatNumber(c.packets)}</td>
                        <td>{formatBytes(c.bytes)}</td>
                        <td>
                          {formatBytes(c.bytes_in)} / {formatBytes(c.bytes_out)}
                        </td>
                        <td>{formatTime(c.last_seen)}</td>
                        <td>
                          <Badge tone={c.active ? "success" : "neutral"}>{c.active ? "Active" : "Idle"}</Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>No conversations in this time range yet.</Empty>
            )}
            {flows?.note && <p className="mon-note">{flows.note}</p>}
          </Card>

          <Card title="Unusual traffic spikes" subtitle="Seconds that were far above the recent normal level. For investigation, not proof of an attack.">
            <IndicatorPanel data={indicators} include={TRAFFIC_KINDS} emptyText="No unusual traffic spikes in this time range." />
          </Card>

          <Card title="Monitoring host health" subtitle="The computer that runs the backend and captures the packets">
            {health ? (
              <div className="mon-grid mon-grid-4">
                <Meter label="CPU" percent={health.cpu?.percent} detail={`${health.cpu?.cores} logical cores`} />
                <Meter label="Memory" percent={health.memory?.percent} detail={`${formatBytes(health.memory?.used)} of ${formatBytes(health.memory?.total)}`} />
                <Meter label={`Disk ${health.disk?.path ?? ""}`} percent={health.disk?.percent} detail={health.disk ? `${formatBytes(health.disk.used)} of ${formatBytes(health.disk.total)}` : "Not available"} />
                <div className="mon-meter">
                  <div className="mon-meter-head">
                    <span>Whole computer network</span>
                  </div>
                  <small>
                    Down {formatRate(health.network?.recv_bps)} · Up {formatRate(health.network?.send_bps)}
                  </small>
                  <small>
                    Backend uses {formatBytes(health.process?.memory_rss)} · {health.process?.threads} threads
                  </small>
                  <small>Sampled {formatDateTime(health.sampled_at)}</small>
                </div>
              </div>
            ) : (
              <Empty>Health information is loading…</Empty>
            )}
          </Card>
        </>
      )}
    </>
  );
}