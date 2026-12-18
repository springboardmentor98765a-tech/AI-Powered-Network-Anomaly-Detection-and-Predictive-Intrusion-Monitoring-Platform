import { useState } from "react";
import { BASIS, TRAFFIC_KINDS } from "./config";
import { formatBytes, formatNumber, percent } from "./format";
import { useMonitoring } from "./MonitoringContext";
import usePackets from "./usePackets";
import { PortsBar } from "./charts";
import { Badge, Card, Empty, IndicatorPanel, NoSession, PacketTable, SectionHeader, Stat } from "./ui";

export default function ProtocolAnalysis() {
  const { selectedSession, running, minutes, protocols, indicators } = useMonitoring();
  const [selected, setSelected] = useState("");

  const { result, loading, error } = usePackets({
    sessionId: selectedSession,
    minutes,
    filters: { protocol: selected },
    page: 1,
    pageSize: 15,
    live: running,
  });

  const list = protocols?.protocols ?? [];
  const total = protocols?.total_packets ?? 0;
  const encrypted = list.reduce((sum, p) => sum + p.encrypted_packets, 0);
  const guessed = list.reduce((sum, p) => sum + p.guessed_packets, 0);

  return (
    <>
      <SectionHeader
        title="Protocol Analysis"
        description="Shows which protocols the traffic uses and how sure we are about each name. Only network metadata is analysed: encrypted HTTPS and QUIC content is never inspected."
        chips={["TCP · UDP · ICMP · DNS · HTTP · HTTPS · QUIC", "Metadata only"]}
      />

      {!selectedSession ? (
        <NoSession />
      ) : (
        <>
          <div className="mon-grid mon-grid-4">
            <Stat label="Protocols seen" value={formatNumber(list.length)} hint="Distinct protocol names" />
            <Stat label="Most used" value={list[0]?.protocol ?? "—"} hint={list[0] ? `${list[0].pct_packets.toFixed(1)}% of packets` : "No packets yet"} />
            <Stat label="Confirmed encrypted" value={`${percent(encrypted, total).toFixed(1)}%`} hint="Packets of TLS, HTTPS, QUIC, SSH and similar" />
            <Stat label="Named from the port only" value={`${percent(guessed, total).toFixed(1)}%`} hint="Guesses, not confirmed" />
          </div>

          <Card title="Protocol statistics" subtitle="Click a protocol to see its packets below.">
            {list.length === 0 ? (
              <Empty>No protocol statistics yet.</Empty>
            ) : (
              <div className="mon-table-wrap">
                <table className="mon-table">
                  <thead>
                    <tr>
                      <th>Protocol</th>
                      <th>Packets</th>
                      <th>% packets</th>
                      <th>Data</th>
                      <th>% data</th>
                      <th>Port guesses</th>
                      <th>Encrypted</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((p) => (
                      <tr
                        key={p.protocol}
                        className={`mon-clickable${selected === p.protocol ? " is-selected" : ""}`}
                        onClick={() => setSelected(selected === p.protocol ? "" : p.protocol)}
                      >
                        <td>
                          <strong>{p.protocol}</strong>
                        </td>
                        <td>{formatNumber(p.packets)}</td>
                        <td>{p.pct_packets.toFixed(2)}%</td>
                        <td>{formatBytes(p.bytes)}</td>
                        <td>{p.pct_bytes.toFixed(2)}%</td>
                        <td>{percent(p.guessed_packets, p.packets).toFixed(0)}%</td>
                        <td>{p.encrypted_packets ? <Badge tone="info">{percent(p.encrypted_packets, p.packets).toFixed(0)}% encrypted</Badge> : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <div className="mon-grid mon-grid-2">
            <Card title="Transport layer" subtitle="The delivery method underneath the protocols">
              {protocols?.transports?.length ? (
                <div className="mon-table-wrap">
                  <table className="mon-table">
                    <thead>
                      <tr>
                        <th>Transport</th>
                        <th>Packets</th>
                        <th>Data</th>
                        <th>Share</th>
                      </tr>
                    </thead>
                    <tbody>
                      {protocols.transports.map((t) => (
                        <tr key={t.transport}>
                          <td>
                            <strong>{t.transport}</strong>
                          </td>
                          <td>{formatNumber(t.packets)}</td>
                          <td>{formatBytes(t.bytes)}</td>
                          <td>{t.pct_packets.toFixed(1)}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <Empty>No data yet.</Empty>
              )}
            </Card>
            <Card title="Busiest destination ports" subtitle="Port number and the protocol usually seen on it">
              {protocols?.top_ports?.length ? <PortsBar ports={protocols.top_ports} /> : <Empty>No port data yet.</Empty>}
            </Card>
          </div>

          <Card title="Unusual protocol activity" subtitle="Rule-based indicators. Each one shows the numbers behind it.">
            <IndicatorPanel data={indicators} exclude={TRAFFIC_KINDS} emptyText="No unusual protocol activity in this time range." />
          </Card>

          <Card
            title={selected ? `Packets of ${selected}` : "Latest packets"}
            subtitle="Filter by protocol by clicking a row in the statistics table."
            action={selected && <button type="button" className="mon-btn mon-btn-ghost mon-btn-small" onClick={() => setSelected("")}>Show all protocols</button>}
          >
            {error && <div className="mon-banner mon-banner-danger">{error}</div>}
            {loading && !result ? <Empty>Loading packets…</Empty> : result?.items?.length ? <PacketTable items={result.items} /> : <Empty>No packets for this protocol yet.</Empty>}
          </Card>

          <Card title="How protocols are identified" subtitle="Honest about what is known and what is a guess">
            <div className="mon-grid mon-grid-3">
              {Object.values(BASIS).map((b) => (
                <div key={b.short} className="mon-explain">
                  <Badge tone={b.short === "Port guess" ? "warn" : "info"}>{b.short}</Badge>
                  <strong>{b.label}</strong>
                  <p>{b.help}</p>
                </div>
              ))}
            </div>
            <p className="mon-note">
              <b>HTTPS and QUIC:</b> the content is encrypted and is never inspected. We only see addresses, ports, sizes and timing. QUIC is
              often used for HTTP/3, but that cannot be confirmed without reading the encrypted handshake, so we only say “QUIC”.
            </p>
          </Card>
        </>
      )}
    </>
  );
}