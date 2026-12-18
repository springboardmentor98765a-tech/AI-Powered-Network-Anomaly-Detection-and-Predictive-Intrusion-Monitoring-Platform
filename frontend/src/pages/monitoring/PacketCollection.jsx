import { useState } from "react";
import { getSessionPackets } from "../../api/monitoring";
import { DIRECTIONS } from "./config";
import { formatBytes, formatDateTime, formatNumber, getErrorMessage } from "./format";
import { useMonitoring } from "./MonitoringContext";
import usePackets, { buildPacketParams } from "./usePackets";
import { Badge, Card, Empty, NoSession, PacketDetails, PacketTable, SectionHeader } from "./ui";

const PAGE_SIZE = 25;
const EXPORT_LIMIT = 5000;
const EMPTY_FILTERS = { ip: "", protocol: "", port: "", direction: "" };

const COLLECTED = [
  "Capture time",
  "Source and destination IP address",
  "Source and destination port (TCP and UDP)",
  "Protocol name, and how sure we are of it",
  "Packet size in bytes",
  "Direction: incoming or outgoing",
  "TCP flags (SYN, ACK, FIN, RST…)",
  "Protocol stack, for example eth → ip → tcp → tls",
];
const NEVER_COLLECTED = [
  "Packet payload (the actual content)",
  "Web addresses and page content",
  "DNS query names and host names",
  "Server names inside TLS handshakes",
  "Passwords, cookies or form data",
];

// Counts for the collection pipeline, from the live status or from the saved session
function pipelineNumbers(running, status, session) {
  if (running && status) {
    const storage = status.storage ?? {};
    return {
      captured: status.packets_captured,
      parsed: Math.max(0, status.packets_processed - status.malformed),
      stored: storage.stored ?? 0,
      waiting: storage.pending ?? 0,
      malformed: status.malformed,
      queueDropped: status.queue_dropped,
      dbDropped: storage.dropped ?? 0,
    };
  }
  if (session) {
    return {
      captured: session.packets_captured,
      parsed: session.packets_stored + session.db_dropped,
      stored: session.packets_stored,
      waiting: 0,
      malformed: session.malformed,
      queueDropped: session.queue_dropped,
      dbDropped: session.db_dropped,
    };
  }
  return null;
}

const csvCell = (value) => `"${String(value ?? "").replace(/"/g, '""')}"`;

export default function PacketCollection() {
  const { running, status, sessions, selectedSession, setSelectedSession, minutes } = useMonitoring();
  const session = sessions.find((s) => String(s.id) === String(selectedSession));

  const [draft, setDraft] = useState(EMPTY_FILTERS);
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [inspected, setInspected] = useState(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");

  const { result, loading, error } = usePackets({
    sessionId: selectedSession,
    minutes,
    filters,
    page,
    pageSize: PAGE_SIZE,
    live: running && page === 1,
  });
  const items = result?.items ?? [];
  const total = result?.total ?? 0;
  const pages = Math.max(1, result?.pages ?? 1);

  const pipe = pipelineNumbers(running, status, session);
  const lost = pipe ? pipe.queueDropped + pipe.dbDropped : 0;

  const applyFilters = (e) => {
    e.preventDefault();
    setFilters(draft);
    setPage(1);
  };
  const clearFilters = () => {
    setDraft(EMPTY_FILTERS);
    setFilters(EMPTY_FILTERS);
    setPage(1);
  };

  const exportCsv = async () => {
    setExporting(true);
    setExportError("");
    try {
      const base = buildPacketParams(filters, minutes);
      const rows = [];
      let offset = 0;
      let count = Infinity;
      while (offset < count && rows.length < EXPORT_LIMIT) {
        const res = await getSessionPackets(selectedSession, { ...base, limit: 200, offset });
        count = res.data.total;
        if (!res.data.items.length) break;
        rows.push(...res.data.items);
        offset += 200;
      }
      const columns = ["id", "time", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "transport", "basis", "encrypted", "length", "direction", "tcp_flags", "stack"];
      const csv = [columns.join(","), ...rows.map((r) => columns.map((c) => csvCell(r[c])).join(","))].join("\r\n");
      const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8;" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `netshield-packets-session-${selectedSession}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError(getErrorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  return (
    <>
      <SectionHeader
        title="Packet Collection"
        description="Captures real packets from the selected network interface with TShark and saves only their metadata to PostgreSQL. No payloads, web addresses or DNS names are ever kept."
        chips={["Engine: TShark", "Non-promiscuous: only this computer's traffic", "Metadata only"]}
      />

      {!selectedSession ? (
        <NoSession />
      ) : (
        <>
          <Card
            title="Collection pipeline"
            subtitle="Every captured packet passes through three stages. Anything lost along the way is counted, never hidden."
            action={
              lost === 0 ? <Badge tone="success">No packets lost</Badge> : <Badge tone="warn">{formatNumber(lost)} packets lost: totals may undercount</Badge>
            }
          >
            {pipe ? (
              <div className="mon-pipeline">
                <div className="mon-stage">
                  <span>1 · TShark capture</span>
                  <strong>{formatNumber(pipe.captured)}</strong>
                  <small>packets read from the interface</small>
                </div>
                <div className="mon-arrow">→</div>
                <div className="mon-stage">
                  <span>2 · Parser</span>
                  <strong>{formatNumber(pipe.parsed)}</strong>
                  <small>
                    records built · {formatNumber(pipe.malformed)} unreadable · {formatNumber(pipe.queueDropped)} dropped (busy)
                  </small>
                </div>
                <div className="mon-arrow">→</div>
                <div className="mon-stage">
                  <span>3 · PostgreSQL</span>
                  <strong>{formatNumber(pipe.stored)}</strong>
                  <small>
                    rows saved · {formatNumber(pipe.waiting)} waiting · {formatNumber(pipe.dbDropped)} lost (database)
                  </small>
                </div>
              </div>
            ) : (
              <Empty>No numbers yet.</Empty>
            )}
          </Card>

          <div className="mon-grid mon-grid-2">
            <Card title="What is collected" subtitle="Header information only">
              <ul className="mon-list mon-list-yes">
                {COLLECTED.map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
            </Card>
            <Card title="What is never collected" subtitle="Privacy by design">
              <ul className="mon-list mon-list-no">
                {NEVER_COLLECTED.map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
              <p className="mon-note">Saved packets are deleted automatically after 24 hours.</p>
            </Card>
          </div>

          <Card title="Capture sessions" subtitle="Every Start and Stop creates one session. Click a row to analyse it.">
            <div className="mon-table-wrap">
              <table className="mon-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Interface</th>
                    <th>Started by</th>
                    <th>Started</th>
                    <th>Status</th>
                    <th>Packets saved</th>
                    <th>Data</th>
                    <th>Lost</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr
                      key={s.id}
                      className={`mon-clickable${String(s.id) === String(selectedSession) ? " is-selected" : ""}`}
                      onClick={() => setSelectedSession(String(s.id))}
                    >
                      <td>{s.id}</td>
                      <td>{s.interface}</td>
                      <td>{s.started_by_name ?? "—"}</td>
                      <td>{formatDateTime(s.started_at)}</td>
                      <td>
                        <Badge tone={s.status === "running" ? "success" : s.status === "stopped" ? "neutral" : "warn"}>{s.status}</Badge>
                      </td>
                      <td>{formatNumber(s.packets_stored)}</td>
                      <td>{formatBytes(s.bytes_total)}</td>
                      <td>{formatNumber(s.queue_dropped + s.db_dropped)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <Card
            title="Collected packets"
            subtitle={running && page === 1 ? "Live: this table refreshes every 2 seconds." : "Newest packets first."}
            action={
              <button type="button" className="mon-btn mon-btn-ghost mon-btn-small" onClick={exportCsv} disabled={exporting || total === 0}>
                {exporting ? "Exporting…" : `Export CSV (up to ${formatNumber(EXPORT_LIMIT)})`}
              </button>
            }
          >
            <form className="mon-filters" onSubmit={applyFilters}>
              <label className="mon-field">
                IP address
                <input value={draft.ip} onChange={(e) => setDraft({ ...draft, ip: e.target.value })} placeholder="192.168.1.5 or 192.168." />
              </label>
              <label className="mon-field">
                Protocol
                <input value={draft.protocol} onChange={(e) => setDraft({ ...draft, protocol: e.target.value })} placeholder="TCP, DNS, HTTPS…" />
              </label>
              <label className="mon-field">
                Port
                <input type="number" min="0" max="65535" value={draft.port} onChange={(e) => setDraft({ ...draft, port: e.target.value })} placeholder="443" />
              </label>
              <label className="mon-field">
                Direction
                <select value={draft.direction} onChange={(e) => setDraft({ ...draft, direction: e.target.value })}>
                  <option value="">All directions</option>
                  {DIRECTIONS.map((d) => (
                    <option key={d.value} value={d.value}>
                      {d.label}
                    </option>
                  ))}
                </select>
              </label>
              <div className="mon-filter-actions">
                <button type="submit" className="mon-btn mon-btn-start">
                  Search
                </button>
                <button type="button" className="mon-btn mon-btn-ghost" onClick={clearFilters}>
                  Clear
                </button>
              </div>
            </form>

            {(error || exportError) && <div className="mon-banner mon-banner-danger">{error || exportError}</div>}

            {loading && !result ? (
              <Empty>Loading packets…</Empty>
            ) : items.length === 0 ? (
              <Empty>{running ? "Waiting for packets that match…" : "No packets match these filters."}</Empty>
            ) : (
              <PacketTable items={items} selectedId={inspected?.id} onInspect={setInspected} />
            )}

            <div className="mon-pager">
              <button type="button" className="mon-btn mon-btn-ghost mon-btn-small" disabled={page <= 1 || loading} onClick={() => setPage(page - 1)}>
                Previous
              </button>
              <span>{total ? `Showing ${(page - 1) * PAGE_SIZE + 1}–${Math.min(page * PAGE_SIZE, total)} of ${formatNumber(total)}` : "No results"}</span>
              <button type="button" className="mon-btn mon-btn-ghost mon-btn-small" disabled={page >= pages || loading} onClick={() => setPage(page + 1)}>
                Next
              </button>
            </div>

            {inspected && <PacketDetails packet={inspected} onClose={() => setInspected(null)} />}
          </Card>
        </>
      )}
    </>
  );
}