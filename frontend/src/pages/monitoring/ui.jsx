import { BASIS, DIRECTIONS } from "./config";
import { formatBytes, formatDateTime, formatEndpoint, formatNumber, formatTime } from "./format";

export const directionLabel = (value) => DIRECTIONS.find((d) => d.value === value)?.label ?? value ?? "—";

export function SectionHeader({ title, description, chips = [] }) {
  return (
    <div className="mon-section-header">
      <div>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>
      {chips.length > 0 && (
        <div className="mon-chips">
          {chips.map((chip) => (
            <span key={chip} className="mon-chip">
              {chip}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function Card({ title, subtitle, action, children }) {
  return (
    <section className="mon-card">
      {(title || action) && (
        <div className="mon-card-head">
          <div>
            <h3>{title}</h3>
            {subtitle && <p>{subtitle}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint }) {
  return (
    <div className="mon-stat">
      <span className="mon-stat-label">{label}</span>
      <strong className="mon-stat-value">{value}</strong>
      {hint && <span className="mon-stat-hint">{hint}</span>}
    </div>
  );
}

export const Empty = ({ children }) => <div className="mon-empty">{children}</div>;

export const Badge = ({ tone = "neutral", children }) => (
  <span className={`mon-badge mon-badge-${tone}`}>{children}</span>
);

export function NoSession() {
  return (
    <Empty>
      No capture session is selected yet. Administrators and security analysts can press{" "}
      <b>Start monitoring</b> above to collect real packets. Saved sessions appear in the session list.
    </Empty>
  );
}

export function Meter({ label, percent, detail }) {
  const value = Math.max(0, Math.min(100, Number(percent) || 0));
  const tone = value >= 90 ? "danger" : value >= 75 ? "warn" : "ok";
  return (
    <div className="mon-meter">
      <div className="mon-meter-head">
        <span>{label}</span>
        <strong>{value.toFixed(0)}%</strong>
      </div>
      <div className="mon-meter-track">
        <div className={`mon-meter-fill mon-meter-${tone}`} style={{ width: `${value}%` }} />
      </div>
      {detail && <small>{detail}</small>}
    </div>
  );
}

export function PacketTable({ items, selectedId, onInspect }) {
  return (
    <div className="mon-table-wrap">
      <table className="mon-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Source</th>
            <th>Destination</th>
            <th>Protocol</th>
            <th>Size</th>
            <th>Direction</th>
            {onInspect && <th />}
          </tr>
        </thead>
        <tbody>
          {items.map((p) => (
            <tr key={p.id} className={selectedId === p.id ? "is-selected" : ""}>
              <td>{formatTime(p.time)}</td>
              <td className="mono">{formatEndpoint(p.src_ip, p.src_port)}</td>
              <td className="mono">{formatEndpoint(p.dst_ip, p.dst_port)}</td>
              <td>
                <strong>{p.protocol}</strong>{" "}
                <Badge tone={p.basis === "port_guess" ? "warn" : "info"}>{BASIS[p.basis]?.short ?? p.basis}</Badge>
              </td>
              <td>{formatBytes(p.length)}</td>
              <td>{directionLabel(p.direction)}</td>
              {onInspect && (
                <td>
                  <button type="button" className="mon-btn mon-btn-ghost mon-btn-small" onClick={() => onInspect(p)}>
                    Inspect
                  </button>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function PacketDetails({ packet, onClose }) {
  const rows = [
    ["Captured", formatDateTime(packet.time)],
    ["Source", formatEndpoint(packet.src_ip, packet.src_port)],
    ["Destination", formatEndpoint(packet.dst_ip, packet.dst_port)],
    ["Protocol", packet.protocol],
    ["Transport", packet.transport],
    ["Size", `${formatNumber(packet.length)} bytes`],
    ["Direction", directionLabel(packet.direction)],
    ["TCP flags", packet.tcp_flags || "—"],
    ["Encrypted", packet.encrypted ? "Yes (confirmed)" : "Not confirmed"],
  ];
  const basis = BASIS[packet.basis];
  return (
    <div className="mon-details">
      <div className="mon-card-head">
        <div>
          <h3>Packet #{packet.id}</h3>
          <p>Metadata only. The payload is never stored.</p>
        </div>
        <button type="button" className="mon-btn mon-btn-ghost mon-btn-small" onClick={onClose}>
          Close
        </button>
      </div>
      <div className="mon-detail-grid">
        {rows.map(([name, value]) => (
          <div key={name}>
            <span>{name}</span>
            <strong className="mono">{value}</strong>
          </div>
        ))}
      </div>
      {basis && (
        <p className="mon-note">
          <b>{basis.label}.</b> {basis.help}
        </p>
      )}
      {packet.stack && (
        <p className="mon-note">
          <b>Protocol stack:</b> {packet.stack.split(":").join(" → ")}
        </p>
      )}
    </div>
  );
}

export function TopIpTable({ rows }) {
  if (!rows?.length) return <Empty>No traffic in this time range yet.</Empty>;
  return (
    <div className="mon-table-wrap">
      <table className="mon-table">
        <thead>
          <tr>
            <th>IP address</th>
            <th>Packets</th>
            <th>Data</th>
            <th>Peers</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.ip}>
              <td className="mono">
                {r.ip} {r.is_local && <Badge tone="info">This computer</Badge>}
              </td>
              <td>{formatNumber(r.packets)}</td>
              <td>{formatBytes(r.bytes)}</td>
              <td>{formatNumber(r.peers)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// Shows indicators with their explanation, observed value, typical value and threshold
export function IndicatorPanel({ data, include, exclude, emptyText }) {
  if (!data) return <Empty>Indicators appear once a session is selected.</Empty>;
  const items = (data.indicators ?? []).filter(
    (i) => (!include || include.includes(i.kind)) && (!exclude || !exclude.includes(i.kind))
  );
  return (
    <>
      {data.status === "warming_up" && (
        <div className="mon-banner mon-banner-warn">
          Not enough data yet: indicators need {data.warmup.required_seconds} seconds of traffic, and this session
          has {Math.min(data.warmup.elapsed_seconds, data.warmup.required_seconds)}.
        </div>
      )}
      {items.length === 0 ? (
        <Empty>{emptyText}</Empty>
      ) : (
        <div className="mon-indicators">
          {items.map((i) => (
            <div className="mon-indicator" key={i.id}>
              <div className="mon-indicator-head">
                <strong>{i.title}</strong>
                <span>{formatTime(i.start)}</span>
              </div>
              <p>{i.explanation}</p>
              <div className="mon-indicator-nums">
                <span>
                  Observed <b>{i.observed}</b> {i.unit}
                </span>
                <span>
                  Typical <b>{i.baseline}</b>
                </span>
                <span>
                  Flagged above <b>{i.threshold}</b>
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
      {data.note && <p className="mon-note">{data.note}</p>}
    </>
  );
}