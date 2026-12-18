
import { useCallback, useEffect, useState } from "react";
import { useAuth } from "../context/AuthContext";
import {
  getInterfaces,
  getMonitoringStatus,
  getMonitoringHealth,
  getMonitoringSessions,
  startMonitoring,
  stopMonitoring,
  getSessionSummary,
  getSessionProtocols,
  getSessionTimeline,
  getSessionIndicators,
  getSessionPackets,
} from "../api/monitoring";
import "./Monitoring.css";

const PACKET_PAGE_SIZE = 50;

const DIRECTIONS = [
  { value: "", label: "All directions" },
  { value: "incoming", label: "Incoming" },
  { value: "outgoing", label: "Outgoing" },
  { value: "local", label: "Local" },
  { value: "broadcast_multicast", label: "Broadcast / Multicast" },
  { value: "link_layer", label: "Link layer" },
  { value: "unattributed", label: "Unattributed" },
];

// --------------------------------------------------
// Helper functions
// --------------------------------------------------

const formatNumber = (value) => {
  const number = Number(value ?? 0);
  return Number.isFinite(number) ? number.toLocaleString() : "0";
};

const formatBytes = (bytes) => {
  const value = Number(bytes ?? 0);

  if (!Number.isFinite(value) || value <= 0) return "0 B";
  if (value < 1024) return `${value.toFixed(0)} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(2)} KB`;
  if (value < 1024 * 1024 * 1024) {
    return `${(value / (1024 * 1024)).toFixed(2)} MB`;
  }

  return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GB`;
};

const formatSpeed = (bps) => {
  const value = Number(bps ?? 0);

  if (!Number.isFinite(value) || value <= 0) return "0 bps";
  if (value < 1000) return `${value.toFixed(0)} bps`;
  if (value < 1000000) return `${(value / 1000).toFixed(2)} Kbps`;

  return `${(value / 1000000).toFixed(2)} Mbps`;
};

const formatDate = (value) => {
  if (!value) return "—";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return String(value);

  return date.toLocaleString();
};

const getErrorMessage = (error) =>
  error?.response?.data?.detail ||
  error?.response?.data?.message ||
  error?.message ||
  "Something went wrong.";

const getInterfaceId = (item) => {
  if (typeof item === "string") return item;

  return (
    item?.id ??
    item?.interface_id ??
    item?.name ??
    item?.device ??
    ""
  );
};

const getInterfaceName = (item) => {
  if (typeof item === "string") return item;

  return (
    item?.name ??
    item?.interface_name ??
    item?.description ??
    item?.device ??
    item?.id ??
    "Unknown interface"
  );
};

const getSessionId = (session) =>
  session?.id ?? session?.session_id ?? "";

const isMonitoringRunning = (status) => {
  if (!status) return false;

  if (typeof status === "string") {
    return status.toLowerCase() === "running";
  }

  return (
    status?.running === true ||
    status?.is_running === true ||
    status?.active === true ||
    status?.status === "running"
  );
};

const getPacketParams = (filters, page) => {
  const params = {
    limit: PACKET_PAGE_SIZE,
    offset: (page - 1) * PACKET_PAGE_SIZE,
  };

  Object.entries(filters).forEach(([key, value]) => {
    if (value !== "" && value !== null && value !== undefined) {
      params[key] = key === "port" ? Number(value) : value.trim?.() ?? value;
    }
  });

  return params;
};

const csvEscape = (value) => {
  const text = value === null || value === undefined ? "" : String(value);
  return `"${text.replace(/"/g, '""')}"`;
};

// --------------------------------------------------
// Reusable dashboard components
// --------------------------------------------------

function StatCard({ title, value, subtitle }) {
  return (
    <div className="monitor-stat-card">
      <p className="monitor-stat-title">{title}</p>
      <h2 className="monitor-stat-value">{value}</h2>
      {subtitle && <p className="monitor-stat-subtitle">{subtitle}</p>}
    </div>
  );
}

function Panel({ title, children, action }) {
  return (
    <section className="monitor-panel">
      <div className="monitor-panel-header">
        <h3>{title}</h3>
        {action}
      </div>
      {children}
    </section>
  );
}

function Empty({ children = "No data available yet." }) {
  return <div className="monitor-empty">{children}</div>;
}

function ProtocolChart({ protocols }) {
  if (!protocols?.length) {
    return <Empty>No protocol information available yet.</Empty>;
  }

  return (
    <div className="monitor-protocol-list">
      {protocols.slice(0, 8).map((item, index) => {
        const percentage = Math.max(
          0,
          Math.min(100, Number(item.pct_packets ?? 0))
        );

        return (
          <div className="monitor-protocol-item" key={`${item.protocol}-${index}`}>
            <div className="monitor-protocol-info">
              <span>{item.protocol || "Unknown"}</span>
              <span>
                {formatNumber(item.packets)} packets ({percentage.toFixed(1)}%)
              </span>
            </div>

            <div className="monitor-protocol-track">
              <div
                className="monitor-protocol-fill"
                style={{ width: `${percentage}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

function TrafficChart({ points }) {
  if (!points?.length) {
    return <Empty>Traffic timeline will appear when packets are captured.</Empty>;
  }

  const width = 700;
  const height = 220;
  const padding = 25;

  const maximum = Math.max(
    1,
    ...points.map((point) => Number(point.bytes_total ?? 0))
  );

  const chartPoints = points.map((point, index) => {
    const x =
      padding +
      (index / Math.max(points.length - 1, 1)) * (width - padding * 2);

    const y =
      height -
      padding -
      (Number(point.bytes_total ?? 0) / maximum) * (height - padding * 2);

    return `${x},${y}`;
  });

  return (
    <div className="monitor-chart-wrapper">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="monitor-traffic-svg"
        role="img"
        aria-label="Network traffic timeline"
      >
        <line
          x1={padding}
          y1={height - padding}
          x2={width - padding}
          y2={height - padding}
          stroke="currentColor"
          opacity="0.25"
        />

        <polyline
          points={chartPoints.join(" ")}
          fill="none"
          stroke="#3b82f6"
          strokeWidth="3"
          strokeLinejoin="round"
          strokeLinecap="round"
        />

        {chartPoints.map((point, index) => {
          const [cx, cy] = point.split(",");

          return (
            <circle
              key={index}
              cx={cx}
              cy={cy}
              r="3"
              fill="#3b82f6"
            />
          );
        })}
      </svg>

      <div className="monitor-chart-labels">
        <span>{formatDate(points[0]?.t)}</span>
        <span>{formatDate(points[points.length - 1]?.t)}</span>
      </div>
    </div>
  );
}

function IndicatorList({ data }) {
  const indicators = data?.indicators ?? [];

  if (!indicators.length) {
    return <Empty>No security indicators available.</Empty>;
  }

  return (
    <div className="monitor-indicator-list">
      {indicators.map((item, index) => (
        <div className="monitor-indicator-item" key={item.id ?? index}>
          <div>
            <strong>{item.title ?? "Indicator"}</strong>
            <p>{item.explanation ?? "No explanation available."}</p>
          </div>

          <div className="monitor-indicator-value">
            <strong>{item.observed ?? "—"}</strong>
            <span>{item.unit ?? ""}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

// --------------------------------------------------
// Main Network Monitoring page
// --------------------------------------------------

export default function NetworkMonitoring() {
  const { user } = useAuth();

  // Main monitoring state
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState("");
  const [status, setStatus] = useState(null);
  const [health, setHealth] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [selectedSession, setSelectedSession] = useState("");

  // Analytics state
  const [summary, setSummary] = useState(null);
  const [protocols, setProtocols] = useState(null);
  const [timeline, setTimeline] = useState(null);
  const [indicators, setIndicators] = useState(null);

  // Packet investigation state
  const [packets, setPackets] = useState(null);
  const [packetFilters, setPacketFilters] = useState({
    src_ip: "",
    dst_ip: "",
    protocol: "",
    port: "",
    direction: "",
  });
  const [packetPage, setPacketPage] = useState(1);
  const [packetLoading, setPacketLoading] = useState(false);
  const [selectedPacket, setSelectedPacket] = useState(null);
  const [exportLoading, setExportLoading] = useState(false);

  // General UI state
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState("");

  const running = isMonitoringRunning(status);

  const packetItems = packets?.items ?? [];
  const packetTotal = Number(packets?.total ?? 0);
  const packetPages = Math.max(1, Number(packets?.pages ?? 0));

  // ------------------------------------------------
  // Load interfaces, monitoring status and sessions
  // ------------------------------------------------

  const loadOverview = useCallback(async () => {
    try {
      const results = await Promise.allSettled([
        getInterfaces(),
        getMonitoringStatus(),
        getMonitoringSessions(20),
        getMonitoringHealth(),
      ]);

      const [interfaceResult, statusResult, sessionResult, healthResult] =
        results;

      if (interfaceResult.status === "fulfilled") {
        const data = interfaceResult.value.data;
        const list = Array.isArray(data)
          ? data
          : data?.interfaces ?? [];

        setInterfaces(list);

        setSelectedInterface((current) => {
          if (current) return current;
          return list.length ? String(getInterfaceId(list[0])) : "";
        });
      }

      if (statusResult.status === "fulfilled") {
        setStatus(statusResult.value.data);
      }

      if (sessionResult.status === "fulfilled") {
        const data = sessionResult.value.data;
        const list = Array.isArray(data)
          ? data
          : data?.sessions ?? [];

        setSessions(list);

        setSelectedSession((current) => {
          if (current && list.some(
            (session) => String(getSessionId(session)) === String(current)
          )) {
            return current;
          }

          const activeSession = list.find(
            (session) => session.status === "running"
          );

          return activeSession
            ? String(getSessionId(activeSession))
            : list.length
              ? String(getSessionId(list[0]))
              : "";
        });
      }

      if (healthResult.status === "fulfilled") {
        setHealth(healthResult.value.data);
      }

      const failed = results.find((result) => result.status === "rejected");

      if (failed) {
        setError(getErrorMessage(failed.reason));
      } else {
        setError("");
      }
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  // ------------------------------------------------
  // Load selected session analytics
  // ------------------------------------------------

  const loadSessionDetails = useCallback(async (sessionId) => {
    if (!sessionId) {
      setSummary(null);
      setProtocols(null);
      setTimeline(null);
      setIndicators(null);
      return;
    }

    const results = await Promise.allSettled([
      getSessionSummary(sessionId),
      getSessionProtocols(sessionId),
      getSessionTimeline(sessionId),
      getSessionIndicators(sessionId),
    ]);

    if (results[0].status === "fulfilled") {
      setSummary(results[0].value.data);
    }

    if (results[1].status === "fulfilled") {
      setProtocols(results[1].value.data);
    }

    if (results[2].status === "fulfilled") {
      setTimeline(results[2].value.data);
    }

    if (results[3].status === "fulfilled") {
      setIndicators(results[3].value.data);
    }
  }, []);

  // ------------------------------------------------
  // Load packets using current filters and page
  // ------------------------------------------------

  const loadPackets = useCallback(
    async (sessionId, filters = packetFilters, page = packetPage) => {
      if (!sessionId) {
        setPackets(null);
        setSelectedPacket(null);
        return;
      }

      setPacketLoading(true);

      try {
        const params = getPacketParams(filters, page);
        const response = await getSessionPackets(sessionId, params);

        setPackets(response.data);

        // If the selected packet is no longer on this page, clear its details.
        const currentItems = response.data?.items ?? [];

        setSelectedPacket((current) => {
          if (!current) return null;

          const stillExists = currentItems.some(
            (item) => item.id === current.id
          );

          return stillExists ? current : null;
        });
      } catch (err) {
        setError(getErrorMessage(err));
      } finally {
        setPacketLoading(false);
      }
    },
    [packetFilters, packetPage]
  );

  // ------------------------------------------------
  // Initial load
  // ------------------------------------------------

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  // Load analytics when the selected session changes.
  useEffect(() => {
    if (!selectedSession) {
      setSummary(null);
      setProtocols(null);
      setTimeline(null);
      setIndicators(null);
      setPackets(null);
      setSelectedPacket(null);
      return;
    }

    setPacketPage(1);
    setSelectedPacket(null);
    loadSessionDetails(selectedSession);
  }, [selectedSession, loadSessionDetails]);

  // Load packets when the session, filters or page changes.
  useEffect(() => {
    if (selectedSession) {
      loadPackets(selectedSession, packetFilters, packetPage);
    }
  }, [selectedSession, packetFilters, packetPage, loadPackets]);

  // ------------------------------------------------
  // Auto-refresh while monitoring is running
  // ------------------------------------------------

  useEffect(() => {
    if (!running) return undefined;

    const interval = window.setInterval(() => {
      loadOverview();
      if (selectedSession) {
        loadSessionDetails(selectedSession);
      }
    }, 5000);

    return () => window.clearInterval(interval);
  }, [running, selectedSession, loadOverview, loadSessionDetails]);

  // ------------------------------------------------
  // Start and stop monitoring
  // ------------------------------------------------

  const handleStart = async () => {
    if (!selectedInterface) {
      setError("Please select a network interface first.");
      return;
    }

    setActionLoading(true);
    setError("");

    try {
      await startMonitoring(selectedInterface);
      await loadOverview();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setActionLoading(false);
    }
  };

  const handleStop = async () => {
    setActionLoading(true);
    setError("");

    try {
      await stopMonitoring();
      await loadOverview();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setActionLoading(false);
    }
  };

  const handleRefresh = async () => {
    setLoading(true);
    await loadOverview();

    if (selectedSession) {
      await loadSessionDetails(selectedSession);
      await loadPackets(selectedSession, packetFilters, packetPage);
    }
  };

  // ------------------------------------------------
  // Packet filter input changes
  // ------------------------------------------------

  const handleFilterChange = (event) => {
    const { name, value } = event.target;

    setPacketFilters((current) => ({
      ...current,
      [name]: value,
    }));
  };

  // ------------------------------------------------
  // Search packets
  // ------------------------------------------------

  const handlePacketSearch = async (event) => {
    event?.preventDefault();

    if (!selectedSession) {
      setError("Select a capture session first.");
      return;
    }

    setError("");
    setPacketPage(1);
    setSelectedPacket(null);

    await loadPackets(selectedSession, packetFilters, 1);
  };

  // ------------------------------------------------
  // Clear packet filters
  // ------------------------------------------------

  const handleClearFilters = async () => {
    const emptyFilters = {
      src_ip: "",
      dst_ip: "",
      protocol: "",
      port: "",
      direction: "",
    };

    setPacketFilters(emptyFilters);
    setPacketPage(1);
    setSelectedPacket(null);

    if (selectedSession) {
      await loadPackets(selectedSession, emptyFilters, 1);
    }
  };

  // ------------------------------------------------
  // Packet pagination
  // ------------------------------------------------

  const handlePacketPage = async (nextPage) => {
    if (nextPage < 1 || nextPage > packetPages) return;

    setPacketPage(nextPage);
    setSelectedPacket(null);

    await loadPackets(selectedSession, packetFilters, nextPage);
  };

  // ------------------------------------------------
  // Export all matching packets to CSV
  // ------------------------------------------------

  const handleExportPackets = async () => {
    if (!selectedSession) {
      setError("Select a capture session before exporting.");
      return;
    }

    setExportLoading(true);
    setError("");

    try {
      const exportLimit = 200;
      const firstResponse = await getSessionPackets(selectedSession, {
        ...getPacketParams(packetFilters, 1),
        limit: exportLimit,
        offset: 0,
      });

      const total = Number(firstResponse.data?.total ?? 0);
      let allPackets = [...(firstResponse.data?.items ?? [])];

      for (let offset = exportLimit; offset < total; offset += exportLimit) {
        const response = await getSessionPackets(selectedSession, {
          ...getPacketParams(packetFilters, 1),
          limit: exportLimit,
          offset,
        });

        allPackets = allPackets.concat(response.data?.items ?? []);
      }

      if (!allPackets.length) {
        setError("There are no packets to export.");
        return;
      }

      const columns = [
        "id",
        "time",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "transport",
        "basis",
        "encrypted",
        "length",
        "direction",
        "tcp_flags",
        "stack",
      ];

      const rows = [
        columns.map(csvEscape).join(","),
        ...allPackets.map((packet) =>
          columns
            .map((column) => {
              const value = Array.isArray(packet[column])
                ? packet[column].join(" | ")
                : packet[column];

              return csvEscape(value);
            })
            .join(",")
        ),
      ];

      const csv = rows.join("\r\n");
      const blob = new Blob([csv], {
        type: "text/csv;charset=utf-8;",
      });

      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");

      link.href = url;
      link.download = `network-packets-session-${selectedSession}.csv`;

      document.body.appendChild(link);
      link.click();
      link.remove();

      URL.revokeObjectURL(url);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setExportLoading(false);
    }
  };

  // ------------------------------------------------
  // Render
  // ------------------------------------------------

  if (loading) {
    return (
      <div className="network-monitoring-page">
        <div className="monitor-loading">Loading network monitoring...</div>
      </div>
    );
  }

  const totals = summary?.totals ?? {};
  const unique = summary?.unique ?? {};
  const rates = summary?.rates ?? {};
  const direction = summary?.direction ?? {};

  const incomingPackets = direction?.incoming?.packets ?? 0;
  const outgoingPackets = direction?.outgoing?.packets ?? 0;

  return (
    <div className="network-monitoring-page">
      {/* Page heading */}
      <div className="monitor-page-header">
        <div>
          <h1>Network Monitoring</h1>
          <p>Monitor network traffic, analyze packets and inspect security indicators.</p>
        </div>

        <button
          type="button"
          className="monitor-refresh-button"
          onClick={handleRefresh}
          disabled={actionLoading}
        >
          Refresh
        </button>
      </div>

      {/* Error message */}
      {error && (
        <div className="monitor-error" role="alert">
          {error}
          <button type="button" onClick={() => setError("")}>
            ×
          </button>
        </div>
      )}

      {/* Monitoring controls */}
      <Panel title="Capture Controls">
        <div className="monitor-controls">
          <div className="monitor-control-field">
            <label htmlFor="monitor-interface">Network Interface</label>

            <select
              id="monitor-interface"
              value={selectedInterface}
              onChange={(event) => setSelectedInterface(event.target.value)}
              disabled={running || actionLoading}
            >
              <option value="">Select an interface</option>

              {interfaces.map((item, index) => (
                <option
                  key={`${getInterfaceId(item)}-${index}`}
                  value={getInterfaceId(item)}
                >
                  {getInterfaceName(item)}
                </option>
              ))}
            </select>
          </div>

          <div className="monitor-control-actions">
            {!running ? (
              <button
                type="button"
                className="monitor-start-button"
                onClick={handleStart}
                disabled={actionLoading || !selectedInterface}
              >
                {actionLoading ? "Starting..." : "Start Monitoring"}
              </button>
            ) : (
              <button
                type="button"
                className="monitor-stop-button"
                onClick={handleStop}
                disabled={actionLoading}
              >
                {actionLoading ? "Stopping..." : "Stop Monitoring"}
              </button>
            )}
          </div>

          <div className="monitor-status">
            <span className={running ? "status-dot running" : "status-dot stopped"} />
            <span>{running ? "Monitoring Running" : "Monitoring Stopped"}</span>
          </div>
        </div>
      </Panel>

      {/* Session selection */}
      <Panel title="Capture Session">
        <div className="monitor-controls">
          <div className="monitor-control-field">
            <label htmlFor="monitor-session">Select Session</label>

            <select
              id="monitor-session"
              value={selectedSession}
              onChange={(event) => setSelectedSession(event.target.value)}
            >
              <option value="">Select a capture session</option>

              {sessions.map((session) => (
                <option
                  key={getSessionId(session)}
                  value={getSessionId(session)}
                >
                  Session #{getSessionId(session)} — {session.interface ?? "Unknown interface"} — {session.status}
                </option>
              ))}
            </select>
          </div>

          <div className="monitor-session-info">
            <span>Available sessions: {sessions.length}</span>
          </div>
        </div>
      </Panel>

      {/* Main statistics */}
      <div className="monitor-stats-grid">
        <StatCard
          title="Total Packets"
          value={formatNumber(totals.packets)}
          subtitle="Packets stored in selected session"
        />

        <StatCard
          title="Total Traffic"
          value={formatBytes(totals.bytes)}
          subtitle="Total captured data"
        />

        <StatCard
          title="Download Speed"
          value={formatSpeed(rates.download_bps)}
          subtitle="Incoming traffic"
        />

        <StatCard
          title="Upload Speed"
          value={formatSpeed(rates.upload_bps)}
          subtitle="Outgoing traffic"
        />

        <StatCard
          title="Unique Hosts"
          value={formatNumber(unique.hosts)}
          subtitle="Distinct source and destination IPs"
        />

        <StatCard
          title="Average Packet Size"
          value={formatBytes(totals.average_packet_bytes)}
          subtitle="Average bytes per packet"
        />
      </div>

      {/* Traffic direction */}
      <div className="monitor-stats-grid">
        <StatCard
          title="Incoming Packets"
          value={formatNumber(incomingPackets)}
          subtitle="Traffic received by this device"
        />

        <StatCard
          title="Outgoing Packets"
          value={formatNumber(outgoingPackets)}
          subtitle="Traffic sent by this device"
        />

        <StatCard
          title="Unique Sources"
          value={formatNumber(unique.sources)}
          subtitle="Distinct source IP addresses"
        />

        <StatCard
          title="Unique Destinations"
          value={formatNumber(unique.destinations)}
          subtitle="Distinct destination IP addresses"
        />
      </div>

      {/* Charts */}
      <div className="monitor-content-grid">
        <Panel title="Protocol Distribution">
          <ProtocolChart protocols={protocols?.protocols ?? []} />
        </Panel>

        <Panel title="Traffic Timeline">
          <TrafficChart points={timeline?.points ?? []} />
        </Panel>
      </div>

      {/* System health */}
      <Panel title="Monitoring System Health">
        {health && Object.keys(health).length ? (
          <div className="monitor-health-grid">
            {Object.entries(health).map(([key, value]) => (
              <div className="monitor-health-item" key={key}>
                <span>{key.replaceAll("_", " ")}</span>
                <strong>
                  {typeof value === "object"
                    ? JSON.stringify(value)
                    : String(value ?? "—")}
                </strong>
              </div>
            ))}
          </div>
        ) : (
          <Empty>System health information is not available.</Empty>
        )}
      </Panel>

      {/* Security indicators */}
      <Panel title="Security Indicators">
        {indicators?.status === "warming_up" && (
          <div className="monitor-warmup-message">
            The indicator engine is warming up.
            {indicators?.warmup?.elapsed_seconds !== undefined && (
              <span>
                {" "}
                Elapsed: {Math.round(indicators.warmup.elapsed_seconds)} seconds.
              </span>
            )}
            {indicators?.warmup?.required_seconds !== undefined && (
              <span>
                {" "}
                Required: {Math.round(indicators.warmup.required_seconds)} seconds.
              </span>
            )}
          </div>
        )}

        {indicators?.note && (
          <p className="monitor-indicator-note">{indicators.note}</p>
        )}

        <IndicatorList data={indicators} />
      </Panel>

      {/* Packet investigation */}
      <Panel
        title="Packet Investigation"
        action={
          <button
            type="button"
            className="monitor-export-button"
            onClick={handleExportPackets}
            disabled={!selectedSession || exportLoading || packetLoading}
          >
            {exportLoading ? "Exporting..." : "Export CSV"}
          </button>
        }
      >
        <form className="monitor-filter-grid" onSubmit={handlePacketSearch}>
          <div className="monitor-control-field">
            <label htmlFor="filter-src-ip">Source IP</label>
            <input
              id="filter-src-ip"
              name="src_ip"
              type="text"
              placeholder="Example: 192.168.1.10"
              value={packetFilters.src_ip}
              onChange={handleFilterChange}
            />
          </div>

          <div className="monitor-control-field">
            <label htmlFor="filter-dst-ip">Destination IP</label>
            <input
              id="filter-dst-ip"
              name="dst_ip"
              type="text"
              placeholder="Example: 8.8.8.8"
              value={packetFilters.dst_ip}
              onChange={handleFilterChange}
            />
          </div>

          <div className="monitor-control-field">
            <label htmlFor="filter-protocol">Protocol / Transport</label>
            <input
              id="filter-protocol"
              name="protocol"
              type="text"
              placeholder="Example: TCP, UDP, HTTPS"
              value={packetFilters.protocol}
              onChange={handleFilterChange}
            />
          </div>

          <div className="monitor-control-field">
            <label htmlFor="filter-port">Port</label>
            <input
              id="filter-port"
              name="port"
              type="number"
              min="0"
              max="65535"
              placeholder="Example: 443"
              value={packetFilters.port}
              onChange={handleFilterChange}
            />
          </div>

          <div className="monitor-control-field">
            <label htmlFor="filter-direction">Direction</label>
            <select
              id="filter-direction"
              name="direction"
              value={packetFilters.direction}
              onChange={handleFilterChange}
            >
              {DIRECTIONS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>

          <div className="monitor-filter-actions">
            <button
              type="submit"
              className="monitor-search-button"
              disabled={!selectedSession || packetLoading}
            >
              {packetLoading ? "Searching..." : "Search"}
            </button>

            <button
              type="button"
              className="monitor-clear-button"
              onClick={handleClearFilters}
              disabled={!selectedSession || packetLoading}
            >
              Clear
            </button>
          </div>
        </form>

        {/* Packet count and page information */}
        <div className="monitor-packet-summary">
          <span>
            Matching packets: <strong>{formatNumber(packetTotal)}</strong>
          </span>

          <span>
            Page {packetTotal === 0 ? 0 : packetPage} of{" "}
            {packetTotal === 0 ? 0 : packetPages}
          </span>
        </div>

        {/* Packet table */}
        {packetLoading ? (
          <Empty>Loading packets...</Empty>
        ) : packetItems.length === 0 ? (
          <Empty>
            No packets found. Start monitoring or change your search filters.
          </Empty>
        ) : (
          <div className="monitor-table-wrapper">
            <table className="monitor-packet-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source IP</th>
                  <th>Source Port</th>
                  <th>Destination IP</th>
                  <th>Destination Port</th>
                  <th>Protocol</th>
                  <th>Transport</th>
                  <th>Length</th>
                  <th>Direction</th>
                  <th>Action</th>
                </tr>
              </thead>

              <tbody>
                {packetItems.map((packet) => (
                  <tr key={packet.id}>
                    <td>{formatDate(packet.time)}</td>
                    <td>{packet.src_ip ?? "—"}</td>
                    <td>{packet.src_port ?? "—"}</td>
                    <td>{packet.dst_ip ?? "—"}</td>
                    <td>{packet.dst_port ?? "—"}</td>
                    <td>{packet.protocol ?? "—"}</td>
                    <td>{packet.transport ?? "—"}</td>
                    <td>{formatBytes(packet.length)}</td>
                    <td>{packet.direction ?? "—"}</td>
                    <td>
                      <button
                        type="button"
                        className="monitor-inspect-button"
                        onClick={() => setSelectedPacket(packet)}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination */}
        <div className="monitor-pagination">
          <button
            type="button"
            onClick={() => handlePacketPage(packetPage - 1)}
            disabled={packetPage <= 1 || packetLoading}
          >
            Previous
          </button>

          <span>
            {packetTotal === 0
              ? "No results"
              : `Showing ${(packetPage - 1) * PACKET_PAGE_SIZE + 1}–${Math.min(
                  packetPage * PACKET_PAGE_SIZE,
                  packetTotal
                )} of ${formatNumber(packetTotal)}`}
          </span>

          <button
            type="button"
            onClick={() => handlePacketPage(packetPage + 1)}
            disabled={packetPage >= packetPages || packetLoading}
          >
            Next
          </button>
        </div>

        {/* Selected packet details */}
        {selectedPacket && (
          <div className="monitor-packet-details">
            <div className="monitor-packet-header">
              <div>
                <h3>Packet Details</h3>
                <p>Packet ID: {selectedPacket.id}</p>
              </div>

              <button
                type="button"
                onClick={() => setSelectedPacket(null)}
                aria-label="Close packet details"
              >
                ×
              </button>
            </div>

            <div className="monitor-detail-grid">
              <div className="monitor-detail-item">
                <span>Captured Time</span>
                <strong>{formatDate(selectedPacket.time)}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Source IP</span>
                <strong>{selectedPacket.src_ip ?? "—"}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Source Port</span>
                <strong>{selectedPacket.src_port ?? "—"}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Destination IP</span>
                <strong>{selectedPacket.dst_ip ?? "—"}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Destination Port</span>
                <strong>{selectedPacket.dst_port ?? "—"}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Protocol</span>
                <strong>{selectedPacket.protocol ?? "—"}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Transport</span>
                <strong>{selectedPacket.transport ?? "—"}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Packet Length</span>
                <strong>{formatBytes(selectedPacket.length)}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Direction</span>
                <strong>{selectedPacket.direction ?? "—"}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Protocol Identification Basis</span>
                <strong>{selectedPacket.basis ?? "—"}</strong>
              </div>

              <div className="monitor-detail-item">
                <span>Encrypted</span>
                <strong>
                  {selectedPacket.encrypted === true
                    ? "Yes"
                    : selectedPacket.encrypted === false
                      ? "No"
                      : "Unknown"}
                </strong>
              </div>

              <div className="monitor-detail-item">
                <span>TCP Flags</span>
                <strong>{selectedPacket.tcp_flags ?? "—"}</strong>
              </div>
            </div>

            <div className="monitor-packet-stack">
              <strong>Protocol Stack</strong>
              <p>
                {Array.isArray(selectedPacket.stack)
                  ? selectedPacket.stack.join(" → ")
                  : selectedPacket.stack ?? "No protocol stack information"}
              </p>
            </div>
          </div>
        )}
      </Panel>

      {/* Session information */}
      <Panel title="Selected Session Information">
        {summary?.session ? (
          <div className="monitor-health-grid">
            <div className="monitor-health-item">
              <span>Session ID</span>
              <strong>{summary.session.id}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Interface</span>
              <strong>{summary.session.interface ?? "—"}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Status</span>
              <strong>{summary.session.status ?? "—"}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Started At</span>
              <strong>{formatDate(summary.session.started_at)}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Stopped At</span>
              <strong>{formatDate(summary.session.stopped_at)}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Packets Captured</span>
              <strong>{formatNumber(summary.session.packets_captured)}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Packets Stored</span>
              <strong>{formatNumber(summary.session.packets_stored)}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Queue Dropped</span>
              <strong>{formatNumber(summary.session.queue_dropped)}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Database Dropped</span>
              <strong>{formatNumber(summary.session.db_dropped)}</strong>
            </div>

            <div className="monitor-health-item">
              <span>Malformed Packets</span>
              <strong>{formatNumber(summary.session.malformed)}</strong>
            </div>
          </div>
        ) : (
          <Empty>Select a session to view its information.</Empty>
        )}
      </Panel>
    </div>
  );
}
