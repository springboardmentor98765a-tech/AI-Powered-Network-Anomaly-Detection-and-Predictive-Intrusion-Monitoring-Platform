
"use client";

import { useState } from "react";

import AppShell from "@/components/AppShell";

import {
  BarChart,
  COLORS,
  DoughnutChart,
  LineChart,
} from "@/components/Charts";

import {
  Empty,
  ErrorNote,
  Panel,
  RiskBar,
  Severity,
  Stat,
} from "@/components/ui";

import {
  api,
  can,
  downloadText,
  fmtBytes,
  fmtTime,
  getUser,
} from "@/lib/api";

import { usePolling } from "@/lib/usePolling";


const ATTACKS = [
  "",
  "BENIGN",
  "DDoS",
  "PortScan",
  "BruteForce",
  "WebAttack",
  "Botnet",
];


// Where each flow came from (stored in traffic_flows.source by the backend).
const SOURCE_LABELS = {
  simulator: "Simulator",
  sensor: "Sensor",
  upload: "CSV upload",
  wireshark_csv: "Wireshark",
};


function buildParams(filters, extra = {}) {

  const params = new URLSearchParams(extra);

  if (filters.src_ip)
    params.set("src_ip", filters.src_ip.trim());

  if (filters.dst_ip)
    params.set("dst_ip", filters.dst_ip.trim());

  if (filters.protocol)
    params.set("protocol", filters.protocol);

  if (filters.port)
    params.set("port", String(filters.port));

  if (filters.attack)
    params.set("attack", filters.attack);

  if (filters.min_risk)
    params.set("min_risk", String(filters.min_risk));

  if (filters.threats_only)
    params.set("threats_only", "true");

  return params;
}


export default function TrafficPage() {

  const user = getUser();

  const [live, setLive] = useState(true);

  const [draftFilters, setDraftFilters] = useState({
    src_ip: "",
    dst_ip: "",
    protocol: "",
    port: "",
    attack: "",
    min_risk: "",
    threats_only: false,
  });

  const [filters, setFilters] = useState({
    src_ip: "",
    dst_ip: "",
    protocol: "",
    port: "",
    attack: "",
    min_risk: "",
    threats_only: false,
  });


  const flowParams = buildParams(
    filters,
    { limit: "60" }
  );

  const statsParams = buildParams(
    filters,
    {
      minutes: "60",
      bucket_minutes: "5",
    }
  );


  const flows = usePolling(
    () => api(`/api/traffic/flows?${flowParams.toString()}`),
    4000,
    live,
    flowParams.toString()
  );

  const stats = usePolling(
    () => api(`/api/traffic/stats?${statsParams.toString()}`),
    8000,
    live,
    statsParams.toString()
  );

  const sensor = usePolling(
    () => api("/api/traffic/sensor/status"),
    5000,
    true
  );


  const s = stats.data;

  const rows = flows.data || [];

  const protocolStats = s?.protocol_stats || [];

  const unknown = s?.unknown_protocols || [];

  const direction = s?.direction;

  const timeline = s?.timeline || [];


  function updateDraft(key, value) {

    setDraftFilters((current) => ({
      ...current,
      [key]: value,
    }));

  }


  function applyFilters(event) {

    event.preventDefault();

    const clamp = (value, min, max) =>
      value === "" ? "" : String(Math.min(max, Math.max(min, Math.round(Number(value) || min))));
    const cleaned = {
      ...draftFilters,
      port: clamp(draftFilters.port, 1, 65535),
      min_risk: draftFilters.min_risk === "" ? "" : clamp(draftFilters.min_risk, 0, 100),
    };
    setDraftFilters(cleaned);
    setFilters(cleaned);

  }


  function clearFilters() {

    const empty = {
      src_ip: "",
      dst_ip: "",
      protocol: "",
      port: "",
      attack: "",
      min_risk: "",
      threats_only: false,
    };

    setDraftFilters(empty);
    setFilters(empty);

  }


  return (

    <AppShell
      title="Network traffic"
      actions={
        <div className="flex items-center gap-3">

          <span className="live-indicator">
            <span
              className={`live-dot ${live ? "" : "opacity-30"}`}
              aria-hidden="true"
            />
            {live ? "Live monitoring" : "Monitoring paused"}
          </span>

          <button
            className="btn-ghost"
            onClick={() => setLive((value) => !value)}
            aria-pressed={live}
          >
            {live ? "Pause" : "Resume"}
          </button>

        </div>
      }
    >

      <div className="space-y-6">

        <ErrorNote message={flows.error || stats.error} />


        {/* =================================================
            1. TRAFFIC KPI OVERVIEW
            ================================================= */}

        <section>

          <div className="soc-section-label">
            Network activity overview · Last 60 minutes
          </div>

          {!s ? (

            <div className="skeleton-grid">

              {Array.from({ length: 4 }).map((_, index) => (

                <div className="skeleton-card" key={index}>

                  <span className="skeleton-line short" />

                  <span
                    className="skeleton-line"
                    style={{ marginTop: 22 }}
                  />

                </div>

              ))}

            </div>

          ) : (

            <div className="soc-kpi-grid">

              <Stat
                label="Network flows"
                value={Number(s.flows || 0).toLocaleString()}
                hint="Filtered flow records"
                tone="signal"
              />

              <Stat
                label="Total packets"
                value={Number(s.total_packets || 0).toLocaleString()}
                hint="Forward + backward packets"
                tone="low"
              />

              <Stat
                label="Data transferred"
                value={fmtBytes(s.total_bytes || 0)}
                hint="Forward + backward bytes"
                tone="high"
              />

              <Stat
                label="Protocols observed"
                value={
                  protocolStats.length ||
                  Object.keys(s.protocols || {}).length
                }
                hint={`${s.unknown_protocol_flows || 0} unclassified flows`}
                tone={
                  (s.unknown_protocol_flows || 0) > 0
                    ? "medium"
                    : "signal"
                }
              />

            </div>

          )}

        </section>


        {/* =================================================
            2. SEARCH AND FILTERS (applied to table and charts)
            ================================================= */}

        <Panel
          title="Search and filter traffic"
          subtitle="Filters apply to the flow table and to every chart on this page."
        >

          <form
            onSubmit={applyFilters}
            className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-6"
          >

            <label className="text-xs text-muted">
              Source IP

              <input
                className="input mt-1"
                value={draftFilters.src_ip}
                onChange={(event) =>
                  updateDraft("src_ip", event.target.value)
                }
                placeholder="e.g. 192.168.1.10"
              />
            </label>


            <label className="text-xs text-muted">
              Destination IP

              <input
                className="input mt-1"
                value={draftFilters.dst_ip}
                onChange={(event) =>
                  updateDraft("dst_ip", event.target.value)
                }
                placeholder="e.g. 10.0.0.5"
              />
            </label>


            <label className="text-xs text-muted">
              Protocol

              <select
                className="input mt-1"
                value={draftFilters.protocol}
                onChange={(event) =>
                  updateDraft("protocol", event.target.value)
                }
              >

                <option value="">All protocols</option>

                {[
                  ...new Set([
                    "TCP",
                    "UDP",
                    "ICMP",
                    ...protocolStats.map((item) => item.protocol),
                    "OTHER",
                  ]),
                ].map((value) => (

                  <option key={value} value={value}>
                    {value}
                  </option>

                ))}

              </select>
            </label>


            <label className="text-xs text-muted">
              Port

              <input
                className="input mt-1"
                type="number"
                min="1"
                max="65535"
                value={draftFilters.port}
                onChange={(event) =>
                  updateDraft("port", event.target.value)
                }
                placeholder="Any port"
              />
            </label>


            <label className="text-xs text-muted">
              AI prediction

              <select
                className="input mt-1"
                value={draftFilters.attack}
                onChange={(event) =>
                  updateDraft("attack", event.target.value)
                }
              >

                {ATTACKS.map((value) => (

                  <option key={value} value={value}>
                    {value || "All predictions"}
                  </option>

                ))}

              </select>
            </label>

            <label className="text-xs text-muted">
              Minimum risk score

              <input
                className="input mt-1"
                type="number"
                min="0"
                max="100"
                value={draftFilters.min_risk}
                onChange={(event) =>
                  updateDraft("min_risk", event.target.value)
                }
                placeholder="0 - 100"
              />
            </label>


            <div className="flex flex-col justify-end gap-2">

              <label className="flex items-center gap-2 text-xs text-muted">

                <input
                  type="checkbox"
                  checked={draftFilters.threats_only}
                  onChange={(event) =>
                    updateDraft("threats_only", event.target.checked)
                  }
                />

                Threats only

              </label>

              <div className="flex gap-2">

                <button
                  type="submit"
                  className="btn-primary flex-1"
                >
                  Apply
                </button>

                <button
                  type="button"
                  className="btn-ghost"
                  onClick={clearFilters}
                >
                  Reset
                </button>

              </div>

            </div>

          </form>

          <p className="mt-3 text-xs text-muted">
            Applied filters:{" "}
            {Object.entries(filters)
              .filter(([, value]) => value !== "" && value !== false)
              .map(([key, value]) => `${key}=${value}`)
              .join(" · ") || "None"}
          </p>

        </Panel>


        {/* =================================================
            3. LIVE NETWORK FLOW TABLE
            ================================================= */}

        <Panel
          title="Network flow records"
          subtitle="Newest first. Each row is one network conversation and the AI's verdict on it. Refreshes every 4 seconds while live."
          actions={
            <span className="text-xs text-muted">
              Latest {rows.length} flows · ● = known-bad IP
            </span>
          }
        >

          {!flows.data ? (

            <Empty>Loading network flows...</Empty>

          ) : rows.length === 0 ? (

            <Empty>No flows match the applied filters.</Empty>

          ) : (

            <div className="overflow-auto max-h-[560px]">

              <table className="table">

                <thead className="sticky top-0 z-10 bg-panel">
                  <tr>
                    <th>Time</th>
                    <th>Source IP</th>
                    <th>Destination</th>
                    <th>AI prediction</th>
                    <th>Risk</th>
                    <th>Anomaly</th>
                    <th>Protocol</th>
                    <th>Packets</th>
                    <th>Bytes</th>
                    <th>Origin</th>
                  </tr>
                </thead>

                <tbody>

                  {rows.map((flow) => (

                    <tr key={flow.id}>

                      <td className="text-muted">
                        {fmtTime(flow.timestamp)}
                      </td>

                      <td className="ip">
                        {flow.src_ip}
                        {flow.threat_intel_hit && (
                          <span
                            className="ml-1 text-sev-critical"
                            title="On the known-bad IP list (threat intelligence)"
                            aria-label="Known-bad IP"
                          >
                            ●
                          </span>
                        )}
                      </td>

                      <td className="ip">
                        {flow.dst_ip}:{flow.dst_port}
                      </td>

                      <td>
                        {flow.predicted_attack === "BENIGN" ? (
                          <span className="text-muted">Normal</span>
                        ) : (
                          <span className="font-semibold text-sev-high">
                            {flow.predicted_attack}
                            <span className="font-normal text-muted">
                              {" "}
                              {Math.round((Number(flow.attack_probability) || 0) * 100)}%
                            </span>
                          </span>
                        )}
                      </td>

                      <td>
                        <RiskBar score={flow.risk_score} />
                      </td>

                      <td>
                        {flow.is_anomaly ? (
                          <span className="text-xs font-semibold text-sev-medium" title={`Anomaly score ${flow.anomaly_score}`}>
                            Unusual
                          </span>
                        ) : (
                          <span className="text-muted">—</span>
                        )}
                      </td>

                      <td>
                        <span className="rounded-md border border-rule px-2 py-1 text-xs">
                          {flow.protocol || "OTHER"}
                        </span>
                      </td>

                      <td className="tabular-nums">
                        {(Number(flow.fwd_packets) || 0) + (Number(flow.bwd_packets) || 0)}
                      </td>

                      <td className="tabular-nums">
                        {fmtBytes((Number(flow.fwd_bytes) || 0) + (Number(flow.bwd_bytes) || 0))}
                      </td>

                      <td className="text-xs text-muted">
                        {SOURCE_LABELS[flow.source] || flow.source}
                      </td>

                    </tr>

                  ))}

                </tbody>

              </table>

            </div>

          )}

        </Panel>

        {/* =================================================
            4. TRAFFIC ANALYTICS
            ================================================= */}

        <section>

          <div className="soc-section-label">
            Traffic analytics and top talkers
          </div>

          <div className="soc-bento">

            <Panel
              title="Traffic activity over time"
              subtitle={`Flows, attacks and anomalies · ${s?.bucket_minutes || 5}-minute buckets`}
              className="soc-span-8"
            >

              {timeline.length ? (

                <LineChart
                  height={270}
                  labels={timeline.map(
                    (point) => fmtTime(point.time)
                  )}
                  datasets={[
                    {
                      label: "Flows",
                      data: timeline.map((point) => point.flows),
                      borderColor: COLORS.signal,
                      backgroundColor: "rgba(255,150,94,.12)",
                      fill: true,
                      tension: 0.3,
                      pointRadius: 0,
                    },
                    {
                      label: "Attack flows",
                      data: timeline.map((point) => point.attacks),
                      borderColor: "#FF6378",
                      tension: 0.3,
                      pointRadius: 0,
                    },
                    {
                      label: "Anomalies",
                      data: timeline.map((point) => point.anomalies),
                      borderColor: "#F2C96B",
                      borderDash: [5, 4],
                      tension: 0.3,
                      pointRadius: 0,
                    },
                  ]}
                />

              ) : (

                <Empty>No timeline data available.</Empty>

              )}

            </Panel>


            <Panel
              title="Top source IPs"
              subtitle="Sources with the most observed flows"
              className="soc-span-4"
            >

              {s?.top_sources?.length ? (

                <BarChart
                  horizontal
                  labels={s.top_sources.map((item) => item.ip)}
                  data={s.top_sources.map((item) => item.flows)}
                  height={270}
                  label="Flows"
                />

              ) : (

                <Empty>No source IP data.</Empty>

              )}

            </Panel>


            <Panel
              title="Top destination IPs"
              subtitle="Destinations receiving the most observed flows"
              className="soc-span-6"
            >

              {s?.top_destinations?.length ? (

                <BarChart
                  horizontal
                  labels={s.top_destinations.map((item) => item.ip)}
                  data={s.top_destinations.map((item) => item.flows)}
                  height={240}
                  label="Flows"
                />

              ) : (

                <Empty>No destination IP data.</Empty>

              )}

            </Panel>


            <Panel
              title="Most used destination ports"
              subtitle="Top destination ports by flow count"
              className="soc-span-6"
            >

              {s?.top_ports?.length ? (

                <BarChart
                  labels={s.top_ports.map(
                    (item) => String(item.port ?? "Unknown")
                  )}
                  data={s.top_ports.map((item) => item.flows)}
                  height={240}
                  label="Flows"
                />

              ) : (

                <Empty>No port statistics.</Empty>

              )}

            </Panel>

          </div>

        </section>


        {/* =================================================
            5. PROTOCOL ANALYSIS
            ================================================= */}

        <section>

          <div className="soc-section-label">
            Protocol analysis
          </div>

          <div className="soc-bento">

            <Panel
              title="Protocol distribution"
              subtitle="Share of observed flows by protocol"
              className="soc-span-4"
            >

              {protocolStats.length ? (

                <DoughnutChart
                  labels={protocolStats.map((item) => item.protocol)}
                  data={protocolStats.map((item) => item.flows)}
                  colors={protocolStats.map(
                    (item, index) =>
                      item.protocol === "OTHER"
                        ? "#FF6378"
                        : COLORS.attack[index % COLORS.attack.length]
                  )}
                  height={230}
                />

              ) : (

                <Empty>
                  No protocol statistics available for this time window.
                </Empty>

              )}

            </Panel>


            <Panel
              title="Protocol-wise statistics"
              subtitle="Flow, packet and byte totals per protocol"
              className="soc-span-8"
            >

              {protocolStats.length ? (

                <div className="overflow-x-auto">

                  <table className="table">

                    <thead>
                      <tr>
                        <th>Protocol</th>
                        <th>Classification</th>
                        <th>Flows</th>
                        <th>Packets</th>
                        <th>Data</th>
                        <th>Flow share</th>
                        <th>Byte share</th>
                      </tr>
                    </thead>

                    <tbody>

                      {protocolStats.map((item) => (

                        <tr key={item.protocol}>

                          <td className="font-semibold text-fog">
                            {item.protocol}
                          </td>

                          <td>
                            {item.classification === "unclassified" ? (
                              <Severity level="Medium" />
                            ) : (
                              <span className="text-xs text-muted">
                                Classified
                              </span>
                            )}
                          </td>

                          <td className="tabular-nums">
                            {Number(item.flows).toLocaleString()}
                          </td>

                          <td className="tabular-nums">
                            {Number(item.packets).toLocaleString()}
                          </td>

                          <td className="tabular-nums">
                            {fmtBytes(item.bytes)}
                          </td>

                          <td className="tabular-nums">
                            {item.flow_percent}%
                          </td>

                          <td className="tabular-nums">
                            {item.byte_percent}%
                          </td>

                        </tr>

                      ))}

                    </tbody>

                  </table>

                </div>

              ) : (

                <Empty>No protocol records found.</Empty>

              )}

            </Panel>

          </div>


          {/* Unknown protocol warning */}

          {unknown.length > 0 && (

            <div
              className="mt-4 rounded-xl border border-amber-500/30 bg-amber-500/[.07] p-4"
              role="status"
            >

              <div className="flex flex-wrap items-center justify-between gap-2">

                <div>

                  <p className="text-sm font-semibold text-amber-200">
                    Unclassified protocols detected
                  </p>

                  <p className="mt-1 text-xs text-muted">
                    These protocol labels are not mapped by the
                    current protocol classifier. Review the source
                    dataset or extend the mapping where appropriate.
                  </p>

                </div>

                <span className="rounded-lg border border-amber-500/30 px-3 py-2 text-xs font-semibold text-amber-200">
                  {s.unknown_protocol_flows} flows · {s.unknown_protocol_types} labels
                </span>

              </div>

              <div className="mt-3 flex flex-wrap gap-2">

                {unknown.map((item) => (

                  <span
                    key={item.protocol}
                    className="rounded-md bg-black/20 px-2 py-1 text-xs text-amber-100"
                  >
                    {item.protocol}: {item.flows}
                  </span>

                ))}

              </div>

            </div>

          )}

        </section>


        {/* =================================================
            6. TRAFFIC DIRECTION
            ================================================= */}

        <section>

          <div className="soc-section-label">
            Traffic direction
          </div>

          <Panel
            title="Inbound and outbound traffic"
            subtitle="Direction is inferred from configured internal CIDR ranges and forward/backward flow counters."
          >

            {direction ? (

              <>

                <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">

                  <DirectionCard
                    label="Inbound data"
                    value={fmtBytes(direction.inbound?.bytes || 0)}
                    packets={direction.inbound?.packets || 0}
                    tone="text-sev-low"
                  />

                  <DirectionCard
                    label="Outbound data"
                    value={fmtBytes(direction.outbound?.bytes || 0)}
                    packets={direction.outbound?.packets || 0}
                    tone="text-signal"
                  />

                  <DirectionCard
                    label="Internal / east-west"
                    value={fmtBytes(direction.east_west?.bytes || 0)}
                    packets={direction.east_west?.packets || 0}
                    tone="text-sev-medium"
                  />

                  <DirectionCard
                    label="External / unclassified"
                    value={fmtBytes(
                      (direction.external?.bytes || 0) +
                      (direction.undetermined?.bytes || 0)
                    )}
                    packets={
                      (direction.external?.packets || 0) +
                      (direction.undetermined?.packets || 0)
                    }
                    tone="text-muted"
                  />

                </div>

                <p className="mt-4 text-xs text-muted">

                  Internal networks:{" "}
                  {direction.internal_cidrs?.join(", ") || "none configured"}.

                  Configure NETSHIELD_INTERNAL_CIDRS in the backend
                  environment for your actual network.

                  Direction is an estimate based on IP ranges,
                  not packet-capture interface metadata.

                </p>

              </>

            ) : (

              <Empty>Direction statistics unavailable.</Empty>

            )}

          </Panel>

        </section>


        {/* =================================================
            7. ADD TRAFFIC DATA (CSV / Wireshark upload, live sensor)
            ================================================= */}

        {can(user, "analyst") && (
          <UploadPanel onDone={() => {
            flows.refresh();
            stats.refresh();
          }} />
        )}

        <LiveSensorPanel
          user={user}
          status={sensor.data}
          error={sensor.error}
          onRefresh={sensor.refresh}
        />


      </div>

    </AppShell>

  );

}


/* =========================================================
   DIRECTION CARD
   ========================================================= */

function DirectionCard({ label, value, packets, tone }) {

  return (

    <div className="rounded-xl border border-rule bg-panel p-4">

      <p className="text-xs text-muted">
        {label}
      </p>

      <p className={`mt-2 text-xl font-semibold tabular-nums ${tone}`}>
        {value}
      </p>

      <p className="mt-1 text-xs text-muted">
        {Number(packets).toLocaleString()} packets
      </p>

    </div>

  );

}


/* =========================================================
   SAMPLE FILES — small, safe example files for a live demo
   ========================================================= */

// Wireshark "Export Packet Dissections → As CSV" format.
// One outside IP knocks on many ports (a port scan) and one normal HTTPS chat.
const SAMPLE_WIRESHARK_CSV = [
  "No.,Time,Source,Destination,Protocol,Length,Info",
  ...[21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 8080]
    .flatMap((port, i) => [
      `${i * 2 + 1},${(i * 0.004).toFixed(3)},45.155.205.233,10.0.1.10,TCP,60,"51515 → ${port} [SYN] Seq=0"`,
      `${i * 2 + 2},${(i * 0.004 + 0.001).toFixed(3)},10.0.1.10,45.155.205.233,TCP,54,"${port} → 51515 [RST, ACK] Seq=1"`,
    ]),
  '40,1.000,192.168.1.25,10.0.1.11,TCP,74,"52000 → 443 [SYN] Seq=0"',
  '41,1.020,10.0.1.11,192.168.1.25,TCP,74,"443 → 52000 [SYN, ACK] Seq=0 Ack=1"',
  '42,1.040,192.168.1.25,10.0.1.11,TCP,66,"52000 → 443 [ACK] Seq=1 Ack=1"',
  '43,1.060,192.168.1.25,10.0.1.11,TLSv1.3,583,"Client Hello"',
  '44,1.110,10.0.1.11,192.168.1.25,TLSv1.3,1514,"Server Hello, Change Cipher Spec"',
  '45,1.300,192.168.1.25,10.0.1.11,TLSv1.3,820,"Application Data"',
  '46,1.420,10.0.1.11,192.168.1.25,TLSv1.3,1514,"Application Data"',
  '47,2.100,192.168.1.25,10.0.1.11,TCP,66,"52000 → 443 [FIN, ACK] Seq=1340 Ack=3029"',
].join("\n");

// NetShield flow CSV format (same feature names the AI model uses).
const SAMPLE_FLOW_CSV = [
  "src_ip,dst_ip,src_port,dst_port,protocol,duration,fwd_packets,bwd_packets,fwd_bytes,bwd_bytes,flow_bytes_per_s,flow_packets_per_s,syn_count,ack_count,rst_count,fin_count,avg_packet_size",
  "192.168.1.20,10.0.1.11,51000,443,TCP,1.8,9,8,3200,5400,4777.8,9.4,1,16,0,1,505.9",
  "192.168.1.31,10.0.1.20,53001,53,UDP,0.05,1,1,74,190,5280,40,0,0,0,0,132",
  "198.51.100.66,10.0.1.10,40001,80,TCP,0.02,9,0,630,0,31500,450,9,0,1,0,70",
  "103.75.201.4,10.0.2.5,41022,22,TCP,5.5,26,24,2860,3360,1130.9,9.1,1,49,0,1,124.4",
  "45.155.205.233,10.0.1.10,51515,3389,TCP,0.003,1,1,44,40,28000,666.7,1,0,1,0,42",
  "91.240.118.172,10.0.3.15,49152,6667,TCP,80,6,6,1260,1140,30,0.15,1,11,0,0,200",
].join("\n");


/* =========================================================
   CSV UPLOAD PANEL
   ========================================================= */

function UploadPanel({ onDone }) {

  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);


  async function upload() {

    if (!file) return;

    setBusy(true);
    setError("");
    setResult(null);

    const form = new FormData();
    form.append("file", file);

    try {

      const response = await api(
        "/api/traffic/upload",
        {
          method: "POST",
          form,
        }
      );

      setResult(response);
      onDone();

    } catch (exception) {

      setError(
        exception.message || "Traffic upload failed."
      );

    } finally {

      setBusy(false);

    }

  }


  return (

    <Panel
      title="Import traffic dataset"
      subtitle="Upload a compatible CICFlowMeter/CICIDS CSV, project flow CSV, or Wireshark packet-list CSV export."
    >

      <div className="flex flex-wrap items-end gap-3">

        <label className="min-w-[240px] flex-1 text-xs text-muted">

          CSV file

          <input
            type="file"
            accept=".csv,text/csv"
            onChange={(event) =>
              setFile(event.target.files?.[0] || null)
            }
            className="input mt-1"
            aria-label="Select traffic CSV file"
          />

        </label>

        <button
          className="btn-primary"
          onClick={upload}
          disabled={!file || busy}
        >
          {busy ? "Analysing…" : "Analyse dataset"}
        </button>

      </div>

      <p className="mt-2 text-xs text-muted">
        In Wireshark use File → Export Packet Dissections → As CSV. Native .pcap/.pcapng files are not accepted. Limit: 10 MiB and 5,000 rows per file.
      </p>

      <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-muted">
        <span>No file ready? Download a sample:</span>
        <button
          type="button"
          className="btn-ghost"
          onClick={() => downloadText("sample-wireshark-export.csv", SAMPLE_WIRESHARK_CSV, "text/csv")}
        >
          Wireshark sample (port scan)
        </button>
        <button
          type="button"
          className="btn-ghost"
          onClick={() => downloadText("sample-network-flows.csv", SAMPLE_FLOW_CSV, "text/csv")}
        >
          Flow CSV sample (mixed attacks)
        </button>
      </div>

      <div className="mt-3">
        <ErrorNote message={error} />
      </div>

      {result && (

        <div
          className="mt-4 rounded-xl border border-emerald-500/25 bg-emerald-500/[.06] p-4"
          role="status"
        >

          <p className="text-sm font-semibold text-emerald-200">
            Dataset analysed successfully
          </p>

          <p className="mt-1 text-sm text-fog">
            {Number(result.rows_processed).toLocaleString()} flows processed.
          </p>

          {result.capture_packets ? (
            <p className="mt-1 text-xs text-muted">
              {Number(result.capture_packets).toLocaleString()} Wireshark packets were aggregated into directional flows.
            </p>
          ) : null}

          {(result.rows_rejected || result.failed_records) ? (
            <p className="mt-1 text-xs text-amber-200">
              {Number(result.rows_rejected || 0).toLocaleString()} malformed rows rejected; {Number(result.failed_records || 0).toLocaleString()} records could not be analysed.
            </p>
          ) : null}

          <div className="mt-3 flex flex-wrap gap-2">

            {Object.entries(result.predictions || {}).map(
              ([name, count]) => (

                <span
                  key={name}
                  className="rounded-md border border-rule bg-panel px-2 py-1 text-xs text-muted"
                >
                  {name}: {count}
                </span>

              )
            )}

          </div>

        </div>

      )}

    </Panel>

  );

}


function LiveSensorPanel({ user, status, error, onRefresh }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  async function control(action) {
    setBusy(true);
    setMessage("");
    try {
      const result = await api(`/api/traffic/sensor/${action}`, { method: "POST" });
      setMessage(result.running ? "Live metadata sensor is running." : "Live metadata sensor stopped.");
      onRefresh();
    } catch (exception) {
      setMessage(exception.message || "Unable to update the live sensor.");
    } finally {
      setBusy(false);
    }
  }

  const available = status?.available;
  return (
    <Panel
      title="Optional live sensor"
      subtitle="Admin-controlled tshark metadata collection. Packet payloads are not captured by NetShield."
    >
      {error && <ErrorNote message={error} />}
      {!status ? <Empty>Checking live sensor availability...</Empty> : (
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <span className={status.running ? "text-sev-low" : "text-muted"}>
            {status.running ? "Running" : available ? "Ready" : "tshark is not installed"}
          </span>
          <span className="text-muted">Interface: {status.interface}</span>
          <span className="text-muted">Packets observed: {Number(status.packets_seen || 0).toLocaleString()}</span>
          <span className="text-muted">Flows saved: {Number(status.flows_processed || 0).toLocaleString()}</span>
          {can(user, "admin") && (
            <button
              className="btn-primary"
              disabled={busy || (!available && !status.running)}
              onClick={() => control(status.running ? "stop" : "start")}
            >
              {busy ? "Updating..." : status.running ? "Stop sensor" : "Start sensor"}
            </button>
          )}
          {status.last_error && <span className="text-sev-critical">{status.last_error}</span>}
          {!available && <span className="text-xs text-muted">Install Wireshark/tshark, then reload this page.</span>}
          {!can(user, "admin") && <span className="text-xs text-muted">Only administrators can start or stop capture.</span>}
        </div>
      )}
      {message && <p className="mt-3 text-sm text-muted" role="status">{message}</p>}
    </Panel>
  );
}
