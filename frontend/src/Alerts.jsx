import { readApiResponse } from "./apiResponse";
import ManagedAlerts from "./ManagedAlerts";
import React, { useState, useEffect } from "react";

import {
  ShieldAlert,
  AlertTriangle,
  Network,
  Download,
  RefreshCw
} from "lucide-react";

import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  Legend,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid
} from "recharts";

const API = (import.meta.env.VITE_API_URL || "http://localhost:8000");

const COLORS = [
  "#ef4444",
  "#f59e0b",
  "#3b82f6",
  "#a855f7"
];

const panel = {
  background: "#111827",
  border: "1px solid #263449",
  borderRadius: "12px",
  padding: "20px",
  marginBottom: "20px"
};

const control = {
  background: "#0f172a",
  color: "#ffffff",
  border: "1px solid #334155",
  borderRadius: "6px",
  padding: "10px 14px"
};

const button = {
  ...control,
  background: "#2563eb",
  cursor: "pointer"
};

function HistoricalAlerts({ user }) {
  const [summary, setSummary] = useState(null);
  const [importing, setImporting] = useState(null);
  const [importMessage, setImportMessage] = useState("");

  const canImport = [
    "SECURITY_ANALYST",
    "SOC_TEAM",
    "ADMINISTRATOR"
  ].includes(user?.role);

  async function importAlert(flowId) {

    if (!canImport || importing !== null) return;

    if (!Number.isInteger(Number(flowId)) || Number(flowId) <= 0) {
      setImportMessage("Invalid network flow ID.");
      return;
    }

    setImporting(flowId);
    setImportMessage("");

    try {

      const response = await fetch(`${API}/alerts/import`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          flow_id: Number(flowId)
        })
      });

      const data = await readApiResponse(response);

      if (!response.ok) {
        throw new Error(
        typeof data.detail === "string"
            ? data.detail
          :   "Unable to import alert."
        );
      }

      setImportMessage(
        `Alert #${data.id} is available in Managed Alerts.`
      );

    } catch (err) {
      setImportMessage(err.message);
    } finally {
      setImporting(null);
    }
  }
  const [records, setRecords] = useState([]);
  const [loading, setLoading] = useState(true);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [error, setError] = useState("");
  const [summaryError, setSummaryError] = useState("");

  const [label, setLabel] = useState("");
  const [protocol, setProtocol] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  const [totalRecords, setTotalRecords] = useState(0);
  const [totalPages, setTotalPages] = useState(0);

  // Load alert summary
  useEffect(() => {
    async function loadSummary() {
      try {
        const response = await fetch(
          `${API}/alerts/summary`,
          { credentials: "include" }
        );

        if (!response.ok) {
          throw new Error("Unable to load alert summary.");
        }

        setSummary(await readApiResponse(response));
      } catch (err) {
        setSummaryError(err.message);
      } finally {
        setSummaryLoading(false);
      }
    }

    loadSummary();
  }, []);

  // Load filtered alert records
  useEffect(() => {
    const controller = new AbortController();

    async function loadRecords() {
      setLoading(true);
      setError("");

      try {
        const params = new URLSearchParams({
          page: String(page),
          page_size: String(pageSize)
        });

        if (label) {
          params.set("label", label);
        }

        if (protocol) {
          params.set("protocol", protocol);
        }

        const response = await fetch(
          `${API}/alerts/records?${params}`,
          {
            credentials: "include",
            signal: controller.signal
          }
        );

        if (!response.ok) {
          throw new Error("Unable to load alert records.");
        }

        const data = await readApiResponse(response);

        setRecords(data.records || []);
        setTotalRecords(data.total_records || 0);
        setTotalPages(data.total_pages || 0);

      } catch (err) {
        if (err.name !== "AbortError") {
          setError(err.message);
          setRecords([]);
          setTotalRecords(0);
          setTotalPages(0);
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    loadRecords();

    return () => controller.abort();

  }, [page, pageSize, label, protocol]);

  // Reset filters
  function resetFilters() {
    setLabel("");
    setProtocol("");
    setPageSize(25);
    setPage(1);
  }

  // Export filtered attack records
  function exportCSV() {
    const params = new URLSearchParams();

    if (label) {
      params.set("label", label);
    }

    if (protocol) {
      params.set("protocol", protocol);
    }

    window.location.href =
      `${API}/alerts/export?${params}`;
  }

  const attackData =
    summary?.attack_distribution || [];

  const protocolData =
    summary?.protocol_distribution || [];

  const ftpCount = attackData.find(
    item => item.attack_type === "FTP-BruteForce"
  )?.count || 0;

  const sshCount = attackData.find(
    item => item.attack_type === "SSH-Bruteforce"
  )?.count || 0;

  function protocolName(value) {
    if (String(value) === "6") return "TCP (6)";
    if (String(value) === "17") return "UDP (17)";
    return String(value);
  }

  const stats = [
    {
      title: "Total Attack Flows",
      value: summary?.total_attack_flows,
      icon: ShieldAlert,
      color: "#ef4444"
    },
    {
      title: "Attack Categories",
      value: summary?.attack_categories,
      icon: AlertTriangle,
      color: "#f59e0b"
    },
    {
      title: "FTP Brute Force",
      value: summary ? ftpCount : null,
      icon: Network,
      color: "#38bdf8"
    },
    {
      title: "SSH Brute Force",
      value: summary ? sshCount : null,
      icon: ShieldAlert,
      color: "#a855f7"
    }
  ];

  return (
    <div style={{ color: "#e2e8f0" }}>

      <h2 style={{ color: "#ffffff" }}>
        Alert Management
      </h2>

      <p style={{ color: "#94a3b8" }}>
        Historical attack analysis and security event investigation
      </p>

      <div style={{
        ...panel,
        background: "#063b2d",
        color: "#4ade80"
      }}>
        Data Source: CIC-IDS2018 |
        Historical Attack-Labelled Network Flows
      </div>

      {summaryLoading && (
        <p style={{ color: "#38bdf8" }}>
          Loading alert statistics...
        </p>
      )}

      {summaryError && (
        <p style={{ color: "#ef4444" }}>
          {summaryError}
        </p>
      )}

      {/* Summary Cards */}

      <div style={{
        display: "grid",
        gridTemplateColumns:
          "repeat(auto-fit, minmax(180px, 1fr))",
        gap: "15px"
      }}>
        {stats.map(item => {
          const Icon = item.icon;

          return (
            <div key={item.title} style={panel}>
              <Icon
                size={25}
                color={item.color}
              />

              <p style={{ color: "#94a3b8" }}>
                {item.title}
              </p>

              <h2 style={{ color: "#ffffff" }}>
                {item.value == null
                  ? "—"
                  : Number(item.value).toLocaleString()}
              </h2>
            </div>
          );
        })}
      </div>

      {/* Attack Charts */}

      <div style={{
        display: "grid",
        gridTemplateColumns:
          "repeat(auto-fit, minmax(300px, 1fr))",
        gap: "20px"
      }}>

        <div style={panel}>
          <h3>Attack Distribution</h3>

          <ResponsiveContainer width="100%" height={280}>
            <PieChart>
              <Pie
                data={attackData}
                dataKey="count"
                nameKey="attack_type"
                outerRadius={90}
                label
              >
                {attackData.map((entry, index) => (
                  <Cell
                    key={entry.attack_type}
                    fill={COLORS[index % COLORS.length]}
                  />
                ))}
              </Pie>

              <Tooltip />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>

        <div style={panel}>
          <h3>Attack Comparison</h3>

          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={attackData}>
              <CartesianGrid
                stroke="#263449"
                strokeDasharray="3 3"
              />

              <XAxis
                dataKey="attack_type"
                stroke="#94a3b8"
              />

              <YAxis stroke="#94a3b8" />
              <Tooltip />

              <Bar
                dataKey="count"
                fill="#ef4444"
                name="Attack Flows"
              />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Protocol Distribution */}

      <div style={panel}>
        <h3>Attack Protocol Distribution</h3>

        {protocolData.map(item => (
          <div
            key={item.protocol}
            style={{
              display: "flex",
              justifyContent: "space-between",
              padding: "12px",
              borderBottom: "1px solid #334155"
            }}
          >
            <span>
              {protocolName(item.protocol)}
            </span>

            <strong>
              {Number(item.count).toLocaleString()}
            </strong>
          </div>
        ))}
      </div>

      {/* Filters and Records */}

      <div style={panel}>
        <h3>Detailed Attack Records</h3>
        {importMessage && (
          <p style={{ color: "#38bdf8" }}>
            {importMessage}
          </p>
        )}

        <p style={{ color: "#94a3b8" }}>
          Filter and investigate historical attack-labelled flows.
        </p>

        <div style={{
          display: "flex",
          flexWrap: "wrap",
          gap: "12px",
          marginBottom: "20px"
        }}>

          <select
            style={control}
            value={label}
            onChange={e => {
              setLabel(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Attack Types</option>

            {attackData.map(item => (
              <option
                key={item.attack_type}
                value={item.attack_type}
              >
                {item.attack_type}
              </option>
            ))}
          </select>

          <select
            style={control}
            value={protocol}
            onChange={e => {
              setProtocol(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All Protocols</option>

            {protocolData.map(item => (
              <option
                key={item.protocol}
                value={item.protocol}
              >
                {protocolName(item.protocol)}
              </option>
            ))}
          </select>

          <select
            style={control}
            value={pageSize}
            onChange={e => {
              setPageSize(Number(e.target.value));
              setPage(1);
            }}
          >
            <option value={25}>25 Records</option>
            <option value={50}>50 Records</option>
            <option value={100}>100 Records</option>
          </select>

          <button
            style={control}
            onClick={resetFilters}
          >
            <RefreshCw size={14} /> Reset
          </button>

          <button
            style={button}
            onClick={exportCSV}
          >
            <Download size={14} /> Export CSV
          </button>
        </div>

        <p>
          {loading
            ? "Loading matching records..."
            : `${totalRecords.toLocaleString()} matching records`}
        </p>

        {error && (
          <p style={{ color: "#ef4444" }}>
            {error}
          </p>
        )}

        {!loading && !error && records.length === 0 && (
          <p>No matching attack records found.</p>
        )}

        {!loading && !error && records.length > 0 && (
          <div style={{ overflowX: "auto" }}>

            <table style={{
              width: "100%",
              borderCollapse: "collapse",
              textAlign: "left"
            }}>
              <thead>
                <tr style={{
                  color: "#94a3b8",
                  borderBottom: "1px solid #334155"
                }}>
                  {[
                    "Timestamp",
                    "Protocol",
                    "Flow Duration (µs)",
                    "Attack Type",
                    "Traffic Type",
                    ...(canImport ? ["Action"] : [])
                  ].map(title => (
                    <th
                      key={title}
                      style={{ padding: "12px" }}
                    >
                      {title}
                    </th>
                  ))}
                </tr>
              </thead>

              <tbody>
                {records.map((record, index) => (
                  <tr
                    key={index}
                    style={{
                      borderBottom: "1px solid #263449"
                    }}
                  >
                    <td style={{ padding: "12px" }}>
                      {record.timestamp}
                    </td>

                    <td style={{ padding: "12px" }}>
                      {protocolName(record.protocol)}
                    </td>

                    <td style={{ padding: "12px" }}>
                      {record.flow_duration}
                    </td>

                    <td style={{ padding: "12px" }}>
                      {record.label}
                    </td>

                    <td style={{
                      padding: "12px",
                      color: "#ef4444"
                    }}>
                      {record.traffic_type}
                    </td>
                    {canImport && (
                      <td style={{ padding: "12px" }}>

                        <button
                          style={button}
                          disabled={
                            importing !== null ||
                            !record.flow_id
                          }
                          onClick={() => importAlert(record.flow_id)}
                        >
                          {importing === record.flow_id
                            ? "Importing..."
                            : "Import Alert"}
                        </button>

                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination */}

        <div style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginTop: "20px"
        }}>

          <button
            style={control}
            disabled={page <= 1 || loading}
            onClick={() => setPage(p => p - 1)}
          >
            Previous
          </button>

          <span>
            Page {totalPages === 0 ? 0 : page}
            {" "}of {totalPages.toLocaleString()}
          </span>

          <button
            style={control}
            disabled={page >= totalPages || loading}
            onClick={() => setPage(p => p + 1)}
          >
            Next
          </button>

        </div>
      </div>
    </div>
  );
}

export default function Alerts({ user }) {

  const [activeTab, setActiveTab] =
    useState("historical");

  return (
    <div>

      <div style={{
        display: "flex",
        gap: "12px",
        marginBottom: "25px"
      }}>

        <button
          style={{
            ...control,
            background:
              activeTab === "historical"
                ? "#2563eb"
                : "#111827",
            cursor: "pointer"
          }}
          onClick={() => setActiveTab("historical")}
        >
          Historical Alerts
        </button>

        <button
          style={{
            ...control,
            background:
              activeTab === "managed"
                ? "#2563eb"
                : "#111827",
            cursor: "pointer"
          }}
          onClick={() => setActiveTab("managed")}
        >
          Managed Alerts
        </button>

      </div>

      {activeTab === "historical" ? (
        <HistoricalAlerts user={user} />
      ) : (
        <ManagedAlerts user={user} />
      )}

    </div>
  );
}