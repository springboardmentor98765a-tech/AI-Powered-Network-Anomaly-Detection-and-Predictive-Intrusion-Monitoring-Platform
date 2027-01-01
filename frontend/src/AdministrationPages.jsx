import React, { useEffect, useState } from "react";

const API = import.meta.env.VITE_API_URL || "http://localhost:8000";

async function request(path) {
  const response = await fetch(`${API}${path}`, {
    credentials: "include",
    cache: "no-store"
  });

  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }

  return response.json();
}

function downloadJSON(name, data) {
  const blob = new Blob(
    [JSON.stringify(data, null, 2)],
    { type: "application/json" }
  );

  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function OrganizationReports({ user }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    setError("");

    try {
      setData(await request("/monitoring/summary"));
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  const metrics = [
    ["Total network flows", data?.total_flows],
    ["Normal traffic", data?.normal_flows],
    ["Attack-labeled traffic", data?.attack_flows],
    ["Unknown traffic", data?.unknown_flows]
  ];

  return (
    <section className="m7">
      <h1>Organization Reports</h1>
      <p>Historical network security reporting and account context.</p>

      <div className="m7-metrics">
        <div>
          <small>Organization</small>
          <h2>{user?.organization_name || "Not assigned"}</h2>
        </div>
        <div>
          <small>Access role</small>
          <h2>{user?.role}</h2>
        </div>
        <div>
          <small>Report source</small>
          <h2>CIC-IDS2018</h2>
        </div>
      </div>

      <p>
        These statistics describe the shared historical benchmark
        dataset, not private organization traffic or confirmed
        organization incidents.
      </p>

      <button disabled={loading} onClick={load}>
        {loading ? "Refreshing..." : "Refresh report"}
      </button>

      <button disabled={!data} onClick={() =>
        downloadJSON("netshield-historical-report.json", {
          generated_at: new Date().toISOString(),
          organization: user?.organization_name || null,
          scope: "SHARED_HISTORICAL_BENCHMARK",
          summary: data
        })
      }>
        Download report
      </button>

      <button onClick={() => window.print()}>
        Print report / Save PDF
      </button>

      {error && <p role="alert">{error}</p>}

      <h2>Historical traffic summary</h2>

      <div className="m7-metrics">
        {metrics.map(([label, value]) => (
          <div key={label}>
            <small>{label}</small>
            <h2>{value == null ? "Unavailable" : value.toLocaleString()}</h2>
          </div>
        ))}
      </div>

      <h2>Reporting scope</h2>
      <p>
        Organization-specific operational analytics require
        verified organization ownership of security records.
      </p>
    </section>
  );
}

export function SystemConfiguration({ user }) {
  const [checks, setChecks] = useState([]);
  const [busy, setBusy] = useState(false);

  const cloud = API.startsWith("/") ||
    !/localhost|127\.0\.0\.1/.test(API);

  async function runChecks() {
    setBusy(true);

    const endpoints = [
      ["Authentication service", "/auth/me"],
      ["Historical dataset", "/monitoring/summary"],
      ["AI detection engine", "/ml/status"],
      ["Notification service", "/notifications"],
      ["Live capture adapters", "/live/interfaces"]
    ];

    const results = await Promise.all(
      endpoints.map(async ([name, path]) => {
        try {
          const data = await request(path);
          const detail = path === "/ml/status"
            ? (data.engine_ready ? "Engine ready" : "Engine not ready")
            : path === "/live/interfaces"
            ? `${data.length} server adapters available`
            : "API responding";

          return { name, status: "Connected", detail };
        } catch (e) {
          return { name, status: "Unavailable", detail: e.message };
        }
      })
    );

    setChecks(results);
    setBusy(false);
  }

  useEffect(() => { runChecks(); }, []);

  return (
    <section className="m7">
      <h1>System Configuration</h1>
      <p>Deployment configuration and service diagnostics.</p>

      <div className="m7-metrics">
        {[
          ["Environment", cloud ? "Cloud" : "Local"],
          ["Authentication", "Session-based JWT"],
          ["Monitoring source", "CIC-IDS2018"],
          ["Current role", user?.role],
          ["API connection", cloud ? "Cloud API" : "Local API"],
          ["Capture location", cloud ? "Server only" : "Local host"]
        ].map(([name, value]) => (
          <div key={name}>
            <small>{name}</small>
            <h2>{value}</h2>
          </div>
        ))}
      </div>

      <h2>Service health</h2>

      <button disabled={busy} onClick={runChecks}>
        {busy ? "Checking services..." : "Run diagnostics"}
      </button>

      <button disabled={!checks.length} onClick={() =>
        downloadJSON("netshield-diagnostics.json", {
          generated_at: new Date().toISOString(),
          checks
        })
      }>
        Download diagnostics
      </button>

      <table cellPadding="12">
        <thead>
          <tr>
            <th>Service</th>
            <th>Connection</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          {checks.map(row => (
            <tr key={row.name}>
              <td>{row.name}</td>
              <td>{row.status}</td>
              <td>{row.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2>Security configuration</h2>
      <p>Authentication and authorization are enforced by the backend.</p>
      <p>Database credentials and signing secrets are not exposed.</p>
      <p>Server configuration changes require authorized deployment access.</p>
    </section>
  );
}
