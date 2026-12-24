// NetShield AI — Threat intelligence report (Module 6)
// Developed by Krish | SKK Projects
"use client";
import { useState } from "react";
import AppShell from "@/components/AppShell";
import { BarChart } from "@/components/Charts";
import { Empty, ErrorNote, Panel, RiskBar } from "@/components/ui";
import { api, downloadText } from "@/lib/api";
import { usePolling } from "@/lib/usePolling";

export default function IntelligencePage() {
  const intel = usePolling(() => api("/api/analytics/threat-intel?minutes=1440"), 15000);
  const [err, setErr] = useState("");

  async function downloadReport() {
    try {
      const text = await api("/api/analytics/report?minutes=1440", { text: true });
      downloadText(`netshield-threat-report-${new Date().toISOString().slice(0, 10)}.md`, text);
    } catch (e) { setErr(e.message); }
  }

  return (
    <AppShell title="Threat intelligence" actions={
      <button className="btn-primary" onClick={downloadReport}>Download threat report</button>}>
      <ErrorNote message={intel.error || err} />

      {intel.data && (
        <div className="grid lg:grid-cols-3 gap-4">
          <Panel title="Top attackers" subtitle="Last 24 hours, with reputation from the threat feed" className="lg:col-span-2">
            {intel.data.top_attackers.length === 0 ? <Empty>No attackers seen.</Empty> : (
              <div className="overflow-x-auto">
                <table className="table">
                  <thead><tr><th>IP address</th><th>Attacks</th><th>Main attack</th><th>Reputation</th><th>Country</th><th>Max risk</th></tr></thead>
                  <tbody>
                    {intel.data.top_attackers.map((a) => (
                      <tr key={a.ip}>
                        <td className="ip">{a.ip}</td><td className="tabular-nums">{a.attacks}</td><td>{a.main_attack}</td>
                        <td className={a.reputation === "Unknown" ? "text-muted" : "text-sev-critical"}>{a.reputation}</td>
                        <td>{a.country}</td><td><RiskBar score={a.max_risk} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
          <Panel title="Most targeted services">
            <BarChart horizontal labels={intel.data.top_targets.map((t) => t.target)} data={intel.data.top_targets.map((t) => t.attacks)} height={300} label="Attacks" />
          </Panel>
        </div>
      )}

    </AppShell>
  );
}
