import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { getOverview } from "../../api/anomaly";
import { formatBytes, formatNumber } from "../monitoring/format";
import { TABS, TIME_WINDOWS } from "./config";
import { ErrorBanner, StatCard, usePolled } from "./ui";
import BehaviorTab from "./BehaviorTab";
import SuspiciousTab from "./SuspiciousTab";
import PatternTab from "./PatternTab";
import ClassificationTab from "./ClassificationTab";

export default function AnomalyDetection({ initialTab = "behavior" }) {
  const navigate = useNavigate();
  const [hours, setHours] = useState("1");
  const [tab, setTab] = useState(initialTab);
  useEffect(() => setTab(initialTab), [initialTab]);
  const [tick, setTick] = useState(0); // bumping this makes every tab and the cards reload

  const overview = usePolled(() => getOverview(Number(hours)), [hours, tick], 20000);
  const o = overview.data;
  const refresh = () => setTick((n) => n + 1);

  return (
    <div className="an-page">
      <div className="an-header">
        <div>
          <span className="an-eyebrow">Network intelligence</span>
          <h1>Anomaly Detection</h1>
          <p>
            Analyze network behavior, identify suspicious activity, learn recurring communication
            patterns and assess anomaly risk. All results are explainable rules computed from your
            captured traffic. Packet payloads are never stored or read.
          </p>
        </div>
        <div className="an-actions">
          <select className="an-select" value={hours} onChange={(e) => setHours(e.target.value)}>
            {TIME_WINDOWS.map((w) => (
              <option key={w.value} value={w.value}>
                {w.label}
              </option>
            ))}
          </select>
          <button className="an-btn an-btn-ghost" onClick={refresh}>
            Refresh
          </button>
        </div>
      </div>

      <ErrorBanner message={overview.error} onRetry={overview.reload} />

      <div className="an-grid an-grid-5">
        <StatCard label="Packets analyzed" value={formatNumber(o?.packets_analyzed)} hint="Selected observation window" />
        <StatCard label="Unique source IPs" value={formatNumber(o?.unique_source_ips)} hint="Observed source endpoints" />
        <StatCard label="New IP addresses" value={formatNumber(o?.new_ips)} hint="First seen in this window" />
        <StatCard label="Classified findings" value={formatNumber(o?.classified_findings)} hint="Risk-scored assessments" />
        <StatCard label="Pending team reports" value={formatNumber(o?.pending_reports)} hint="Awaiting team-lead decision" />
      </div>

      <div className="an-tabs">
        {TABS.map((t) => (
          <button key={t.key} className={`an-tab ${tab === t.key ? "active" : ""}`} onClick={() => { setTab(t.key); navigate(`/anomaly-detection/${({ behavior: "network-behavior", suspicious: "suspicious-activity", patterns: "pattern-recognition", classification: "classification" })[t.key]}`); }}>
            <span>{t.number}</span>
            {t.label}
          </button>
        ))}
      </div>

      {tab === "behavior" && <BehaviorTab hours={hours} tick={tick} />}
      {tab === "suspicious" && <SuspiciousTab hours={hours} tick={tick} onChanged={refresh} />}
      {tab === "patterns" && <PatternTab tick={tick} />}
      {tab === "classification" && <ClassificationTab hours={hours} tick={tick} />}

      {o && (
        <p className="an-footnote">
          Traffic volume in this window: {formatBytes(o.traffic_bytes)}. Data source: PostgreSQL / TShark.
        </p>
      )}
    </div>
  );
}