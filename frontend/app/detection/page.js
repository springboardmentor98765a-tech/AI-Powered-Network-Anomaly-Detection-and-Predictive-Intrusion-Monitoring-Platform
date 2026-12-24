// NetShield AI — Module 7: AI detection (training, classification, behaviour, prediction workflow)
// Developed by Krish | SKK Projects
"use client";
import { useState } from "react";
import AppShell from "@/components/AppShell";
import { BarChart } from "@/components/Charts";
import { Empty, ErrorNote, Panel, RiskBar, Severity, Stat } from "@/components/ui";
import { api, can, downloadText, fmtDateTime, getUser } from "@/lib/api";
import { usePolling } from "@/lib/usePolling";

const pct = (v) => (v === null || v === undefined ? "—" : `${(v * 100).toFixed(1)}%`);

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

const CLASSES = {
  BENIGN: "Normal traffic", DDoS: "DDoS flood", PortScan: "Port scan",
  BruteForce: "Password guessing", WebAttack: "Web attack", Botnet: "Botnet",
};
const DETECTORS = {
  IsolationForest: "Isolation Forest", NearestNormal: "Nearest-normal distance",
};
const FEATURE_NAMES = {
  duration: "Duration", fwd_packets: "Packets sent", bwd_packets: "Packets received", fwd_bytes: "Bytes sent",
  bwd_bytes: "Bytes received", flow_bytes_per_s: "Bytes per second", flow_packets_per_s: "Packets per second",
  syn_count: "SYN flags", ack_count: "ACK flags", rst_count: "RST flags", fin_count: "FIN flags",
  avg_packet_size: "Average packet size", dst_port: "Destination port", protocol_num: "Protocol",
};

export default function DetectionPage() {
  const user = getUser();
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const metrics = usePolling(() => api("/api/detection/metrics"), 10000);
  const datasets = usePolling(() => api("/api/detection/datasets"), 60000);
  const m = metrics.data;

  async function retrain() {
    setErr(""); setMsg("");
    try {
      const r = await api("/api/detection/retrain", { method: "POST" });
      setMsg(r.message);
      metrics.refresh();
    } catch (e) { setErr(e.message); }
  }

  async function downloadReport() {
    try { downloadText("netshield-detection-report.md", await api("/api/detection/report", { text: true })); }
    catch (e) { setErr(e.message); }
  }

  return (
    <AppShell title="AI detection" actions={
      <>
        <button className="btn-ghost" onClick={downloadReport}>Download model report</button>
        {can(user, "admin") && (
          <button className="btn-primary" onClick={retrain} disabled={!m || m.training_in_progress}>
            {m?.training_in_progress ? "Training…" : "Retrain models"}
          </button>
        )}
      </>}>
      <div className="space-y-4">
      <ErrorNote message={metrics.error || err} />
      {m?.last_training_error && <ErrorNote message={`Last retraining failed: ${m.last_training_error}`} />}
      {msg && <p className="text-sm text-sev-low" role="status">{msg}</p>}
      <WorkflowTester />
      <Behavior />
      {m ? <ModelSection m={m} datasets={datasets.data} /> : !metrics.error && <Empty>Loading model results…</Empty>}
      </div>
    </AppShell>
  );
}

/* ---------- Prediction workflow: one flow, step by step ---------- */
function WorkflowTester() {
  const [run, setRun] = useState(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");

  async function test(label) {
    setBusy(label); setErr("");
    try {
      const { flow, real_data } = await api(`/api/detection/example?label=${label}`);
      const { true_label, ...body } = flow; // the AI is never sent the answer
      const result = await api("/api/traffic/analyze", { method: "POST", body });
      setRun({ flow, real_data, result });
    } catch (e) { setErr(e.message); } finally { setBusy(""); }
  }

  const r = run?.result;
  const right = r && r.predicted_attack === run.flow.true_label;
  return (
    <Panel title="Prediction workflow" subtitle="Pick a type of traffic. The app takes one matching flow, hides the answer from the AI, and shows every step.">
      <div className="flex flex-wrap gap-2">
        {Object.entries(CLASSES).map(([key, name]) => (
          <button key={key} className="btn-ghost" disabled={!!busy} onClick={() => test(key)}>
            {busy === key ? "Checking…" : name}
          </button>
        ))}
      </div>
      <div className="mt-3"><ErrorNote message={err} /></div>
      {!r && !err && <p className="mt-3 text-sm text-muted">Nothing is saved: this is a test, so it never creates an alert.</p>}
      {r && (
        <ol className="mt-4 grid gap-3 md:grid-cols-2 xl:grid-cols-5" aria-live="polite">
          <Step n="1" title="Flow arrives">
            <p className="ip break-all">{run.flow.src_ip} → {run.flow.dst_ip}:{run.flow.dst_port}</p>
            <p>{run.flow.fwd_packets + run.flow.bwd_packets} packets in {Number(run.flow.duration).toFixed(3)} s</p>
            <p className="text-muted">{run.real_data ? "Real CICIDS2017 flow the AI never trained on" : "Generated flow"}</p>
          </Step>
          <Step n="2" title="Is it unusual?">
            <p className="text-lg font-semibold">{r.is_anomaly ? "Yes, anomaly" : "No, looks usual"}</p>
            <p>Score {pct(r.anomaly_score)}</p>
            <p className="text-muted">Alarm line is 50%</p>
          </Step>
          <Step n="3" title="Which attack?">
            <p className="text-lg font-semibold">{CLASSES[r.predicted_attack] || r.predicted_attack}</p>
            <p>{pct(r.confidence)} sure</p>
            <p className="text-muted">
              {Object.entries(r.class_probabilities).sort((a, b) => b[1] - a[1]).slice(1, 3)
                .map(([k, v]) => `${CLASSES[k] || k} ${pct(v)}`).join(", ")}
            </p>
          </Step>
          <Step n="4" title="How dangerous?">
            <div className="flex flex-wrap items-center gap-2"><Severity level={r.risk_level} /><RiskBar score={r.risk_score} /></div>
            <p className="text-muted">{r.threat_intel ? `Known bad address: ${r.threat_intel.tag}` : "Address is not on the threat list"}</p>
          </Step>
          <Step n="5" title="Was the AI right?" >
            <p className={`text-lg font-semibold ${right ? "text-sev-low" : "text-sev-critical"}`}>{right ? "Correct" : "Wrong"}</p>
            <p>Real answer: {CLASSES[run.flow.true_label] || run.flow.true_label}</p>
          </Step>
        </ol>
      )}
    </Panel>
  );
}

function Step({ n, title, children }) {
  return (
    <li className="rounded-xl border border-rule p-3 text-xs space-y-1">
      <p className="text-muted">{n}. {title}</p>
      {children}
    </li>
  );
}

/* ---------- Behavioural analysis ---------- */
function Behavior() {
  const { data, error } = usePolling(() => api("/api/detection/behavior?minutes=60"), 15000);
  return (
    <Panel title="Behavioural analysis"
      subtitle={data?.hosts_analyzed ? `${data.hosts_analyzed} computers seen in the last hour. A typical one makes ${plural(data.baseline.typical_flows, "connection")} to ${plural(data.baseline.typical_ports, "port")}. The table shows who differs most.` : "What each computer did in the last hour, compared with the others."}>
      <ErrorNote message={error} />
      {!data ? !error && <Empty>Loading behaviour…</Empty> : data.hosts.length === 0 ? <Empty>No traffic in the last hour.</Empty> : (
        <div className="overflow-x-auto">
          <table className="table">
            <thead><tr><th>Computer</th><th>Behaviour</th><th>Score</th><th>Flows</th><th>Attacks</th><th>Ports</th></tr></thead>
            <tbody>
              {data.hosts.slice(0, 8).map((h) => (
                <tr key={h.ip}>
                  <td className="ip">{h.ip}</td>
                  <td style={{ minWidth: 240, whiteSpace: "normal" }}>{h.pattern}<span className="block text-xs text-muted">{h.reasons.join("; ")}</span></td>
                 <td><RiskBar score={h.behavior_score} /></td>
                  <td className="tabular-nums">{h.flows}</td><td className="tabular-nums">{h.attack_flows}</td>
                  <td className="tabular-nums">{h.distinct_ports}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

/* ---------- Model training results ---------- */
function ModelSection({ m, datasets }) {
  const synthetic = String(m.data_source || "").toLowerCase().includes("synthetic");
  const perDataset = Object.entries(m.per_dataset || {});
  const detectors = Object.entries(m.anomaly_models || { [m.anomaly_detector.model]: m.anomaly_detector });
  const importance = Object.entries(m.feature_importance || {}).slice(0, 8);
  const files = datasets ? datasets.cicids2017_files + datasets.unsw_nb15_files : 0;
  return (
    <div className="space-y-4">
      <div className="soc-section-label">Model training and accuracy</div>
      {synthetic && (
        <p className="rounded-xl border border-amber-500/30 bg-amber-500/[.07] p-3 text-xs text-amber-100">
          These scores come from built-in synthetic data. Train with CICIDS2017 or UNSW-NB15 for real benchmark numbers.
        </p>
      )}
      <p className="text-sm text-muted">
        Trained {fmtDateTime(m.trained_at)} on {m.rows_used.toLocaleString()} rows ({m.data_source}).
        Every score is measured on rows the models never saw.
        {files > 0 && ` ${files} dataset files are ready for retraining.`}
      </p>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <Stat label="Attack type accuracy" value={pct(m.classifier.accuracy)} tone="signal" hint={`${m.best_model}, both datasets`} />
        <Stat label="F1-score" value={pct(m.classifier.f1)} hint={`Precision ${pct(m.classifier.precision)}, recall ${pct(m.classifier.recall)}`} />
        <Stat label="Attacks caught" value={pct(m.security.detection_rate)} tone="low" hint="Threat detection rate" />
        <Stat label="False alarms" value={pct(m.security.false_positive_rate)} tone="medium" hint="Normal flows wrongly flagged" />
      </div>

      <div className="grid xl:grid-cols-2 gap-4">
        {perDataset.length > 0 && (
          <Panel title="Results per dataset" subtitle="UNSW-NB15 is harder: its files have no port numbers and its attack names only roughly match our six classes.">
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>Dataset</th><th>Test rows</th><th>Accuracy</th><th>F1</th><th>Attacks caught</th><th>False alarms</th></tr></thead>
                <tbody>
                  {perDataset.map(([name, r]) => (
                    <tr key={name}><td>{name}</td><td className="tabular-nums">{r.test_rows.toLocaleString()}</td>
                      <td>{pct(r.classifier.accuracy)}</td><td>{pct(r.classifier.f1)}</td>
                      <td>{pct(r.security.detection_rate)}</td><td>{pct(r.security.false_positive_rate)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )}
        <Panel title="Attack classification models" subtitle="Both are trained on the same rows; the one with the better F1-score is used.">
          <div className="overflow-x-auto">
            <table className="table">
              <thead><tr><th>Model</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead>
              <tbody>
                {Object.entries(m.models).map(([name, r]) => (
                  <tr key={name}><td>{name}{name === m.best_model && <span className="ml-2 text-xs text-signal">in use</span>}</td>
                    <td>{pct(r.accuracy)}</td><td>{pct(r.precision)}</td><td>{pct(r.recall)}</td><td>{pct(r.f1)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="Anomaly detection models" subtitle="These learn only normal traffic and never see attack names, so they catch fewer attacks but can notice new kinds.">
          <div className="overflow-x-auto">
            <table className="table">
              <thead><tr><th>Model</th><th>Attacks caught</th><th>CICIDS2017 only</th><th>False alarms</th></tr></thead>
              <tbody>
                {detectors.map(([name, r]) => (
                  <tr key={name}><td>{DETECTORS[name] || name}{name === m.anomaly_detector.model && <span className="ml-2 text-xs text-signal">in use</span>}</td>
                    <td>{pct(r.detection_rate)}</td>
                    <td>{name === m.anomaly_detector.model ? pct(m.per_dataset?.CICIDS2017?.anomaly_detector.detection_rate) : "—"}</td>
                    <td>{pct(r.false_positive_rate)}</td></tr>
                ))}
                {m.deep_learning && (
                  <tr><td>{m.deep_learning.model}</td><td>{pct(m.deep_learning.detection_rate)}</td>
                    <td>{pct(m.deep_learning.per_dataset?.CICIDS2017?.detection_rate)}</td>
                    <td>{pct(m.deep_learning.false_positive_rate)}</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </Panel>
        {importance.length > 0 && (
          <Panel title="What the AI looks at most" subtitle={`Feature importance in ${m.best_model}`}>
            <BarChart horizontal labels={importance.map(([k]) => FEATURE_NAMES[k] || k)}
              data={importance.map(([, v]) => Number((v * 100).toFixed(1)))} height={260} label="Importance (%)" />
          </Panel>
        )}
        <Panel title="Per attack type" subtitle="Precision: how often an alarm of this type is right. Recall: how many of these attacks were found.">
          <div className="overflow-x-auto">
            <table className="table">
              <thead><tr><th>Type</th><th>Precision</th><th>Recall</th><th>F1</th><th>Test rows</th></tr></thead>
              <tbody>
                {m.labels.map((l) => (
                  <tr key={l}><td>{CLASSES[l] || l}</td><td>{pct(m.per_class[l].precision)}</td><td>{pct(m.per_class[l].recall)}</td>
                    <td>{pct(m.per_class[l]["f1-score"])}</td><td className="tabular-nums">{m.per_class[l].support.toLocaleString()}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <ConfusionMatrix m={m} />
      </div>
    </div>
  );
}

function ConfusionMatrix({ m }) {
  return (
    <Panel title="Confusion matrix" subtitle="Rows are the real type, columns are the AI's answer. Numbers on the diagonal are correct.">
      <div className="overflow-x-auto">
        <table className="text-xs w-full">
          <thead><tr><td></td>{m.labels.map((l) => <th key={l} scope="col" className="px-2 py-1 font-medium text-muted">{l}</th>)}</tr></thead>
          <tbody>
            {m.confusion_matrix.map((row, i) => {
              const total = Math.max(1, row.reduce((a, b) => a + b, 0)); // shade by share of the row
              return (
                <tr key={m.labels[i]}>
                  <th scope="row" className="pr-2 py-1 text-right font-medium text-muted">{m.labels[i]}</th>
                  {row.map((v, j) => (
                    <td key={m.labels[j]} className="px-2 py-2 text-center tabular-nums rounded"
                      style={{ background: v ? `rgba(${i === j ? "79,179,201" : "229,72,77"},${0.08 + 0.5 * (v / total)})` : "transparent" }}>
                      {v.toLocaleString()}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
