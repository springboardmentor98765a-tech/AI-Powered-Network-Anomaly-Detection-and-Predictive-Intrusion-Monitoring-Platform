import { useState } from "react";
import { getClassification } from "../../api/anomaly";
import { formatDateTime, formatNumber } from "../monitoring/format";
import { CATEGORY_LABELS } from "./config";
import { Card, DataTable, Donut, ErrorBanner, LEVEL_COLORS, LevelBadge, MeterRow, Note, StatCard, usePolled } from "./ui";

export default function ClassificationTab({ hours, tick }) {
  const [open, setOpen] = useState(null);
  const { data, error, loading, reload } = usePolled(() => getClassification(Number(hours)), [hours, tick], 20000);

  const s = data?.summary;
  const findings = data?.findings || [];
  const top = findings.slice(0, 5);

  return (
    <div>
      <ErrorBanner message={error} onRetry={reload} />

      <div className="an-grid an-grid-4">
        <StatCard label="Assessment engine" value="Explainable rules" hint="Not machine learning" />
        <StatCard label="Assessment basis" value="Rules + baselines" hint="Historical baseline comparisons" />
        <StatCard label="Classified findings" value={formatNumber(s?.total)} hint="In the selected window" />
        <StatCard label="Risk scale" value="0–100" hint="Per finding" />
      </div>

      <div className="an-legend">
        {(data?.scale || []).map((b) => (
          <span key={b.level} className={`an-badge an-lvl-${b.level}`}>
            {b.level.charAt(0).toUpperCase() + b.level.slice(1)} {b.min}–{b.max}
          </span>
        ))}
      </div>

      <div className="an-grid an-grid-2">
        <Card title="Risk-level distribution" subtitle="Classified findings grouped into the defined severity bands.">
          <Donut
            items={Object.entries(s?.by_level || {}).map(([level, value]) => ({
              label: level.charAt(0).toUpperCase() + level.slice(1),
              value,
              color: LEVEL_COLORS[level],
            }))}
            emptyText={loading ? "Loading…" : "No findings in this window."}
          />
        </Card>
        <Card title="Highest risk findings" subtitle="Top findings ranked on a fixed 0–100 risk scale.">
          {top.length === 0 ? (
            <p className="an-empty">No findings in this window.</p>
          ) : (
            top.map((f) => (
              <MeterRow
                key={f.id}
                label={f.classification}
                value={f.risk_score}
                max={100}
                color={LEVEL_COLORS[f.risk_level]}
                valueText={`${f.risk_score}/100`}
                sub={`${CATEGORY_LABELS[f.category] || f.category} · ${f.source_ip || "—"}`}
              />
            ))
          )}
        </Card>
      </div>

      <Note tone="info">{data?.note}</Note>

      <Card title="Classified network anomalies and security events" subtitle="Highest risk first. Select a row to expand the details." right={<span className="an-badge">{s?.total ?? 0} findings</span>}>
        {findings.length === 0 ? (
          <p className="an-empty">{loading ? "Loading…" : "No findings in this window."}</p>
        ) : (
          findings.map((f) => (
            <div className="an-finding" key={f.id}>
              <button className="an-finding-head" onClick={() => setOpen(open === f.id ? null : f.id)}>
                <div>
                  <strong>{f.classification}</strong>
                  <small>
                    {(CATEGORY_LABELS[f.category] || f.category).toUpperCase()} · {f.source_ip || "—"}
                    {f.target_ip ? ` → ${f.target_ip}` : ""}
                  </small>
                </div>
                <span>
                  <LevelBadge level={f.risk_level} /> {f.risk_score}/100 {open === f.id ? "▾" : "▸"}
                </span>
              </button>

              {open === f.id && (
                <div className="an-finding-body">
                  <div className="an-kv">
                    <div><span>Classification</span><strong>{f.classification}</strong></div>
                    <div><span>Assessment</span><strong>{f.assessment_label}</strong></div>
                    <div><span>Detected at</span><strong>{formatDateTime(f.detected_at)}</strong></div>
                    <div><span>Likely a mistake?</span><strong>{f.likely_mistake ? "Yes, verify with the user" : "No"}</strong></div>
                  </div>
                  <p style={{ color: "#AFC4E5", fontSize: 13, lineHeight: 1.6 }}>{f.summary}</p>

                  <DataTable
                    columns={[
                      { label: "Score factor", key: "factor" },
                      { label: "Points", align: "right", render: (r) => `+${r.points}` },
                      { label: "Why", className: "wrap", render: (r) => <span style={{ whiteSpace: "normal" }}>{r.reason}</span> },
                    ]}
                    rows={f.score_factors}
                    rowKey={(r) => r.factor}
                    maxHeight={240}
                  />
                  <pre className="an-pre">{JSON.stringify(f.evidence, null, 2)}</pre>
                </div>
              )}
            </div>
          ))
        )}
      </Card>
    </div>
  );
}