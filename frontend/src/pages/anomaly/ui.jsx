import { useCallback, useEffect, useRef, useState } from "react";
import { ArcElement, Chart as ChartJS, Legend, Tooltip } from "chart.js";
import { Doughnut } from "react-chartjs-2";
import { getErrorMessage } from "../monitoring/format";
import "./Anomaly.css";

ChartJS.register(ArcElement, Legend, Tooltip);
ChartJS.defaults.color = "#AFC4E5";
ChartJS.defaults.borderColor = "rgba(75, 110, 170, 0.25)";
ChartJS.defaults.animation = false;

export const LEVEL_COLORS = {
  informational: "#94A3B8",
  low: "#34D399",
  medium: "#FBBF24",
  high: "#F87171",
  critical: "#E11D48",
};

/**
 * Loads data now, then refreshes it every `intervalMs` while the tab is visible.
 * - A newer request always wins: an old, slow response can never overwrite newer data.
 * - A background refresh is skipped while another one is still running.
 */
export function usePolled(fetcher, deps, intervalMs = 20000) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const latest = useRef(0);
  const inflight = useRef(false);
  const fetchRef = useRef(fetcher);
  fetchRef.current = fetcher;

  const load = useCallback(async (silent) => {
    if (silent && inflight.current) return;
    const mine = ++latest.current;
    inflight.current = true;
    if (!silent) setState((s) => ({ ...s, loading: true }));
    try {
      const res = await fetchRef.current();
      if (mine === latest.current) setState({ data: res.data, error: null, loading: false });
    } catch (err) {
      if (mine === latest.current) setState((s) => ({ ...s, error: getErrorMessage(err), loading: false }));
    } finally {
      if (mine === latest.current) inflight.current = false;
    }
  }, []);

  useEffect(() => {
    load(false);
    const id = setInterval(() => {
      if (!document.hidden) load(true);
    }, intervalMs);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { ...state, reload: () => load(false) };
}

export function LevelBadge({ level }) {
  return <span className={`an-badge an-lvl-${level}`}>{String(level || "").toUpperCase()}</span>;
}

export function ScopeBadge({ scope }) {
  return <span className={`an-badge an-scope-${scope}`}>{String(scope || "").toUpperCase()}</span>;
}

export function StatCard({ label, value, hint }) {
  return (
    <div className="an-stat">
      <span className="an-stat-label">{label}</span>
      <strong className="an-stat-value">{value}</strong>
      {hint && <span className="an-stat-hint">{hint}</span>}
    </div>
  );
}

export function Card({ title, subtitle, right, children }) {
  return (
    <section className="an-card">
      {(title || right) && (
        <div className="an-card-head">
          <div>
            {title && <h3>{title}</h3>}
            {subtitle && <p>{subtitle}</p>}
          </div>
          {right}
        </div>
      )}
      {children}
    </section>
  );
}

export function Empty({ children }) {
  return <div className="an-empty">{children}</div>;
}

export function Note({ tone = "info", children }) {
  return <div className={`an-note an-note-${tone}`}>{children}</div>;
}

export function ErrorBanner({ message, onRetry }) {
  if (!message) return null;
  return (
    <div className="an-note an-note-danger an-row">
      <span>{message}</span>
      {onRetry && (
        <button className="an-btn an-btn-ghost an-btn-small" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function DataTable({ columns, rows, rowKey, empty = "No records.", maxHeight = 420 }) {
  if (!rows || rows.length === 0) return <Empty>{empty}</Empty>;
  return (
    <div className="an-table-wrap" style={{ maxHeight }}>
      <table className="an-table">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.label} style={{ textAlign: c.align || "left" }}>
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={rowKey ? rowKey(row) : i}>
              {columns.map((c) => (
                <td key={c.label} style={{ textAlign: c.align || "left" }}>
                  {c.render ? c.render(row) : row[c.key] ?? "—"}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Donut({ items, emptyText = "No data in this window." }) {
  const total = items.reduce((sum, i) => sum + i.value, 0);
  if (total === 0) return <Empty>{emptyText}</Empty>;
  const data = {
    labels: items.map((i) => i.label),
    datasets: [
      {
        data: items.map((i) => i.value),
        backgroundColor: items.map((i) => i.color),
        borderColor: "#0D2045",
        borderWidth: 2,
      },
    ],
  };
  const options = {
    responsive: true,
    maintainAspectRatio: false,
    cutout: "64%",
    plugins: { legend: { position: "right", labels: { boxWidth: 12, padding: 12 } } },
  };
  return (
    <div className="an-chart">
      <Doughnut data={data} options={options} />
    </div>
  );
}

export function MeterRow({ label, value, max, sub, color = "#1677E8", valueText }) {
  const pct = max > 0 ? Math.min(100, (value * 100) / max) : 0;
  return (
    <div className="an-meter">
      <div className="an-meter-head">
        <span className="mono">{label}</span>
        <strong>{valueText ?? value}</strong>
      </div>
      <div className="an-meter-track">
        <div className="an-meter-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
      {sub && <small>{sub}</small>}
    </div>
  );
}

export function Modal({ title, eyebrow, onClose, children }) {
  return (
    <div className="an-modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="an-modal" role="dialog" aria-modal="true">
        <div className="an-modal-head">
          <div>
            {eyebrow && <span className="an-eyebrow">{eyebrow}</span>}
            <h3>{title}</h3>
          </div>
          <button className="an-btn an-btn-ghost an-btn-small" onClick={onClose} aria-label="Close">
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}