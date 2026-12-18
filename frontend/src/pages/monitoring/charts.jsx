import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LineElement,
  LinearScale,
  PointElement,
  Tooltip,
} from "chart.js";
import { Bar, Doughnut, Line } from "react-chartjs-2";
import { formatNumber, formatRate, formatTime } from "./format";

ChartJS.register(ArcElement, BarElement, CategoryScale, Filler, Legend, LineElement, LinearScale, PointElement, Tooltip);
ChartJS.defaults.color = "#AFC4E5";
ChartJS.defaults.borderColor = "rgba(75, 110, 170, 0.25)";
ChartJS.defaults.font.family = "Inter, 'Segoe UI', Arial, sans-serif";
ChartJS.defaults.animation = false; // no animation, so live updates do not flicker

const PALETTE = ["#1677E8", "#20C5F5", "#6366F1", "#F59E0B", "#10B981", "#EC4899", "#A78BFA", "#F87171", "#94A3B8"];
const bitsPerSecond = (bytes, seconds) => (Number(bytes || 0) * 8) / Math.max(1, seconds);

const lineScales = {
  x: { ticks: { maxTicksLimit: 8, maxRotation: 0 }, grid: { display: false } },
  y: { beginAtZero: true, ticks: { callback: (value) => formatRate(value) } },
};

// Doughnut: share of packets per protocol (the 7 largest, the rest grouped as "Other")
export function ProtocolDoughnut({ protocols }) {
  const top = protocols.slice(0, 7);
  const rest = protocols.slice(7);
  const rows = rest.length
    ? [
        ...top,
        {
          protocol: "Other",
          packets: rest.reduce((sum, p) => sum + p.packets, 0),
          pct_packets: rest.reduce((sum, p) => sum + p.pct_packets, 0),
        },
      ]
    : top;

  const data = {
    labels: rows.map((r) => r.protocol),
    datasets: [
      {
        data: rows.map((r) => r.packets),
        backgroundColor: rows.map((_, i) => PALETTE[i % PALETTE.length]),
        borderColor: "#0D2045",
        borderWidth: 2,
      },
    ],
  };
  const options = {
    responsive: true,
    maintainAspectRatio: false,
    cutout: "62%",
    plugins: {
      legend: { position: "right", labels: { boxWidth: 12, padding: 12 } },
      tooltip: {
        callbacks: {
          label: (ctx) => ` ${ctx.label}: ${formatNumber(ctx.parsed)} packets (${rows[ctx.dataIndex].pct_packets.toFixed(1)}%)`,
        },
      },
    },
  };
  return (
    <div className="mon-chart">
      <Doughnut data={data} options={options} />
    </div>
  );
}

// Line chart: throughput over time. Red dots mark buckets that overlap an unusual-traffic spike.
export function TrafficLine({ points, bucketSeconds, spikes = [] }) {
  const isSpike = (p) => spikes.some((s) => p.epoch < s.end && p.epoch + bucketSeconds > s.start);
  const data = {
    labels: points.map((p) => formatTime(p.t)),
    datasets: [
      {
        label: "Total traffic",
        data: points.map((p) => bitsPerSecond(p.bytes_total, bucketSeconds)),
        borderColor: "#20C5F5",
        backgroundColor: "rgba(32, 197, 245, 0.12)",
        fill: true,
        tension: 0.25,
        borderWidth: 2,
        pointRadius: points.map((p) => (isSpike(p) ? 6 : 0)),
        pointBackgroundColor: points.map((p) => (isSpike(p) ? "#F87171" : "#20C5F5")),
        pointHoverRadius: 5,
      },
    ],
  };
  const options = {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    plugins: {
      legend: { display: false },
      tooltip: { callbacks: { label: (ctx) => ` ${formatRate(ctx.parsed.y)}` } },
    },
    scales: lineScales,
  };
  return (
    <div className="mon-chart">
      <Line data={data} options={options} />
    </div>
  );
}

// Two lines: download (incoming) and upload (outgoing)
export function DirectionChart({ points, bucketSeconds }) {
  const labels = points.map((p) => formatTime(p.t));
  const line = (label, key, color) => ({
    label,
    data: points.map((p) => bitsPerSecond(p[key], bucketSeconds)),
    borderColor: color,
    backgroundColor: color,
    borderWidth: 2,
    tension: 0.25,
    pointRadius: 0,
    pointHoverRadius: 4,
  });
  const data = {
    labels,
    datasets: [line("Incoming (download)", "bytes_in", "#1677E8"), line("Outgoing (upload)", "bytes_out", "#10B981")],
  };
  const options = {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    plugins: {
      legend: { position: "bottom" },
      tooltip: { callbacks: { label: (ctx) => ` ${ctx.dataset.label}: ${formatRate(ctx.parsed.y)}` } },
    },
    scales: lineScales,
  };
  return (
    <div className="mon-chart">
      <Line data={data} options={options} />
    </div>
  );
}

// Horizontal bars: busiest destination ports
export function PortsBar({ ports }) {
  const rows = ports.slice(0, 8);
  const data = {
    labels: rows.map((p) => `${p.port} · ${p.protocol}`),
    datasets: [{ label: "Packets", data: rows.map((p) => p.packets), backgroundColor: "#1677E8", borderRadius: 4 }],
  };
  const options = {
    indexAxis: "y",
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: { x: { beginAtZero: true }, y: { grid: { display: false } } },
  };
  return (
    <div className="mon-chart mon-chart-short">
      <Bar data={data} options={options} />
    </div>
  );
}