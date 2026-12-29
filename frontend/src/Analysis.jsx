import React, { useEffect, useState } from "react";
import MLAnalysis from "./MLAnalysis";

import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  Network,
  Brain,
  AlertTriangle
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
  CartesianGrid,
  LineChart,
  Line
} from "recharts";

const API = (import.meta.env.VITE_API_URL || "http://localhost:8000");

const COLORS = [
  "#38bdf8",
  "#ef4444",
  "#a855f7",
  "#22c55e",
  "#f59e0b"
];

const panel = {
  background: "#111827",
  border: "1px solid #253247",
  borderRadius: "12px",
  padding: "20px",
  marginBottom: "20px"
};

const grid = {
  display: "grid",
  gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
  gap: "16px",
  marginBottom: "24px"
};

const tableCell = {
  padding: "14px",
  borderBottom: "1px solid #253247",
  textAlign: "left"
};

export default function Analysis() {
  const [timeline, setTimeline] = useState([]);
  const [timelineError, setTimelineError] = useState("");
  const [timelineLoading, setTimelineLoading] = useState(true);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {

    async function loadAnalysis() {

      try {

        const response = await fetch(
          `${API}/analysis/summary`,
          {
            credentials: "include"
          }
        );

        if (!response.ok) {
          throw new Error(
            `Analysis request failed: ${response.status}`
          );
        }

        const result = await response.json();

        setData(result);

      } catch (err) {

        setError(err.message);

      } finally {

        setLoading(false);

      }

    }

    loadAnalysis();

  }, []);

useEffect(() => {

  async function loadTimeline() {

    try {

      const response = await fetch(
        `${API}/monitoring/timeline?interval=hour`,
        {
          credentials: "include"
        }
      );

      if (!response.ok) {
        throw new Error("Unable to load attack trends.");
      }

      const result = await response.json();

      setTimeline(result.data || []);

    } catch (error) {

      setTimelineError(error.message);

    } finally {

      setTimelineLoading(false);

    }

  }

  loadTimeline();

}, []);

  const formatNumber = (value) =>
    value == null ? "—" : Number(value).toLocaleString();

  const attackData = data?.attack_distribution || [];

  const protocolData = (
    data?.protocol_distribution || []
  ).map(item => ({
    name:
      item.protocol === "6" ? "TCP" :
      item.protocol === "17" ? "UDP" :
      item.protocol === "0" ? "Protocol 0" :
      item.protocol,
    count: item.count
  }));

  const trafficData = data ? [
    {
      name: "Normal Traffic",
      value: data.normal_flows
    },
    {
      name: "Attack Traffic",
      value: data.attack_flows
    }
  ] : [];

  const cards = [
    {
      title: "Total Analyzed Flows",
      value: formatNumber(data?.total_analyzed_flows),
      icon: Network,
      color: "#38bdf8"
    },
    {
      title: "Normal Network Flows",
      value: formatNumber(data?.normal_flows),
      icon: ShieldCheck,
      color: "#22c55e"
    },
    {
      title: "Attack-Labeled Flows",
      value: formatNumber(data?.attack_flows),
      icon: ShieldAlert,
      color: "#ef4444"
    },
    {
      title: "Attack Traffic Percentage",
      value: data ? `${data.attack_percentage}%` : "—",
      icon: AlertTriangle,
      color: "#f59e0b"
    },
    {
      title: "Attack Categories",
      value: formatNumber(data?.attack_categories),
      icon: Activity,
      color: "#a855f7"
    }
  ];

  return (

    <div style={{ color: "#f8fafc" }}>

      <h1 style={{ marginBottom: "8px" }}>
        AI-Powered Network Analysis
      </h1>

      <p style={{ color: "#94a3b8", marginBottom: "20px" }}>
        Historical network analysis, threat assessment
        and predictive intrusion monitoring
      </p>

      <div style={{
        ...panel,
        background: "#063b30",
        color: "#86efac"
      }}>
        Data Source: CIC-IDS2018 | Historical Network Analysis
      </div>

      {loading && (
        <p style={{ color: "#38bdf8" }}>
          Analyzing historical network dataset...
        </p>
      )}

      {error && (
        <div style={{
          ...panel,
          color: "#f87171"
        }}>
          {error}
        </div>
      )}

      {/* Summary Cards */}

      <div style={grid}>

        {cards.map(card => {

          const Icon = card.icon;

          return (

            <div key={card.title} style={panel}>

              <Icon size={25} color={card.color} />

              <p style={{
                color: "#94a3b8",
                marginTop: "15px"
              }}>
                {card.title}
              </p>

              <h2 style={{ marginTop: "10px" }}>
                {card.value}
              </h2>

            </div>

          );

        })}

      </div>

      {/* Traffic Classification and Attack Distribution */}

      <div style={{
        display: "grid",
        gridTemplateColumns:
          "repeat(auto-fit, minmax(300px, 1fr))",
        gap: "20px"
      }}>

        <div style={panel}>

          <h3>Traffic Classification</h3>

          <ResponsiveContainer width="100%" height={280}>

            <PieChart>

              <Pie
                data={trafficData}
                dataKey="value"
                nameKey="name"
                innerRadius={55}
                outerRadius={95}
              >
                <Cell fill="#22c55e" />
                <Cell fill="#ef4444" />
              </Pie>

              <Tooltip />
              <Legend />

            </PieChart>

          </ResponsiveContainer>

        </div>

        <div style={panel}>

          <h3>Attack Category Distribution</h3>

          <ResponsiveContainer width="100%" height={280}>

            <PieChart>

              <Pie
                data={attackData}
                dataKey="value"
                nameKey="name"
                outerRadius={95}
              >

                {attackData.map((item, index) => (

                  <Cell
                    key={index}
                    fill={COLORS[index % COLORS.length]}
                  />

                ))}

              </Pie>

              <Tooltip />
              <Legend />

            </PieChart>

          </ResponsiveContainer>

        </div>

      </div>

      {/* Historical Attack Trends */}

<div style={panel}>

  <h3>Historical Attack Trends</h3>

  <p style={{ color: "#94a3b8" }}>
    Hourly comparison of normal and attack-labelled
    network traffic from CIC-IDS2018.
  </p>

  {timelineLoading && (
    <p style={{ color: "#38bdf8" }}>
      Loading historical attack trends...
    </p>
  )}

  {timelineError && (
    <p style={{ color: "#f87171" }}>
      {timelineError}
    </p>
  )}

  <ResponsiveContainer width="100%" height={320}>

    <LineChart data={timeline}>

      <CartesianGrid
        strokeDasharray="3 3"
        stroke="#253247"
      />

      <XAxis
        dataKey="time"
        stroke="#94a3b8"
        minTickGap={35}
      />

      <YAxis stroke="#94a3b8" />

      <Tooltip />

      <Legend />

      <Line
        type="monotone"
        dataKey="normal"
        name="Normal Traffic"
        stroke="#22c55e"
        strokeWidth={2}
        dot={false}
      />

      <Line
        type="monotone"
        dataKey="attack"
        name="Attack Traffic"
        stroke="#ef4444"
        strokeWidth={2}
        dot={false}
      />

    </LineChart>

  </ResponsiveContainer>

</div>
      
      {/* Protocol Analysis */}

      <div style={panel}>

        <h3>Network Protocol Analysis</h3>

        <ResponsiveContainer width="100%" height={300}>

          <BarChart data={protocolData}>

            <CartesianGrid
              strokeDasharray="3 3"
              stroke="#253247"
            />

            <XAxis
              dataKey="name"
              stroke="#94a3b8"
            />

            <YAxis stroke="#94a3b8" />

            <Tooltip />

            <Bar
              dataKey="count"
              name="Network Flows"
              fill="#38bdf8"
              radius={[6, 6, 0, 0]}
            />

          </BarChart>

        </ResponsiveContainer>

      </div>

      {/* Attack Analysis Table */}

      <div style={panel}>

        <h3>Detailed Attack Analysis</h3>

        <p style={{ color: "#94a3b8" }}>
          Attack categories identified from historical dataset labels.
        </p>

        <div style={{ overflowX: "auto" }}>

          <table style={{
            width: "100%",
            borderCollapse: "collapse"
          }}>

            <thead>

              <tr>

                <th style={tableCell}>S.No</th>

                <th style={tableCell}>Attack Type</th>

                <th style={tableCell}>Total Flows</th>

                <th style={tableCell}>Attack Share</th>

              </tr>

            </thead>

            <tbody>

              {attackData.map((item, index) => (

                <tr key={index}>

                  <td style={tableCell}>
                    {index + 1}
                  </td>

                  <td style={tableCell}>
                    {item.name}
                  </td>

                  <td style={tableCell}>
                    {formatNumber(item.value)}
                  </td>

                  <td style={tableCell}>
                    {data?.attack_flows
                      ? (
                          item.value /
                          data.attack_flows * 100
                        ).toFixed(2)
                      : "0.00"}%
                  </td>

                </tr>

              ))}

            </tbody>

          </table>

        </div>

      </div>

      {/* Threat Assessment */}

      <div style={panel}>

        <h3>Historical Threat Assessment</h3>

        <p>
          Most Frequent Attack:{" "}
          <strong style={{ color: "#f87171" }}>
            {data?.dominant_attack?.name || "—"}
          </strong>
        </p>

        <p>
          Associated Network Flows:{" "}
          {formatNumber(data?.dominant_attack?.value)}
        </p>

        <p>
          Normal Traffic Percentage:{" "}
          {data ? `${data.normal_percentage}%` : "—"}
        </p>

        <p>
          Attack Traffic Percentage:{" "}
          {data ? `${data.attack_percentage}%` : "—"}
        </p>

      </div>

      {/* Machine Learning Section */}

      <MLAnalysis />

    </div>

  );

}