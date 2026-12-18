
import { useState } from "react";
import api from "../api/api";

function Reports() {
  const [incidentId, setIncidentId] = useState("");
  const [loading, setLoading] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const downloadFile = async (endpoint, filename, type) => {
    setLoading(type);
    setMessage("");
    setError("");

    try {
      const response = await api.get(endpoint, {
        responseType: "blob",
      });

      const blob = new Blob([response.data], {
        type:
          type === "pdf"
            ? "application/pdf"
            : "text/csv;charset=utf-8;",
      });

      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");

      link.href = url;
      link.download = filename;

      document.body.appendChild(link);
      link.click();
      link.remove();

      window.URL.revokeObjectURL(url);

      setMessage(`${filename} downloaded successfully.`);
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          "Unable to download the report. Please check the backend and try again."
      );
    } finally {
      setLoading("");
    }
  };

  const downloadIncidentPDF = () => {
    if (!incidentId.trim() || !/^\d+$/.test(incidentId.trim())) {
      setError("Please enter a valid numeric incident ID.");
      setMessage("");
      return;
    }

    downloadFile(
      `/reports/incidents/${incidentId.trim()}/pdf`,
      `incident_${incidentId.trim()}_report.pdf`,
      "pdf"
    );
  };

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-800">
          Security Reports
        </h1>
        <p className="text-gray-500 mt-1">
          Download incident reports and export security data.
        </p>
      </div>

      {message && (
        <div className="p-3 rounded-lg bg-green-100 text-green-700">
          {message}
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-red-100 text-red-700">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Individual Incident PDF */}
        <div className="bg-white border rounded-xl p-6 shadow-sm">
          <h2 className="text-lg font-semibold text-gray-800">
            Incident PDF Report
          </h2>

          <p className="text-sm text-gray-500 mt-2 mb-4">
            Download a detailed report containing incident details,
            related alert information, SLA performance, investigation
            notes, comments, and activity history.
          </p>

          <label className="block text-sm font-medium mb-2">
            Incident ID
          </label>

          <input
            type="number"
            min="1"
            value={incidentId}
            onChange={(e) => setIncidentId(e.target.value)}
            placeholder="Enter incident ID"
            className="w-full border rounded-lg px-3 py-2 mb-4"
          />

          <button
            onClick={downloadIncidentPDF}
            disabled={loading !== ""}
            className="w-full bg-blue-600 hover:bg-blue-700 text-white rounded-lg px-4 py-2 disabled:opacity-50"
          >
            {loading === "pdf"
              ? "Downloading..."
              : "Download Incident PDF"}
          </button>
        </div>

        {/* Alerts CSV */}
        <div className="bg-white border rounded-xl p-6 shadow-sm">
          <h2 className="text-lg font-semibold text-gray-800">
            Alerts CSV Export
          </h2>

          <p className="text-sm text-gray-500 mt-2 mb-6">
            Export alert records, including IP addresses, protocol,
            attack probability, risk score, severity, and status.
          </p>

          <button
            onClick={() =>
              downloadFile(
                "/reports/alerts.csv",
                "netshield_alerts.csv",
                "alerts"
              )
            }
            disabled={loading !== ""}
            className="w-full bg-green-600 hover:bg-green-700 text-white rounded-lg px-4 py-2 disabled:opacity-50"
          >
            {loading === "alerts"
              ? "Downloading..."
              : "Download Alerts CSV"}
          </button>
        </div>

        {/* Incidents CSV */}
        <div className="bg-white border rounded-xl p-6 shadow-sm">
          <h2 className="text-lg font-semibold text-gray-800">
            Incidents CSV Export
          </h2>

          <p className="text-sm text-gray-500 mt-2 mb-6">
            Export incident records, assigned analysts, investigation
            notes, resolution notes, and SLA timestamps and status.
          </p>

          <button
            onClick={() =>
              downloadFile(
                "/reports/incidents.csv",
                "netshield_incidents.csv",
                "incidents"
              )
            }
            disabled={loading !== ""}
            className="w-full bg-purple-600 hover:bg-purple-700 text-white rounded-lg px-4 py-2 disabled:opacity-50"
          >
            {loading === "incidents"
              ? "Downloading..."
              : "Download Incidents CSV"}
          </button>
        </div>
      </div>
    </div>
  );
}

export default Reports;
