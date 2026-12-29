import { useCallback, useEffect, useState } from "react";
import { useAuth } from "../../context/AuthContext";

import {
  getManagedDevices,
  createManagedDeviceCommand,
  revokeManagedDevice,
} from "../../api/monitoring";

import "./ManagedDevices.css";

function formatDate(value) {
  if (!value) return "Never";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleString();
}

function getErrorMessage(error) {
  return (
    error?.response?.data?.detail ||
    error?.message ||
    "Something went wrong."
  );
}

export default function ManagedDevices() {
  const { hasRole } = useAuth();

  const canManage = hasRole("administrator", "security_analyst");

  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [busyDevice, setBusyDevice] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadDevices = useCallback(async (silent = false) => {
    if (!canManage) {
      setLoading(false);
      return;
    }

    if (silent) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }

    try {
      const response = await getManagedDevices();

      setDevices(
        Array.isArray(response.data?.devices)
          ? response.data.devices
          : []
      );

      setError("");
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [canManage]);

  useEffect(() => {
    loadDevices();

    const timer = setInterval(() => {
      loadDevices(true);
    }, 5000);

    return () => clearInterval(timer);
  }, [loadDevices]);

  const sendCommand = async (device, command) => {
    const action = `${device.id}-${command}`;

    setBusyDevice(action);
    setError("");
    setNotice("");

    try {
      const response = await createManagedDeviceCommand(
        device.id,
        command
      );

      setNotice(
        response.data?.message ||
        `${command} command queued successfully.`
      );

      await loadDevices(true);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusyDevice(null);
    }
  };

  const revokeDevice = async (device) => {
    const confirmed = window.confirm(
      `Are you sure you want to revoke access for ${device.device_name}?`
    );

    if (!confirmed) return;

    setBusyDevice(`${device.id}-revoke`);
    setError("");
    setNotice("");

    try {
      const response = await revokeManagedDevice(device.id);

      setNotice(
        response.data?.message || "Device access revoked."
      );

      await loadDevices(true);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusyDevice(null);
    }
  };

  const onlineCount = devices.filter(
    (device) =>
      device.status === "online" && !device.revoked
  ).length;

  const offlineCount = devices.filter(
    (device) =>
      device.status !== "online" && !device.revoked
  ).length;

  const revokedCount = devices.filter(
    (device) => device.revoked
  ).length;

  if (!canManage) {
    return (
      <div className="managed-page">
        <h1>Managed Devices</h1>
        <p>
          Device management is available to administrators
          and security analysts.
        </p>
      </div>
    );
  }

  return (
    <div className="managed-page">

      <div className="managed-header">
        <div>
          <h1>Managed Devices</h1>
          <p>
            Monitor registered computers and control their
            remote network capture agents.
          </p>
        </div>

        <button
          className="managed-refresh"
          onClick={() => loadDevices(true)}
          disabled={refreshing}
        >
          {refreshing ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {error && (
        <div className="managed-message error">
          {error}
        </div>
      )}

      {notice && (
        <div className="managed-message success">
          {notice}
        </div>
      )}

      <div className="managed-stats">

        <div className="managed-stat">
          <span>Total devices</span>
          <strong>{devices.length}</strong>
        </div>

        <div className="managed-stat">
          <span>Online</span>
          <strong className="managed-online">
            {onlineCount}
          </strong>
        </div>

        <div className="managed-stat">
          <span>Offline</span>
          <strong>{offlineCount}</strong>
        </div>

        <div className="managed-stat">
          <span>Revoked</span>
          <strong>{revokedCount}</strong>
        </div>

      </div>

      <div className="managed-table-card">

        <div className="managed-table-heading">
          <div>
            <h2>Registered Computers</h2>
            <p>
              Device information refreshes automatically every
              5 seconds.
            </p>
          </div>

          <span className="managed-auto-refresh">
            Live refresh
          </span>
        </div>

        {loading ? (
          <div className="managed-empty">
            Loading registered devices...
          </div>
        ) : devices.length === 0 ? (
          <div className="managed-empty">
            No registered devices found.
          </div>
        ) : (
          <div className="managed-table-scroll">
            <table className="managed-table">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Hostname</th>
                  <th>Platform</th>
                  <th>Status</th>
                  <th>Last heartbeat</th>
                  <th>Agent version</th>
                  <th>Actions</th>
                </tr>
              </thead>

              <tbody>
                {devices.map((device) => {
                  const revoked = Boolean(device.revoked);
                  const online = device.status === "online";

                  return (
                    <tr key={device.id}>

                      <td>
                        <strong>
                          {device.device_name}
                        </strong>
                        <small>
                          Device ID: {device.id}
                        </small>
                      </td>

                      <td>{device.hostname}</td>

                      <td>{device.platform}</td>

                      <td>
                        <span
                          className={`managed-status ${
                            revoked
                              ? "revoked"
                              : online
                              ? "online"
                              : "offline"
                          }`}
                        >
                          {revoked
                            ? "Revoked"
                            : online
                            ? "Online"
                            : "Offline"}
                        </span>
                      </td>

                      <td>{formatDate(device.last_seen)}</td>

                      <td>{device.agent_version || "—"}</td>

                      <td>
                        <div className="managed-actions">

                          <button
                            className="managed-start"
                            disabled={Boolean(busyDevice) || revoked}
                            onClick={() =>
                              sendCommand(device, "start")
                            }
                          >
                            {busyDevice === `${device.id}-start`
                              ? "Sending..."
                              : "Start"}
                          </button>

                          <button
                            className="managed-stop"
                            disabled={Boolean(busyDevice) || revoked}
                            onClick={() =>
                              sendCommand(device, "stop")
                            }
                          >
                            {busyDevice === `${device.id}-stop`
                              ? "Sending..."
                              : "Stop"}
                          </button>

                          {!revoked && (
                            <button
                              className="managed-revoke"
                              disabled={Boolean(busyDevice)}
                              onClick={() => revokeDevice(device)}
                            >
                              {busyDevice === `${device.id}-revoke`
                                ? "Revoking..."
                                : "Revoke"}
                            </button>
                          )}

                        </div>
                      </td>

                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

      </div>

      <div className="managed-note">
        <strong>Note:</strong> Start and Stop submit commands to
        the local agent. A queued command is not confirmation
        that capture has started or stopped.
      </div>

    </div>
  );
}