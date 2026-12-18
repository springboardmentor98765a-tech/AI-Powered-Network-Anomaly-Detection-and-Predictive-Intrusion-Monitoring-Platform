// Small formatting helpers. Keeping them in one place keeps every page consistent.

export const formatNumber = (value) => {
  const n = Number(value ?? 0);
  return Number.isFinite(n) ? n.toLocaleString() : "0";
};

export function formatBytes(value) {
  const n = Number(value ?? 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let size = n;
  let unit = 0;
  while (size >= 1000 && unit < units.length - 1) {
    size /= 1000;
    unit += 1;
  }
  return `${unit === 0 ? size.toFixed(0) : size.toFixed(2)} ${units[unit]}`;
}

// Network speeds are written in bits per second
export function formatRate(bps) {
  const v = Number(bps ?? 0);
  if (!Number.isFinite(v) || v <= 0) return "0 bit/s";
  if (v < 1e3) return `${v.toFixed(0)} bit/s`;
  if (v < 1e6) return `${(v / 1e3).toFixed(1)} kbit/s`;
  if (v < 1e9) return `${(v / 1e6).toFixed(2)} Mbit/s`;
  return `${(v / 1e9).toFixed(2)} Gbit/s`;
}

export const percent = (part, whole) => (whole ? (Number(part) * 100) / Number(whole) : 0);

const toDate = (value) => {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
};

export const formatTime = (value) => {
  const d = toDate(value);
  return d ? d.toLocaleTimeString([], { hour12: false }) : "—";
};

export const formatDateTime = (value) => {
  const d = toDate(value);
  return d ? d.toLocaleString() : "—";
};

export function formatDuration(seconds) {
  const total = Math.max(0, Math.floor(Number(seconds) || 0));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (x) => String(x).padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

// 192.168.1.5:443  or  [2001:db8::1]:443  (IPv6 needs brackets when a port follows)
export function formatEndpoint(ip, port) {
  if (!ip) return "—";
  if (port === null || port === undefined) return ip;
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

// The backend sends capture errors as { code, message }. Turn any error into plain text.
export function getErrorMessage(error) {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((d) => d.msg).join("; ");
  if (detail && typeof detail === "object") return detail.message || "The request failed.";
  if (typeof detail === "string") return detail;
  if (error?.request && !error?.response) return "Cannot reach the server. Check that the backend is running.";
  return error?.message || "Something went wrong.";
}

export function getErrorCode(error) {
  const detail = error?.response?.data?.detail;
  return detail && typeof detail === "object" && !Array.isArray(detail) ? detail.code : undefined;
}