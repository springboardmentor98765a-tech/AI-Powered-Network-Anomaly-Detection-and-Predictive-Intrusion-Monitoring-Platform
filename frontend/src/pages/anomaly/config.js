export const ANOMALY_ROLES = ["administrator", "security_analyst", "team_lead"];

export const TIME_WINDOWS = [
  { value: "1", label: "Last 1 hour" },
  { value: "6", label: "Last 6 hours" },
  { value: "24", label: "Last 24 hours" },
];

export const LOOKBACKS = [
  { value: "7", label: "7-day lookback" },
  { value: "14", label: "14-day lookback" },
  { value: "30", label: "30-day lookback" },
];

export const TABS = [
  { key: "behavior", number: "01", label: "Network Behavior Analysis" },
  { key: "suspicious", number: "02", label: "Suspicious Activity" },
  { key: "patterns", number: "03", label: "Pattern Recognition" },
  { key: "classification", number: "04", label: "Anomaly Classification" },
];

export const CATEGORY_LABELS = {
  port_sweep: "Port sweep",
  host_fanout: "Host fan-out",
  new_ip: "New IP",
  access_denied: "Access denial",
};