// Constants shared by the sidebar, the monitoring pages and the tables.

export const MONITORING_ROLES = ["administrator", "security_analyst", "team_lead"];

export const MONITORING_SECTIONS = [
  { key: "packet-collection", label: "Packet Collection", path: "/network-monitoring/packet-collection" },
  { key: "traffic-monitoring", label: "Traffic Monitoring", path: "/network-monitoring/traffic-monitoring" },
  { key: "protocol-analysis", label: "Protocol Analysis", path: "/network-monitoring/protocol-analysis" },
  { key: "traffic-visualization", label: "Traffic Visualization", path: "/network-monitoring/traffic-visualization" },
    {
    key: "managed-devices",
    label: "Managed Devices",
    path: "/network-monitoring/managed-devices",
  },
];

export const TIME_RANGES = [
  { value: "15", label: "Last 15 minutes" },
  { value: "30", label: "Last 30 minutes" },
  { value: "60", label: "Last 60 minutes" },
  { value: "120", label: "Last 120 minutes" },
  { value: "", label: "Whole session" },
];

export const DIRECTIONS = [
  { value: "incoming", label: "Incoming", help: "Packets sent to this computer" },
  { value: "outgoing", label: "Outgoing", help: "Packets sent by this computer" },
  { value: "local", label: "Local", help: "Between addresses of this computer, or on a loopback adapter" },
  { value: "broadcast_multicast", label: "Broadcast / multicast", help: "Sent to everyone or to a group by another device" },
  { value: "link_layer", label: "Link layer", help: "No IP address at all, for example ARP" },
  { value: "unattributed", label: "Unattributed", help: "Neither end is this computer" },
];

// How sure we are about a protocol name
export const BASIS = {
  header: {
    short: "Header",
    label: "Read from a header field",
    help: "The name comes straight from protocol fields in the packet header (for example TCP, UDP, ICMP, ARP).",
  },
  dissector: {
    short: "Decoded",
    label: "Decoded by TShark",
    help: "TShark recognised the application protocol from the packet's structure.",
  },
  port_guess: {
    short: "Port guess",
    label: "Guessed from the port",
    help: "TShark named no application protocol, so the name is a guess from the port number only.",
  },
};

// The indicator kinds that describe traffic volume. Every other kind describes protocol activity.
export const TRAFFIC_KINDS = ["traffic_spike"];

export const ERROR_HINTS = {
  permission_denied: "Close the backend, open PowerShell as Administrator and start it again.",
  driver_missing: "Install Wireshark with the Npcap driver, then restart the backend.",
  tshark_missing: "Install Wireshark with the TShark component, or set TSHARK_PATH in backend/.env.",
  interface_down: "Choose an interface that is connected (not marked 'down').",
  invalid_interface: "Reload the interface list and choose one of the listed adapters.",
  already_running: "A monitoring session is already running. Stop it first.",
  too_fast: "Wait two seconds and try again.",
  capture_stopped: "Check the network adapter, then start monitoring again.",
};