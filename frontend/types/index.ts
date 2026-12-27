export interface User {
  id: number;
  full_name: string;
  username: string;
  email: string;
  is_active: boolean;
  roles: string[];
}

export interface RoleInfo {
  id: number;
  role_name: string;
  description?: string;
  users: { id: number; full_name: string; username: string }[];
}

export interface TeamInfo {
  id: number;
  team_name: string;
  description?: string;
  created_by?: number;
  members: { id: number; username: string; full_name: string }[];
}

export interface AuditLogItem {
  id: number;
  actor_user_id?: number | null;
  action: string;
  target_type?: string | null;
  target_id?: number | null;
  status: string;
  timestamp?: string | null;
  details?: Record<string, unknown> | null;
}

export interface NetworkInterfaceInfo {
  index: string;
  name: string;
  friendly_name: string;
  source: string;
  is_up: boolean;
  ip_address?: string | null;
}

export interface SensorSnapshot {
  status: "Disconnected" | "Connected" | "Capturing" | "Processing" | string;
  running: boolean;
  mode: "LIVE" | "DEMO";
  is_simulated: boolean;
  active_interface?: string | null;
  capture_filter: string;
  tshark_available: boolean;
  tshark_path?: string | null;
  demo_dataset_ready: boolean;
  last_error?: string | null;
  counts: {
    total_flows: number;
    live_flows: number;
    demo_flows: number;
  };
  latest_stats?: {
    total_packets: number;
    incoming_packets: number;
    outgoing_packets: number;
    total_flows: number;
    active_connections: number;
    suspicious_flows: number;
    detected_attacks: number;
    protocol_distribution: Record<string, number>;
    mode: string;
    is_simulated: boolean;
    recorded_at?: string | null;
  } | null;
}

export interface NetworkFlowItem {
  id: number;
  mode: "LIVE" | "DEMO";
  is_simulated: boolean;
  source_ip: string;
  dest_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  packet_count: number;
  byte_count: number;
  duration_ms: number;
  ground_truth_label?: string | null;
  captured_at?: string | null;
}

export interface TrafficAnalytics {
  summary: {
    total_packets: number;
    incoming_packets: number;
    outgoing_packets: number;
    total_flows: number;
    active_connections: number;
    suspicious_flows: number;
    detected_anomalies: number;
  };
  protocol_distribution: { protocol: string; packets: number }[];
  top_source_ips: { ip: string; flows: number; packets: number; bytes: number }[];
  top_dest_ips: { ip: string; flows: number; packets: number; bytes: number }[];
  traffic_trend: {
    time: string;
    total_packets: number;
    incoming: number;
    outgoing: number;
    anomalies: number;
    suspicious: number;
    mode: string;
  }[];
  recent_flows: NetworkFlowItem[];
}

export interface AnomalyIndicator {
  indicator: string;
  metric: string;
  observed: number | string;
  threshold: number | string;
  detail: string;
}

export interface AnomalyDetectionItem {
  id: number;
  flow_id: number;
  mode: "LIVE" | "DEMO";
  is_simulated: boolean;
  is_anomaly: boolean;
  classification: "NORMAL" | "SUSPICIOUS" | "ANOMALOUS";
  anomaly_score: number;
  raw_model_score?: number | null;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  anomaly_type: string;
  indicators: AnomalyIndicator[];
  explanation?: string | null;
  model_used?: string | null;
  detected_at?: string | null;
  source_ip?: string | null;
  dest_ip?: string | null;
  src_port?: number | null;
  dst_port?: number | null;
  protocol?: string | null;
  ground_truth_label?: string | null;
}

export interface AnomalySummary {
  total_analyzed: number;
  normal_count: number;
  suspicious_count: number;
  anomalous_count: number;
  severity_distribution: Record<string, number>;
  anomaly_types: { type: string; count: number }[];
  model_loaded: boolean;
  active_anomaly_model: string;
}

export interface IntrusionPredictionItem {
  id: number;
  flow_id: number;
  predicted_class: "BENIGN" | "ATTACK";
  attack_category: string;
  threat_severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  risk_score: number;
  confidence_score?: number | null;
  explanation?: string | null;
  indicators?: AnomalyIndicator[];
  predicted_at?: string | null;
  source_ip?: string | null;
  dest_ip?: string | null;
  src_port?: number | null;
  dst_port?: number | null;
  protocol?: string | null;
  mode?: string | null;
  is_simulated?: boolean | null;
  ground_truth_label?: string | null;
  alert_id?: number | null;
  model_used?: string | null;
}

export interface SecurityAlertItem {
  id: number;
  anomaly_id?: number | null;
  prediction_id?: number | null;
  attack_category: string;
  source_ip: string;
  dest_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  risk_score: number;
  explanation?: string | null;
  status: "NEW" | "INVESTIGATING" | "RESOLVED" | "FALSE POSITIVE";
  created_at?: string | null;
  updated_at?: string | null;
}

export interface IncidentItem {
  id: number;
  alert_id: number;
  assigned_to?: number | null;
  assignee_name?: string | null;
  title: string;
  status: "NEW" | "INVESTIGATING" | "RESOLVED" | "FALSE POSITIVE";
  notes?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  alert?: {
    id: number;
    attack_category: string;
    source_ip: string;
    dest_ip: string;
    src_port: number;
    dst_port: number;
    protocol: string;
    severity: string;
    risk_score: number;
    explanation?: string | null;
  } | null;
  history: {
    id: number;
    action: string;
    actor_user_id?: number | null;
    details?: Record<string, unknown> | null;
    timestamp?: string | null;
  }[];
}

export interface DashboardStats {
  total_users: number;
  active_users: number;
  total_teams: number;
  total_audit_events: number;
  total_packets: number;
  total_flows: number;
  anomalies_detected: number;
  suspicious_flows: number;
  attacks_detected?: number;
  active_incidents?: number;
  critical_anomalies: number;
  benign_percentage: number;
  sensor: SensorSnapshot;
  anomaly_summary: AnomalySummary;
  attack_distribution?: { category: string; count: number }[];
  traffic_trend: TrafficAnalytics["traffic_trend"];
  protocol_distribution: TrafficAnalytics["protocol_distribution"];
  top_suspicious_ips: { ip: string; anomaly_hits: number; max_score: number }[];
  recent_alerts?: {
    id: number;
    attack_category: string;
    source_ip: string;
    dest_ip: string;
    dst_port: number;
    protocol: string;
    severity: string;
    risk_score: number;
    status: string;
    created_at?: string | null;
  }[];
  recent_anomalies: AnomalyDetectionItem[];
  recent_activity: {
    id: number;
    action: string;
    status: string;
    timestamp?: string | null;
    actor_user_id?: number | null;
  }[];
}
