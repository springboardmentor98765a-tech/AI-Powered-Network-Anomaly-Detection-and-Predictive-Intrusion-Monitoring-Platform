# NetShield AI - Week 1 to Week 8 Workflow

## 1. Platform flow in one sentence

Network flows arrive from the simulator or an uploaded CSV, are cleaned and analysed by the ML pipeline, are stored with risk scores, and then appear in the traffic dashboard, alerts, incidents, analytics, and reports.

## 2. Module-by-module explanation

### Week 1-2: Foundation, users, and network monitoring

1. A user signs in with a username or email and password.
2. The backend verifies the bcrypt password hash and issues a time-limited JWT.
3. The frontend stores that token locally and sends it in the `Authorization: Bearer` header for protected API calls.
4. Role checks decide whether a viewer, analyst, team lead, or administrator can perform an action.
5. An administrator can create teams and users, review audit records, and approve or reject new registration requests.
6. Traffic enters through the simulator, a validated flow CSV, or a Wireshark packet-list CSV export. Wireshark packets are aggregated into directional flows before ML analysis. The traffic API stores source/destination addresses, ports, protocol, packets, bytes, and timestamps.

### Week 3-4: Anomaly detection and intrusion prediction

1. The feature pipeline converts each flow into the shared model feature set.
2. Isolation Forest measures whether the flow differs from the learned normal baseline.
3. The classifier assigns an attack category such as DDoS, PortScan, BruteForce, WebAttack, or Botnet.
4. The risk engine combines anomaly behaviour, attack confidence, destination port context, and threat-intelligence matches into a 0-100 score and severity.
5. The detection module exposes model metrics, a downloadable report, controlled retraining for administrators, and a short-horizon attack forecast.

### Week 5-6: Alerts, incidents, and analytics

1. A risky flow creates an alert with its source, destination, attack type, severity, and risk score.
2. Analysts triage alerts by acknowledgement, resolution, bulk action, or correlation.
3. Related alerts can be grouped into an incident for investigation, assignment, notes, containment, and closure.
4. The dashboard aggregates persisted database records into total flows, attack share, anomaly counts, open alerts, severity, traffic timelines, and forecast charts.
5. The threat-intelligence view ranks suspicious source IPs, targets, known-bad matches, and produces downloadable reports.

### Week 7-8: Validation, packaging, and demo readiness

1. API tests verify health, authentication, RBAC, CORS, traffic filters, statistics, CSV processing, registration approval, and incidents.
2. The frontend production build verifies routing and component integration.
3. Docker Compose can run PostgreSQL, FastAPI, and Next.js together using production environment variables.
4. The application does not seed demo users in production and requires a real JWT signing secret.

## 3. Demonstration sequence

1. Sign in as `admin` and explain JWT authentication and role-based access.
2. Open Dashboard and explain the real database aggregates, threat trend, severity, and forecast.
3. Open Network Traffic and show protocol distribution, total packets/bytes, top IPs, destination ports, unknown protocols, direction data, and the live flow table.
4. Apply source, destination, protocol, port, risk score, and threat-only filters. Explain that both the table and charts query the backend with the same filters.
5. Sign in as `analyst`, upload a compatible CSV or Wireshark packet-list CSV export, and show processed/rejected/failed counts followed by refreshed traffic statistics.
6. Open Alerts and Incidents. Explain how a high-risk flow becomes an alert and how analysts investigate it as an incident.
7. Open Threat Intelligence to show top attackers, target services, model metrics, forecast, and downloadable reports.
8. Return to `admin`, open Teams and User Administration, then show role management, registration approval, and audit logs.

## 4. Honest project boundary

The included live monitor is a safe simulator plus persisted uploaded data. Native `.pcap` and `.pcapng` files must be exported from Wireshark as packet-list CSV before upload. Connecting to a real packet sensor such as Zeek requires an approved collection agent and network deployment; it is intentionally not represented as already implemented.

## 5. Attach a Wireshark log for the mentor

Only capture traffic on a network you are authorised to monitor. Avoid recording passwords, private messages, or production customer data.

1. Open the authorised capture in Wireshark. It may be a `.pcap` or `.pcapng` file.
2. Apply a display filter if needed, such as `tcp or udp or icmp`, to keep the demonstration focused and below the 5,000-packet upload limit.
3. Choose **File -> Export Packet Dissections**.
4. Select **CSV** as the export format, choose the displayed packets or all packets as appropriate, and include column headings.
5. Keep the packet summary columns: `No.`, `Time`, `Source`, `Destination`, `Protocol`, `Length`, and `Info`.
6. In NetShield AI, sign in as an analyst, open **Network traffic**, and upload the exported CSV.
7. Explain that NetShield aggregates packets into directional flows, then applies the existing anomaly detector, attack classifier, risk engine, alert workflow, and dashboard aggregations.

## 6. Optional automatic live sensor

The live sensor uses Wireshark's `tshark` command-line collector and reads metadata only: timestamp, source/destination IP and port, protocol, packet size, and TCP flags. It does not intentionally capture packet payloads.

1. Install Wireshark/tshark on the host running the FastAPI backend and ensure `tshark` is on the backend process `PATH`.
2. Set `LIVE_SENSOR_INTERFACE=en0` for the active interface, or replace it with the authorised Ethernet/Wi-Fi interface name.
3. Leave `LIVE_SENSOR_ENABLED=false` unless automatic startup is required. Restart the backend after changing environment settings.
4. Sign in as an administrator, open **Network traffic**, find **Optional live sensor**, and select **Start sensor**.
5. The sensor aggregates idle packet conversations into flows and sends them through the same ML, alert, and dashboard pipeline as uploaded captures.
6. Select **Stop sensor** after the demonstration. Start and stop operations are written to the audit log.
