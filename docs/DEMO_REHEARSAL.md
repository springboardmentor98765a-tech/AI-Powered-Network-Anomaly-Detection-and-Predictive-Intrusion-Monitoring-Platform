# NetShield AI Demo Rehearsal

This runbook is designed for the strict 15-minute presentation format.

## 0:00–5:00 — Project overview

Explain the problem and the solution in this order:

1. NetShield AI collects authorised network-flow metadata from a live `tshark` sensor or CSV/Wireshark exports.
2. The backend validates and normalises each flow, extracts features, runs anomaly detection and attack classification, calculates risk, and creates alerts.
3. The dashboard gives a SOC-style workflow for monitoring traffic, investigating alerts, managing incidents, reviewing threat intelligence, and inspecting AI results.
4. Security controls include JWT authentication, bcrypt password hashing, role-based permissions, approval workflow, rate limiting, strict CORS, input validation, and audit logging.

Use the architecture diagram in the main README as the single overview visual.

## 5:00–10:00 — Live demonstration

Keep the demonstration short and deterministic:

1. Sign in with the prepared administrator account.
2. Open **Dashboard** and point out traffic volume, attack share, severity, and forecast cards.
3. Open **Network traffic** and upload the prepared CSV if the live sensor is not already producing flows.
4. Open **AI detection** and show one flow moving through prediction, anomaly status, attack category, confidence, and risk score.
5. Open **Alerts**, acknowledge one alert, and convert or link it to an **Incident**.
6. Open **Testing & performance** and briefly show model validation and benchmark results.

Do not retrain models or depend on a live network capture during the presentation. Use the prepared CSV as the fallback path.

## 10:00–15:00 — Q&A preparation

Be ready to answer:

- Why use both anomaly detection and attack classification?
- Which datasets and attack categories are supported?
- How are risk and severity calculated?
- How are credentials and roles protected?
- What happens when an uploaded row is invalid?
- What are the main production limitations?

Be transparent about the limitations documented in the README: benchmark results do not guarantee another network's performance, the live sensor requires authorised capture access, and the system is not a sole production security control.
