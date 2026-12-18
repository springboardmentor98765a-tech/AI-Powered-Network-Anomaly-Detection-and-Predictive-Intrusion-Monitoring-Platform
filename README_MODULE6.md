# Module 6 – Security Analytics Dashboard

Module 6 provides historical security intelligence using persisted NetShield alert and incident records. It is intentionally separate from live Network Monitoring and packet-buffer statistics.

## Features

- Historical alert/detection trends for 7, 30 and 90 day periods.
- Period-over-period detection volume comparison.
- Alert category distribution and most frequently reported source IPs.
- Severity profile and incident resolution rate.
- Mean time to acknowledge and resolve, calculated only when timestamps exist.
- Analyst workload based on persisted alert assignments.
- CSV export for the selected analytics period.
- Admin and Viewer organization-wide read-only analytics; Analysts see unassigned and personally assigned alerts.
- Methodology notes describing data scope and limitations.

## API

`GET /analytics/intelligence?days=7|30|90`

Requires a valid bearer token. The endpoint uses the existing SQLAlchemy alert, incident and user records. Analysts receive a scoped view; Admins and Viewers receive organization-wide read-only aggregates.

## Data interpretation and limitations

- The trend represents persisted, correlated NetShield alert records, not independently confirmed attacks.
- Category and source rankings are derived from the alert engine's stored classifications and source IP fields. No external threat-intelligence feed or IP geolocation attribution is claimed.
- Response-time metrics are omitted (`null`) when the relevant acknowledgement or resolution timestamps are unavailable.
- Average alert risk score is not an independently calibrated enterprise security-posture score.
- Live packet capture is deliberately excluded from historical analytics because the current packet buffer is session-scoped and resets when the backend restarts.
- CSV export is implemented in the browser from the authenticated analytics response. PDF export is not included in this version.

## Verification

Backend tests:

```powershell
cd backend
python -m pytest tests -q
```

Frontend production build:

```powershell
cd frontend
npm.cmd run build
```
