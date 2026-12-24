# NetShield AI – AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform

## Project Overview
NetShield AI is a project focused on detecting network anomalies and monitoring potential security threats using AI-based techniques.

The project is being developed in modules.

## Module 1: User Management


**Status:** Completed

### Work Completed

- Set up the backend using **Python and FastAPI**.
- Integrated **PostgreSQL** as the database.
- Implemented user registration and login authentication.
- Added secure password hashing using Argon2.
- Implemented JWT-based authentication and authorization.
- Created role-based access control with Admin, Analyst, and Viewer roles.
- Developed user management features (Create, Read, Update, Delete).
- Implemented team management and team member assignment.
- Added audit logging to track important user and team activities.
- Developed the frontend using **React and Vite**.
- Connected the frontend with the FastAPI backend.
- Implemented role-based access restrictions in the application.
- Added automated backend tests using Pytest.

### Technologies Used

| Component | Technology |
|---|---|
| Frontend | React, Vite |
| Backend | Python, FastAPI |
| Database | PostgreSQL |
| Authentication | JWT |
| Password Security | Argon2 |
| Testing | Pytest |
| Version Control | Git, GitHub |

### Testing and Validation

- Backend automated tests: **24 passed**
- Frontend linting: **0 errors**
- Backend and frontend integration tested.
- Git repository updated successfully.

---

### Progress Update – 20 November 2026

**Module 2 – Network Monitoring Integration (Week 2, Milestone 1)**

Completed the integration of live network monitoring into the existing NetShield AI platform.

**Work Completed:**

1. Integrated live packet capture using Wireshark TShark.
2. Developed FastAPI endpoints for network monitoring:
   - Network capture status
   - Traffic summary
   - Recent packet details
3. Implemented Admin-only access to network monitoring APIs.
4. Integrated the Network Monitoring dashboard into the existing Admin interface.
5. Added live traffic statistics, including total packets, bytes, active IPs and protocol distribution.
6. Added traffic activity visualization, top IP addresses and recent packet information.
7. Implemented time-based and packet filtering options.
8. Added network monitoring authorization tests.

**Testing:**
- Backend: 32 tests passed.
- Frontend: Build successful.
- Frontend lint: No errors; minor warnings remain.
- Verified live packet capture and dashboard data retrieval.

**Technologies Used:** Python, FastAPI, React, JavaScript, Wireshark TShark, PostgreSQL.

**GitHub:** Changes successfully pushed to the `Deepthika-A` branch.

### Module 3 – Network Anomaly Detection

Implemented an integrated anomaly detection dashboard for network traffic monitoring and suspicious activity analysis.

**Features implemented:**

- **Network Behavior Analysis:** Monitors network flows, source and destination IP addresses, ports, protocols, packet counts, data volume, duration, and traffic activity.
- **Suspicious Activity Detection:** Identifies newly observed IP addresses and unusual network activity by comparing current observations against established IP baselines.
- **Suspicious Activity Reporting:** Enables security analysts to report suspicious observations for administrative review, with review status, reviewer information, and notes.
- **Pattern Recognition:** Visualizes protocol distribution, top destination ports, and traffic-generating IP addresses, while highlighting suspicious communication patterns.
- **Anomaly Classification:** Uses rule-based risk scoring to categorize detected activity into Low, Medium, High, and Critical severity levels.
- **Admin Review Workflow:** Provides administrators with the ability to review, track, and manage suspicious activity reports submitted by analysts.

The dashboard integrates network monitoring, traffic visualization, suspicious activity reporting, and risk classification within the existing NetShield AI platform.

## Module 4 – Intrusion Prediction & Risk Intelligence

**Status:** Completed 

- Implemented ML-based attack probability prediction using SGD Logistic Regression.
- Added composite risk scoring (0–100) with four risk levels.
- Implemented recurrence-based intrusion forecasting.
- Integrated backend APIs and React dashboard.
- Evaluated model with CIC-IDS2017 dataset.

**Model Performance:**
- Accuracy: 92.29%
- Precision: 69.76%
- Recall: 96.07%
- F1 Score: 80.83%
- ROC-AUC: 97.34%

### Module 5 – Alert Management

- Real-time threat alert generation.
- Three severity levels: Medium, High, and Critical.
- Alert prioritization based on threat severity.
- Incident management and status tracking.
- Role-based alert access and management.
- Security notifications for important threats.


### Module 6 – Security Analytics Dashboard

**Features:**
- Historical security traffic and threat analytics.
- Attack detection trend visualization.
- Threat category analysis and classification.
- Source IP frequency analysis.
- Critical, High and Medium alert severity distribution.
- Security performance metrics and incident resolution tracking.
- Mean Time to Acknowledge (MTTA) and Mean Time to Resolve (MTTR).
- Configurable analysis periods: 7, 30 and 90 days.
- Refresh analytics and export security reports.

**Technology:**
- Backend: Python, FastAPI, SQLAlchemy.
- Frontend: React, CSS.
- Database: PostgreSQL.
- Data visualization: Interactive analytics charts.

**Outcome:**

Provides a consolidated security intelligence dashboard to analyze historical alerts, identify recurring threat patterns and evaluate incident response performance.

# Module 7 – Multiclass Intrusion Detection

## Overview
Module 7 is an AI-powered intrusion detection module in NetShield AI. It uses a CatBoost machine learning model to classify network traffic into benign traffic and different cyberattack categories using the CIC-IDS2017 dataset.

## Key Features
- CatBoost-based multiclass classification.
- Detection of 15 traffic categories.
- Single and batch intrusion prediction.
- Prediction probabilities and confidence scores.
- Model information and performance metrics.
- Integration with the NetShield AI dashboard.

## Technology Stack
- Python, FastAPI
- CatBoost, Scikit-learn
- Pandas, NumPy
- React.js, JavaScript, CSS

## Dataset
**CIC-IDS2017** – Uses 78 network traffic features for classification.

## Model Performance

| Metric | Score |
|---|---:|
| Accuracy | 97.55% |
| Balanced Accuracy | 91.74% |
| Macro F1-Score | 91.77% |
| Weighted F1-Score | 97.62% |

*Results are from the initial 47,362-record baseline sample evaluation.*

## API Endpoints
- `GET /module7/model-info` – Model information.
- `POST /module7/predict` – Single prediction.
- `POST /module7/predict/batch` – Batch prediction (maximum 100 records).

## Model Artifacts
- CatBoost trained model (`.cbm`)
- Feature columns
- Imputation values
- Classification labels
- Model metadata

**Project:** NetShield AI – Infosys Internship Project.

**Progress:** ALL Modules completed.



**Developer:** Deepthika
