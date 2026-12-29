import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";

import { AuthProvider } from "./context/AuthContext";
import ProtectedRoute from "./components/ProtectedRoute";
import Layout from "./components/Layout";

import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Profile from "./pages/Profile";
import Users from "./pages/Users";
import Roles from "./pages/Roles";
import Teams from "./pages/Teams";
import AuditLogs from "./pages/AuditLogs";
import AdminNotificationCenter from "./pages/AdminNotificationCenter";

// Module 2 - Network Monitoring
import MonitoringLayout from "./pages/monitoring/MonitoringLayout";
import PacketCollection from "./pages/monitoring/PacketCollection";
import TrafficMonitoring from "./pages/monitoring/TrafficMonitoring";
import ProtocolAnalysis from "./pages/monitoring/ProtocolAnalysis";
import TrafficVisualization from "./pages/monitoring/TrafficVisualization";
import ManagedDevices from "./pages/monitoring/ManagedDevices";
import { MONITORING_ROLES } from "./pages/monitoring/config";

// Module 3 - Anomaly Detection
import AnomalyDetection from "./pages/anomaly/AnomalyDetection";
import { ANOMALY_ROLES } from "./pages/anomaly/config";

// Module 4 and 7
import IntrusionPrediction from "./pages/IntrusionPrediction";
import AIDetection from "./pages/AIDetection";

// Module 5 - Alert Management
import AlertManagement from "./pages/AlertManagement";
import MyAssignedIncidents from "./pages/MyAssignedIncidents";

function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          {/* Login */}
          <Route path="/login" element={<Login />} />

          {/* Protected Application Layout */}
          <Route
            element={
              <ProtectedRoute>
                <Layout />
              </ProtectedRoute>
            }
          >
            {/* Dashboard */}
            <Route path="/dashboard" element={<Dashboard />} />

            {/* Profile */}
            <Route path="/profile" element={<Profile />} />

            {/* Module 2 - Network Monitoring */}
            <Route
              path="/network-monitoring"
              element={
                <ProtectedRoute roles={MONITORING_ROLES}>
                  <MonitoringLayout />
                </ProtectedRoute>
              }
            >
              <Route
                index
                element={<Navigate to="packet-collection" replace />}
              />

              <Route
                path="packet-collection"
                element={<PacketCollection />}
              />

              <Route
                path="traffic-monitoring"
                element={<TrafficMonitoring />}
              />

              <Route
                path="protocol-analysis"
                element={<ProtocolAnalysis />}
              />

              <Route
                path="traffic-visualization"
                element={<TrafficVisualization />}
              />

              {/* Remote Device Management */}
              <Route
                path="managed-devices"
                element={
                  <ProtectedRoute
                    roles={["administrator", "security_analyst"]}
                  >
                    <ManagedDevices />
                  </ProtectedRoute>
                }
              />
            </Route>

            {/* Module 3 - Anomaly Detection */}
            <Route
              path="/anomaly-detection"
              element={
                <Navigate
                  to="/anomaly-detection/network-behavior"
                  replace
                />
              }
            />

            <Route
              path="/anomaly-detection/network-behavior"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <AnomalyDetection initialTab="behavior" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/anomaly-detection/suspicious-activity"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <AnomalyDetection initialTab="suspicious" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/anomaly-detection/pattern-recognition"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <AnomalyDetection initialTab="patterns" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/anomaly-detection/classification"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <AnomalyDetection initialTab="classification" />
                </ProtectedRoute>
              }
            />

            {/* Module 4 - Intrusion Prediction */}
            <Route
              path="/intrusion-prediction"
              element={
                <Navigate
                  to="/intrusion-prediction/threat-prediction"
                  replace
                />
              }
            />

            <Route
              path="/intrusion-prediction/threat-prediction"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <IntrusionPrediction initialTab="threats" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/intrusion-prediction/attack-probability"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <IntrusionPrediction initialTab="probability" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/intrusion-prediction/risk-scoring"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <IntrusionPrediction initialTab="risk" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/intrusion-prediction/forecasting"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <IntrusionPrediction initialTab="forecast" />
                </ProtectedRoute>
              }
            />

            {/* Module 7 - AI Detection */}
            <Route
              path="/ai-detection"
              element={
                <ProtectedRoute roles={ANOMALY_ROLES}>
                  <AIDetection />
                </ProtectedRoute>
              }
            />

            {/* User Management */}
            <Route
              path="/users"
              element={
                <ProtectedRoute roles={["administrator"]}>
                  <Users />
                </ProtectedRoute>
              }
            />

            <Route
              path="/roles"
              element={
                <ProtectedRoute roles={["administrator"]}>
                  <Roles />
                </ProtectedRoute>
              }
            />

            {/* Admin Notification Center */}
            <Route
              path="/admin-notifications"
              element={
                <ProtectedRoute roles={["administrator"]}>
                  <AdminNotificationCenter />
                </ProtectedRoute>
              }
            />

            {/* Teams */}
            <Route
              path="/teams"
              element={
                <ProtectedRoute
                  roles={[
                    "administrator",
                    "team_lead",
                    "security_analyst",
                  ]}
                >
                  <Teams />
                </ProtectedRoute>
              }
            />

            {/* Audit Logs */}
            <Route
              path="/audit-logs"
              element={
                <ProtectedRoute
                  roles={["administrator", "team_lead"]}
                >
                  <AuditLogs />
                </ProtectedRoute>
              }
            />

            {/* Module 5 - Alert Management */}
            <Route
              path="/alerts"
              element={
                <Navigate
                  to="/alert-management/security-alerts"
                  replace
                />
              }
            />

            <Route
              path="/alert-management/security-alerts"
              element={
                <ProtectedRoute
                  roles={[
                    "administrator",
                    "security_analyst",
                    "team_lead",
                  ]}
                >
                  <AlertManagement initialTab="alerts" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/alert-management/incidents"
              element={
                <ProtectedRoute
                  roles={[
                    "administrator",
                    "security_analyst",
                    "team_lead",
                  ]}
                >
                  <AlertManagement initialTab="incidents" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/alert-management/sla"
              element={
                <ProtectedRoute
                  roles={[
                    "administrator",
                    "security_analyst",
                    "team_lead",
                  ]}
                >
                  <AlertManagement initialTab="sla" />
                </ProtectedRoute>
              }
            />

            <Route
              path="/alert-management/reports"
              element={
                <ProtectedRoute
                  roles={[
                    "administrator",
                    "security_analyst",
                    "team_lead",
                  ]}
                >
                  <AlertManagement initialTab="reports" />
                </ProtectedRoute>
              }
            />

            {/* Analyst Work Queue */}
            <Route
              path="/my-assigned-incidents"
              element={
                <ProtectedRoute roles={["security_analyst"]}>
                  <MyAssignedIncidents />
                </ProtectedRoute>
              }
            />

            {/* Backward-compatible Reports URL */}
            <Route
              path="/reports"
              element={
                <Navigate
                  to="/alert-management/reports"
                  replace
                />
              }
            />
          </Route>

          {/* Redirect unknown routes */}
          <Route
            path="*"
            element={<Navigate to="/dashboard" replace />}
          />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;