import api from "./api";

// Capture control
export const getInterfaces = (refresh = false) =>
  api.get("/monitoring/interfaces", { params: { refresh } });
export const getMonitoringStatus = () => api.get("/monitoring/status");
export const getMonitoringHealth = () => api.get("/monitoring/health");
export const getMonitoringSessions = (limit = 20) =>
  api.get("/monitoring/sessions", { params: { limit } });
export const startMonitoring = (interfaceId) =>
  api.post("/monitoring/start", { interface_id: interfaceId });
export const stopMonitoring = () => api.post("/monitoring/stop");

// Analytics of one session. "minutes" is the time range (15, 30, 60, 120), or nothing for the whole session.
const range = (minutes) => (minutes ? { minutes } : {});

export const getSessionSummary = (id, minutes) =>
  api.get(`/monitoring/sessions/${id}/summary`, { params: { ...range(minutes), top: 10 } });
export const getSessionProtocols = (id, minutes) =>
  api.get(`/monitoring/sessions/${id}/protocols`, { params: range(minutes) });
export const getSessionTimeline = (id, minutes) =>
  api.get(`/monitoring/sessions/${id}/timeline`, { params: range(minutes) });
export const getSessionFlows = (id, minutes) =>
  api.get(`/monitoring/sessions/${id}/flows`, { params: { ...range(minutes), limit: 10 } });
export const getSessionIndicators = (id, minutes) =>
  api.get(`/monitoring/sessions/${id}/indicators`, { params: range(minutes) });
export const getSessionPackets = (id, params = {}) =>
  api.get(`/monitoring/sessions/${id}/packets`, { params });