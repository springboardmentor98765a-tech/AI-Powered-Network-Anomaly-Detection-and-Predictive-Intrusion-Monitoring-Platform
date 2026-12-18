import api from "./api";

export const getOverview = (hours) => api.get("/anomaly/overview", { params: { hours } });
export const getBehavior = (params) => api.get("/anomaly/behavior", { params });
export const getSuspicious = (hours) => api.get("/anomaly/suspicious", { params: { hours } });
export const getPatterns = (days) => api.get("/anomaly/patterns", { params: { days } });
export const getClassification = (hours) => api.get("/anomaly/classification", { params: { hours } });

export const getReportTeams = () => api.get("/anomaly/teams");
export const getReports = (params) => api.get("/anomaly/reports", { params });
export const createReport = (body) => api.post("/anomaly/reports", body);
export const decideReport = (id, body) => api.post(`/anomaly/reports/${id}/decision`, body);