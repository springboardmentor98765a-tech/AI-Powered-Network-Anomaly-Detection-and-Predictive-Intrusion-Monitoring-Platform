const API_BASE = '/api/v1';

export function getToken() {
  return localStorage.getItem('netshield_token');
}

export function setToken(token) {
  if (token) {
    localStorage.setItem('netshield_token', token);
  } else {
    localStorage.removeItem('netshield_token');
  }
}

export function removeToken() {
  localStorage.removeItem('netshield_token');
}

async function request(endpoint, options = {}) {
  const token = getToken();
  const isFormData = options.body instanceof FormData;
  const headers = {
    ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };

  const response = await fetch(`${API_BASE}${endpoint}`, {
    ...options,
    headers,
  });

  if (response.status === 401 && !endpoint.includes('/auth/login')) {
    // Session expired or token revoked
    removeToken();
    window.dispatchEvent(new CustomEvent('auth:expired'));
  }

  const data = await response.json().catch(() => null);

  if (!response.ok) {
    const errorMsg = data?.detail || data?.message || `Request failed with status ${response.status}`;
    const error = new Error(errorMsg);
    error.status = response.status;
    error.data = data;
    throw error;
  }

  return data;
}

export const api = {
  // Authentication
  login: (username_or_email, password) =>
    request('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username_or_email, password }),
    }),

  register: (userData) =>
    request('/auth/register', {
      method: 'POST',
      body: JSON.stringify(userData),
    }),

  logout: () =>
    request('/auth/logout', {
      method: 'POST',
    }),

  getMe: () => request('/auth/me'),

  changePassword: (current_password, new_password) =>
    request('/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password }),
    }),

  // User Management
  getUsers: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== '')
    ).toString();
    return request(`/users${query ? `?${query}` : ''}`);
  },

  createUser: (userData) =>
    request('/users', {
      method: 'POST',
      body: JSON.stringify(userData),
    }),

  getUser: (id) => request(`/users/${id}`),

  updateUser: (id, userData) =>
    request(`/users/${id}`, {
      method: 'PUT',
      body: JSON.stringify(userData),
    }),

  toggleUserStatus: (id, is_active) =>
    request(`/users/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ is_active }),
    }),

  resetUserPassword: (id, new_password) =>
    request(`/users/${id}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({ new_password }),
    }),

  // Team Management
  getTeams: () => request('/teams'),

  createTeam: (teamData) =>
    request('/teams', {
      method: 'POST',
      body: JSON.stringify(teamData),
    }),

  getTeam: (id) => request(`/teams/${id}`),

  updateTeam: (id, teamData) =>
    request(`/teams/${id}`, {
      method: 'PUT',
      body: JSON.stringify(teamData),
    }),

  deleteTeam: (id) =>
    request(`/teams/${id}`, {
      method: 'DELETE',
    }),

  addTeamMember: (teamId, userId) =>
    request(`/teams/${teamId}/members`, {
      method: 'POST',
      body: JSON.stringify({ user_id: userId }),
    }),

  removeTeamMember: (teamId, userId) =>
    request(`/teams/${teamId}/members/${userId}`, {
      method: 'DELETE',
    }),

  // Audit Logging
  getAuditLogs: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== '')
    ).toString();
    return request(`/audit${query ? `?${query}` : ''}`);
  },

  getAuditStats: () => request('/audit/stats'),

  // Network Monitoring (Module 2)
  getTrafficOverview: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/traffic/overview${query ? `?${query}` : ''}`);
  },

  getTrafficPackets: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/traffic/packets${query ? `?${query}` : ''}`);
  },

  getProtocolAnalysis: () => request('/traffic/protocols'),

  uploadPcap: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return request('/traffic/upload-pcap', {
      method: 'POST',
      body: formData,
    });
  },

  generateSampleTraffic: (count = 350) =>
    request(`/traffic/generate-sample?count=${count}`, {
      method: 'POST',
    }),

  clearTraffic: () =>
    request('/traffic/clear', {
      method: 'DELETE',
    }),

  getNidsDashboard: (params = '7d') => {
    if (typeof params === 'string') {
      return request(`/traffic/nids-dashboard?timeframe=${params}`);
    }
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/traffic/nids-dashboard${query ? `?${query}` : ''}`);
  },

  getAlerts: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/traffic/alerts${query ? `?${query}` : ''}`);
  },

  // Alert Management & Security Notifications
  getAlertsOverview: () => request('/alerts/overview'),

  getThreatAlerts: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/alerts${query ? `?${query}` : ''}`);
  },

  createThreatAlert: (payload) =>
    request('/alerts', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  generateAlertsFromPredictions: () =>
    request('/alerts/generate-from-predictions', {
      method: 'POST',
    }),

  triggerAlertNotification: (alertId) =>
    request(`/alerts/${alertId}/notify`, {
      method: 'POST',
    }),

  getNotificationPreferences: () => request('/alerts/preferences'),

  updateNotificationPreferences: (payload) =>
    request('/alerts/preferences', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  getNotificationDispatches: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/alerts/notifications${query ? `?${query}` : ''}`);
  },

  getSecurityIncidents: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/alerts/incidents${query ? `?${query}` : ''}`);
  },

  updateIncidentStatus: (incidentId, status) =>
    request(`/alerts/incidents/${incidentId}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  addIncidentNote: (incidentId, note_text) =>
    request(`/alerts/incidents/${incidentId}/notes`, {
      method: 'POST',
      body: JSON.stringify({ note_text }),
    }),

  // Anomaly Detection (Module 3)
  getAnomalyOverview: () => request('/anomaly/overview'),

  getNetworkBehavior: () => request('/anomaly/behavior'),

  getSuspiciousActivities: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/anomaly/suspicious${query ? `?${query}` : ''}`);
  },

  createSuspiciousActivity: (data) =>
    request('/anomaly/suspicious', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  reportSuspiciousActivity: (activityId, analyst_notes) =>
    request(`/anomaly/suspicious/${activityId}/report`, {
      method: 'POST',
      body: JSON.stringify({ analyst_notes }),
    }),

  resolveSuspiciousActivity: (activityId, action, resolution_notes = '') =>
    request(`/anomaly/suspicious/${activityId}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ action, resolution_notes }),
    }),

  getRecognizedPatterns: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/anomaly/patterns${query ? `?${query}` : ''}`);
  },

  getAnomalyClassifications: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/anomaly/classifications${query ? `?${query}` : ''}`);
  },

  // Intrusion Prediction
  getPredictionOverview: () => request('/prediction/overview'),

  getPredictedThreats: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/prediction/threats${query ? `?${query}` : ''}`);
  },

  updatePredictedThreatStatus: (threatId, status) =>
    request(`/prediction/threats/${threatId}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  getProbabilityAnalysis: () => request('/prediction/probability-analysis'),

  runMlFlowPrediction: (payload) =>
    request('/prediction/predict', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  analyzeLiveTelemetry: () =>
    request('/prediction/analyze-telemetry', {
      method: 'POST',
    }),

  getRiskScoring: () => request('/prediction/risk-scoring'),

  getIntrusionForecasting: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/prediction/forecasting${query ? `?${query}` : ''}`);
  },

  // Analytics Dashboard
  getAnalyticsOverview: () => request('/analytics/overview'),

  getTrafficAnalytics: () => request('/analytics/traffic-analytics'),

  getThreatReports: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/analytics/threat-reports${query ? `?${query}` : ''}`);
  },

  downloadThreatReport: async (format = 'pdf', params = {}) => {
    const token = getToken();
    const query = new URLSearchParams({
      format,
      ...Object.fromEntries(
        Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '' && v !== 'ALL')
      ),
    }).toString();

    const response = await fetch(`${API_BASE}/analytics/threat-reports/export?${query}`, {
      method: 'GET',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });

    if (!response.ok) {
      const errData = await response.json().catch(() => null);
      throw new Error(errData?.detail || `Export failed with status ${response.status}`);
    }

    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^"]+)"?/i);
    const filename = match?.[1] || `netshield_threat_intelligence.${format}`;

    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
    return filename;
  },

  getSecurityMetrics: () => request('/analytics/security-metrics'),

  getAttackTrends: () => request('/analytics/attack-trends'),

  refreshAttackTrends: () =>
    request('/analytics/attack-trends/refresh', {
      method: 'POST',
    }),

  // AI Detection
  getAiDetectionOverview: () => request('/ai-detection/overview'),

  getAiTrainingBenchmark: () => request('/ai-detection/training'),

  downloadSelectedAiModel: async () => {
    const token = getToken();
    const response = await fetch(`${API_BASE}/ai-detection/model/download`, {
      method: 'GET',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      const errData = await response.json().catch(() => null);
      throw new Error(errData?.detail || `Model download failed with status ${response.status}`);
    }
    const blob = await response.blob();
    const disposition = response.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^"]+)"?/i);
    const filename = match?.[1] || 'netshield_ai_detection_model.joblib';

    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
    return filename;
  },

  classifyAiFlow: (payload) =>
    request('/ai-detection/classify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getAiClassifications: (params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return request(`/ai-detection/classifications${query ? `?${query}` : ''}`);
  },

  getAiBehavioralAnalysis: () => request('/ai-detection/behavioral-analysis'),

  getAiPredictionWorkflows: () => request('/ai-detection/workflows'),

  runAiPredictionWorkflow: () =>
    request('/ai-detection/workflows/run', {
      method: 'POST',
    }),
};
