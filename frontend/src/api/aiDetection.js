import api from "./api";
export const getAIDetectionOverview = () => api.get("/ai-detection/overview");
export const startAIModelTraining = () => api.post("/ai-detection/train");
