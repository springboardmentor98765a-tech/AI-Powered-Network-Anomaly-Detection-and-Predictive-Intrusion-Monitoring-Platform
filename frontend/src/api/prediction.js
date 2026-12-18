import api from "./api";

export const getPredictions = (hours = 1, limit = 10000) =>
  api.get("/prediction/flows", { params: { hours, limit } });
