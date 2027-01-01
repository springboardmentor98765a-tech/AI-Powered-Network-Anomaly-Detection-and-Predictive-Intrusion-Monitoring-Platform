export async function readApiResponse(response) {
  const type = response.headers.get("content-type") || "";

  if (!type.includes("application/json") &&
      !type.includes("+json")) {
    throw new Error(
      `API returned an unexpected response (HTTP ${response.status}). ` +
      "The service may be temporarily unavailable."
    );
  }

  try {
    return await response.json();
  } catch {
    throw new Error(
      `Invalid API response (HTTP ${response.status}).`
    );
  }
}
