/**
 * Thin, typed-by-convention client for the local BlastRadius-IaC REST API.
 * Every call targets the same origin; nothing leaves the machine.
 */

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function describeDetail(detail) {
  if (typeof detail === "string") {
    return detail;
  }
  if (Array.isArray(detail)) {
    return detail
      .map((item) => {
        const where = Array.isArray(item.loc) ? item.loc.filter((p) => p !== "body").join(".") : "";
        return where ? `${where}: ${item.msg}` : String(item.msg);
      })
      .join("\n");
  }
  return "";
}

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      headers: { Accept: "application/json", ...(options.body ? { "Content-Type": "application/json" } : {}) },
      ...options,
    });
  } catch (error) {
    throw new ApiError(`Network error: ${error.message}`, 0);
  }
  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok) {
    const detail = payload ? describeDetail(payload.detail) : "";
    throw new ApiError(detail || `Request failed with HTTP ${response.status}`, response.status);
  }
  return payload;
}

/** GET /health */
export function fetchHealth() {
  return request("/health");
}

/** GET /api/v1/scenarios -> DemoScenarioSummary[] */
export function fetchScenarios() {
  return request("/api/v1/scenarios");
}

/** GET /api/v1/scenarios/{id} -> AnalysisResult */
export function fetchScenario(scenarioId) {
  return request(`/api/v1/scenarios/${encodeURIComponent(scenarioId)}`);
}

/** POST /api/v1/analyze -> AnalysisResult */
export function analyzePayload({ format, payload, scenarioName }) {
  return request("/api/v1/analyze", {
    method: "POST",
    body: JSON.stringify({ format, payload, scenario_name: scenarioName }),
  });
}

/** POST /api/v1/scenarios/{id}/simulate/{node} -> BlastRadiusImpact */
export function simulateNode(scenarioId, nodeId) {
  const node = nodeId.split("/").map(encodeURIComponent).join("/");
  return request(`/api/v1/scenarios/${encodeURIComponent(scenarioId)}/simulate/${node}`, {
    method: "POST",
  });
}
