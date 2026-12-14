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

/** GET /api/v1/snapshots -> SnapshotSummary[] (most recent first) */
export function fetchSnapshots(limit = 50) {
  return request(`/api/v1/snapshots?limit=${encodeURIComponent(limit)}`);
}

/** POST /api/v1/snapshots -> SnapshotDetail (201 created, 200 duplicate) */
export function createSnapshot({ format, payload, scenarioName }) {
  return request("/api/v1/snapshots", {
    method: "POST",
    body: JSON.stringify({ format, payload, scenario_name: scenarioName }),
  });
}

/** POST /api/v1/diff (snapshot mode) -> DiffResponse */
export function diffSnapshots(baseSnapshotId, headSnapshotId) {
  return request("/api/v1/diff", {
    method: "POST",
    body: JSON.stringify({ base_snapshot_id: baseSnapshotId, head_snapshot_id: headSnapshotId }),
  });
}

function inlineDiffBody({ base, head }) {
  return {
    base_payload: base.payload,
    base_format: base.format,
    base_name: base.name,
    head_payload: head.payload,
    head_format: head.format,
    head_name: head.name,
  };
}

/** POST /api/v1/diff (inline mode) -> DiffResponse */
export function diffPayloads({ base, head }) {
  return request("/api/v1/diff", {
    method: "POST",
    body: JSON.stringify(inlineDiffBody({ base, head })),
  });
}

function briefSourceBody(source) {
  if (source.scenarioId) {
    return { scenario_id: source.scenarioId };
  }
  if (source.baseSnapshotId) {
    return { base_snapshot_id: source.baseSnapshotId, head_snapshot_id: source.headSnapshotId };
  }
  if (source.base) {
    return inlineDiffBody(source);
  }
  return { payload: source.payload, format: source.format, scenario_name: source.scenarioName };
}

/**
 * POST /api/v1/brief -> BriefResponse (PR Security & FinOps Markdown brief).
 * `source` is `{ scenarioId }`, `{ payload, format, scenarioName }`,
 * `{ baseSnapshotId, headSnapshotId }`, or inline `{ base, head }` sides.
 * `svgMarkup` is the live standalone SVG export, or null for a server card.
 */
export function exportBrief(source, svgMarkup = null) {
  return request("/api/v1/brief", {
    method: "POST",
    body: JSON.stringify({ ...briefSourceBody(source), svg_markup: svgMarkup }),
  });
}

/** GET /api/v1/diff/sample -> DiffSample (built-in Before/After PR pair) */
export function fetchDiffSample() {
  return request("/api/v1/diff/sample");
}

/**
 * GET /api/v1/hybrid/sample -> HybridSample (built-in EKS IRSA stack:
 * split Terraform + Kubernetes layers plus a ready-to-analyze `envelope_payload`).
 */
export function fetchHybridSample() {
  return request("/api/v1/hybrid/sample");
}

/** GET /api/v1/scenarios/{id}/whatif -> WhatIfCatalog (baseline + toggles) */
export function fetchWhatIfCatalog(scenarioId) {
  return request(`/api/v1/scenarios/${encodeURIComponent(scenarioId)}/whatif`);
}

/**
 * POST /api/v1/whatif -> WhatIfResponse.
 * `source` is `{ scenarioId }` or `{ payload, format, scenarioName }`.
 */
export function runWhatIf(source, activeToggles, { signal } = {}) {
  const body = source.scenarioId
    ? { scenario_id: source.scenarioId }
    : { payload: source.payload, format: source.format, scenario_name: source.scenarioName };
  return request("/api/v1/whatif", {
    method: "POST",
    body: JSON.stringify({ ...body, active_toggles: activeToggles }),
    signal,
  });
}

/** POST /api/v1/scenarios/{id}/simulate/{node} -> BlastRadiusImpact */
export function simulateNode(scenarioId, nodeId) {
  const node = nodeId.split("/").map(encodeURIComponent).join("/");
  return request(`/api/v1/scenarios/${encodeURIComponent(scenarioId)}/simulate/${node}`, {
    method: "POST",
  });
}
