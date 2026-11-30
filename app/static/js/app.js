/**
 * BlastRadius-IaC cockpit bootstrap: wires API, graph, inspector, and exports.
 */

import { analyzePayload, fetchHealth, fetchScenario, fetchScenarios, simulateNode } from "./api.js";
import { formatUsd, h, mount, severityForScore } from "./dom.js";
import { exportPng, exportSvg } from "./export.js";
import { BlastGraph } from "./graph.js";
import { Inspector } from "./inspector.js";

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const SCORE_TONE = { critical: "coral", high: "amber", medium: "cyan", low: "teal" };

const state = {
  scenarios: [],
  scenarioId: null,
  custom: null,
  result: null,
  activePathId: null,
  overlay: true,
  selectedNodeId: null,
  selectedImpact: null,
};

const $ = (id) => document.getElementById(id);

const graph = new BlastGraph($("graph-canvas"), {
  onNodeSelect: (nodeId) => selectNode(nodeId),
  onBackgroundClick: () => clearSelection(),
});

const inspector = new Inspector({
  onPathSelect: (pathId) => selectPath(pathId),
  onNotify: (message, tone) => toast(message, tone),
});

/* ---------- Feedback ---------- */

let toastTimer = 0;
function toast(message, tone = "ok") {
  const el = $("toast");
  el.textContent = message;
  el.dataset.tone = tone;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 2600);
}

/* ---------- Header ---------- */

async function loadHealth() {
  const pill = $("health-pill");
  try {
    const health = await fetchHealth();
    pill.dataset.state = health.status === "ok" ? "ok" : "error";
    $("health-text").textContent = `v${health.version} / ${health.environment.toUpperCase()} / ${health.status.toUpperCase()}`;
  } catch {
    pill.dataset.state = "error";
    $("health-text").textContent = "OFFLINE";
  }
}

function scenarioPill({ key, name, meta, pressed, onClick }) {
  return h(
    "button",
    { type: "button", class: "scenario-pill", "aria-pressed": String(pressed), dataset: { key }, onclick: onClick, title: name },
    h("span", { class: "scenario-pill-name", text: name }),
    h("span", { class: "scenario-pill-meta", text: meta }),
  );
}

function renderSwitcher() {
  const pills = state.scenarios.map((scenario) =>
    scenarioPill({
      key: scenario.id,
      name: scenario.name,
      meta: `SCORE ${scenario.blast_radius_score} / ${scenario.attack_path_count} PATHS / ${formatUsd(scenario.monthly_cost_usd)}`,
      pressed: state.scenarioId === scenario.id,
      onClick: () => loadScenario(scenario.id),
    }),
  );
  if (state.custom) {
    const custom = state.custom;
    pills.push(
      scenarioPill({
        key: "custom",
        name: `Custom: ${custom.scenario_name}`,
        meta: `SCORE ${custom.blast_radius_score} / ${custom.attack_paths.length} PATHS / ${formatUsd(custom.finops.total_monthly_cost_usd)}`,
        pressed: state.scenarioId === null,
        onClick: () => applyResult(custom, null),
      }),
    );
  }
  mount($("scenario-switcher"), pills);
}

/* ---------- KPI strip ---------- */

function renderKpis(result) {
  const score = result.blast_radius_score;
  const band = severityForScore(score);
  $("kpi-score").dataset.tone = SCORE_TONE[band];
  $("kpi-score-value").textContent = String(score);
  $("kpi-score-fill").style.width = `${score}%`;
  $("kpi-score-meter").setAttribute("aria-valuenow", String(score));
  $("kpi-score-detail").textContent = `${band.toUpperCase()} / ${result.findings_count} findings across ${result.nodes.length} resources`;

  const paths = result.attack_paths;
  const critical = paths.filter((p) => p.severity === "critical").length;
  const high = paths.filter((p) => p.severity === "high").length;
  $("kpi-paths").dataset.tone = critical ? "coral" : high ? "amber" : "teal";
  $("kpi-paths-value").textContent = String(paths.length);
  $("kpi-paths-detail").textContent = `${critical} critical / ${high} high`;

  const finops = result.finops;
  $("kpi-cost-value").textContent = formatUsd(finops.total_monthly_cost_usd);
  const top = finops.top_cost_drivers[0];
  $("kpi-cost-detail").textContent = top ? `Top driver: ${top.label}` : "No billable resources";

  const savings = finops.potential_savings_usd;
  const share = finops.total_monthly_cost_usd > 0 ? (savings / finops.total_monthly_cost_usd) * 100 : 0;
  $("kpi-savings").dataset.tone = savings > 0 ? "teal" : "neutral";
  $("kpi-savings-value").textContent = formatUsd(savings);
  $("kpi-savings-detail").textContent = `${share.toFixed(1)}% of run-rate recoverable`;
}

/* ---------- Highlight state ---------- */

function activePath() {
  return state.result?.attack_paths.find((p) => p.id === state.activePathId) ?? null;
}

function refreshHighlight() {
  const impact = state.selectedImpact;
  if (state.selectedNodeId && impact) {
    graph.highlight({
      blast: {
        origin: impact.origin_node_id,
        affected: impact.affected_node_ids,
        critical: impact.critical_assets_reached,
      },
    });
  } else {
    graph.highlight({ path: state.overlay ? activePath() : null });
  }
  $("btn-toggle-paths").setAttribute("aria-pressed", String(state.overlay));
}

function defaultPathId(result) {
  const ranked = result.attack_paths
    .map((path, index) => ({ path, index }))
    .sort((a, b) => SEVERITY_RANK[a.path.severity] - SEVERITY_RANK[b.path.severity] || a.index - b.index);
  return ranked[0]?.path.id ?? null;
}

function applyResult(result, scenarioId) {
  state.result = result;
  state.scenarioId = scenarioId;
  state.selectedNodeId = null;
  state.selectedImpact = null;
  state.activePathId = defaultPathId(result);

  $("graph-empty").hidden = result.nodes.length > 0;
  $("stage-format").textContent = `${result.source_format.replace("_", " ").toUpperCase()} / ${result.nodes.length} RESOURCES / ${result.edges.length} RELATIONS`;
  const scenario = state.scenarios.find((item) => item.id === scenarioId);
  $("stage-title").textContent = scenario ? `${scenario.name}: ${scenario.tagline}` : `Custom analysis: ${result.scenario_name}`;

  graph.render(result);
  inspector.setResult(result);
  inspector.setActivePath(state.activePathId);
  inspector.selectTab("paths");
  renderKpis(result);
  renderSwitcher();
  refreshHighlight();
}

async function loadScenario(scenarioId) {
  try {
    applyResult(await fetchScenario(scenarioId), scenarioId);
  } catch (error) {
    toast(`Failed to load scenario: ${error.message}`, "error");
  }
}

function selectPath(pathId) {
  state.activePathId = pathId;
  state.selectedNodeId = null;
  state.selectedImpact = null;
  state.overlay = true;
  inspector.setActivePath(pathId);
  inspector.clearNode();
  refreshHighlight();
}

async function resolveImpact(nodeId) {
  const local = state.result.blast_impacts[nodeId];
  if (local || !state.scenarioId) {
    return local ?? null;
  }
  try {
    return await simulateNode(state.scenarioId, nodeId);
  } catch {
    return null;
  }
}

async function selectNode(nodeId) {
  const node = state.result?.nodes.find((n) => n.id === nodeId);
  if (!node) {
    return;
  }
  state.selectedNodeId = nodeId;
  state.selectedImpact = await resolveImpact(nodeId);
  if (state.selectedNodeId !== nodeId) {
    return;
  }
  inspector.showNode(node, state.selectedImpact);
  inspector.selectTab("node");
  refreshHighlight();
}

function clearSelection() {
  if (!state.selectedNodeId) {
    return;
  }
  state.selectedNodeId = null;
  state.selectedImpact = null;
  inspector.clearNode();
  refreshHighlight();
}

/* ---------- Toolbar ---------- */

const TOOL_ACTIONS = {
  "zoom-in": () => graph.zoomIn(),
  "zoom-out": () => graph.zoomOut(),
  reset: () => graph.resetView(),
  "toggle-paths": () => {
    state.overlay = !state.overlay;
    refreshHighlight();
  },
  clear: () => clearSelection(),
};

function wireToolbar() {
  for (const button of document.querySelectorAll(".toolbar [data-action]")) {
    button.addEventListener("click", () => TOOL_ACTIONS[button.dataset.action]?.());
  }
}

/* ---------- Exports ---------- */

function exportMeta() {
  const result = state.result;
  const scenario = state.scenarios.find((item) => item.id === state.scenarioId);
  return {
    title: scenario ? scenario.name : result.scenario_name,
    score: result.blast_radius_score,
    format: result.source_format.replace("_", " "),
    pathCount: result.attack_paths.length,
    monthlyCost: result.finops.total_monthly_cost_usd,
  };
}

async function runExport(kind) {
  if (!state.result) {
    toast("Load a scenario before exporting", "error");
    return;
  }
  try {
    const filename = kind === "svg" ? exportSvg(graph, exportMeta()) : await exportPng(graph, exportMeta());
    toast(`Exported ${filename}`);
  } catch (error) {
    toast(`Export failed: ${error.message}`, "error");
  }
}

/* ---------- Custom analysis modal ---------- */

function setFormError(message) {
  const el = $("analyze-error");
  el.textContent = message;
  el.hidden = !message;
}

function openAnalyzeModal() {
  setFormError("");
  $("analyze-modal").showModal();
  $("analyze-payload").focus();
}

function closeAnalyzeModal() {
  $("analyze-modal").close();
}

async function submitAnalyze(event) {
  event.preventDefault();
  const payload = $("analyze-payload").value;
  const scenarioName = $("analyze-name").value.trim() || "custom-plan";
  if (!payload.trim()) {
    setFormError("Paste a Terraform plan JSON or Kubernetes YAML payload first.");
    return;
  }
  const submit = $("btn-analyze-submit");
  submit.disabled = true;
  setFormError("");
  try {
    const result = await analyzePayload({ format: $("analyze-format").value, payload, scenarioName });
    state.custom = result;
    applyResult(result, null);
    closeAnalyzeModal();
    toast(`Analyzed ${result.nodes.length} resources`);
  } catch (error) {
    setFormError(error.message);
  } finally {
    submit.disabled = false;
  }
}

function wireModal() {
  $("btn-analyze").addEventListener("click", openAnalyzeModal);
  $("btn-analyze-close").addEventListener("click", closeAnalyzeModal);
  $("btn-analyze-cancel").addEventListener("click", closeAnalyzeModal);
  $("analyze-form").addEventListener("submit", submitAnalyze);
}

/* ---------- Bootstrap ---------- */

async function loadCatalog() {
  try {
    state.scenarios = await fetchScenarios();
  } catch (error) {
    mount($("scenario-switcher"), h("span", { class: "switcher-skeleton", text: "Scenarios unavailable" }));
    toast(`Failed to load scenarios: ${error.message}`, "error");
    return;
  }
  renderSwitcher();
  if (state.scenarios.length > 0) {
    await loadScenario(state.scenarios[0].id);
  }
}

function init() {
  wireToolbar();
  wireModal();
  $("btn-export-svg").addEventListener("click", () => runExport("svg"));
  $("btn-export-png").addEventListener("click", () => runExport("png"));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !$("analyze-modal").open) {
      clearSelection();
    }
  });
  loadHealth();
  loadCatalog();
}

init();
