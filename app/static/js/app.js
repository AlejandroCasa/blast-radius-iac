/**
 * BlastRadius-IaC cockpit bootstrap: wires API, graph, inspector, exports,
 * the PR Before/After blast-diff comparator, the What-If simulator, and the
 * cross-layer identity pivot view.
 */

import {
  analyzePayload,
  createSnapshot,
  diffPayloads,
  diffSnapshots,
  exportBrief,
  fetchDiffSample,
  fetchHealth,
  fetchHybridSample,
  fetchScenario,
  fetchScenarios,
  fetchSnapshots,
  simulateNode,
} from "./api.js";
import { crossLayerChains, pivotHighlight } from "./cross_layer.js";
import {
  STATUS_LABEL,
  buildMergedDiffGraph,
  findDiffPath,
  formatSignedUsd,
  overviewPaths,
  renderDiffBanner,
  renderDiffPanel,
  syncDiffPanel,
} from "./diff.js";
import { formatUsd, h, mount, severityForScore } from "./dom.js";
import { briefSvgMarkup, downloadBrief, exportPng, exportSvg } from "./export.js";
import { BlastGraph } from "./graph.js";
import { Inspector } from "./inspector.js";
import { WhatIfPanel } from "./whatif.js";

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const SCORE_TONE = { critical: "coral", high: "amber", medium: "cyan", low: "teal" };
const DIFF_EMPTY_TEXT =
  "Use Compare PR to diff a Before / After revision and inspect introduced, resolved, and persisting attack paths.";
const MODAL_IDS = ["analyze-modal", "diff-modal"];

const state = {
  scenarios: [],
  scenarioId: null,
  custom: null,
  /** Request that produced `custom`, re-played by the What-If simulator. */
  customSource: null,
  /** Un-simulated analysis currently loaded (What-If baseline). */
  baseline: null,
  /** Latest WhatIfResponse, or null when no remediation is toggled on. */
  whatif: null,
  result: null,
  activePathId: null,
  overlay: true,
  selectedNodeId: null,
  selectedImpact: null,
  /**
   * PR diff mode: { response, merged, activeKey, source, previous: {result, scenarioId} | null }.
   * `source` re-plays the diff for the PR brief: `{ baseSnapshotId, headSnapshotId }` or `{ base, head }`.
   */
  diff: null,
  /** Cross-layer identity pivot chains of `result` (empty in PR diff mode). */
  chains: [],
  /** "Identity Pivots" toolbar overlay: spotlight every chain at once. */
  pivotMode: false,
  /** Chain focused from the Cross-Layer panel, or null. */
  activeChainId: null,
};

const diffForm = { mode: "inline", snapshots: [] };

const $ = (id) => document.getElementById(id);

const graph = new BlastGraph($("graph-canvas"), {
  onNodeSelect: (nodeId) => selectNode(nodeId),
  onBackgroundClick: () => clearSelection(),
});

const inspector = new Inspector({
  onPathSelect: (pathId) => selectPath(pathId),
  onChainSelect: (chainId) => selectChain(chainId),
  onPivotSelect: (nodeId) => focusPivot(nodeId),
  onNotify: (message, tone) => toast(message, tone),
});

const whatIf = new WhatIfPanel({
  root: $("whatif-panel"),
  onSimulated: (response) => applySimulation(response),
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
  const inSingleMode = !state.diff;
  const pills = state.scenarios.map((scenario) =>
    scenarioPill({
      key: scenario.id,
      name: scenario.name,
      meta: `SCORE ${scenario.blast_radius_score} / ${scenario.attack_path_count} PATHS / ${formatUsd(scenario.monthly_cost_usd)}`,
      pressed: inSingleMode && state.scenarioId === scenario.id,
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
        pressed: inSingleMode && state.scenarioId === null,
        onClick: () => applyResult(custom, null),
      }),
    );
  }
  mount($("scenario-switcher"), pills);
}

/* ---------- KPI strip ---------- */

/** Render KPIs for `result`; `whatif` (a WhatIfResponse) annotates simulated deltas. */
function renderKpis(result, whatif = null) {
  const score = result.blast_radius_score;
  const band = severityForScore(score);
  $("kpi-strip").dataset.whatif = whatif ? "on" : "off";
  $("kpi-score").dataset.tone = SCORE_TONE[band];
  $("kpi-score-value").textContent = String(score);
  $("kpi-score-fill").style.width = `${score}%`;
  $("kpi-score-meter").setAttribute("aria-valuenow", String(score));
  $("kpi-score-detail").textContent = whatif
    ? `WHAT-IF ${whatif.baseline_score} -> ${whatif.simulated_score} / ${result.findings_count} findings remain`
    : `${band.toUpperCase()} / ${result.findings_count} findings across ${result.nodes.length} resources`;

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
  $("kpi-savings-detail").textContent = whatif
    ? `What-If already saves ${formatUsd(whatif.monthly_savings_usd)} / mo`
    : `${share.toFixed(1)}% of run-rate recoverable`;
}

/* ---------- Highlight state ---------- */

function activePath() {
  return state.result?.attack_paths.find((p) => p.id === state.activePathId) ?? null;
}

function highlightState() {
  const impact = state.selectedImpact;
  if (state.selectedNodeId && impact) {
    return {
      blast: {
        origin: impact.origin_node_id,
        affected: impact.affected_node_ids,
        critical: impact.critical_assets_reached,
      },
    };
  }
  const chain = activeChain();
  if (chain) {
    return { pivotChain: pivotHighlight([chain]) };
  }
  if (state.pivotMode && state.chains.length) {
    return { pivotChain: pivotHighlight(state.chains) };
  }
  if (!state.overlay) {
    return { path: null };
  }
  if (state.diff && !state.activePathId) {
    const focused = findDiffPath(state.diff.merged, state.diff.activeKey);
    return focused ? { diffPath: focused } : { diffPaths: overviewPaths(state.diff.merged) };
  }
  return { path: activePath() };
}

function refreshHighlight() {
  graph.highlight(highlightState());
  $("btn-toggle-paths").setAttribute("aria-pressed", String(state.overlay));
  $("btn-toggle-pivots").setAttribute("aria-pressed", String(state.pivotMode));
}

/* ---------- Cross-layer identity pivots ---------- */

function activeChain() {
  return state.chains.find((chain) => chain.id === state.activeChainId) ?? null;
}

function pivotCount(chains) {
  return new Set(chains.flatMap((chain) => chain.pivots)).size;
}

/** Toolbar toggle: neutral and disabled when the graph has no cross-layer pivots. */
function syncPivotToolbar() {
  const button = $("btn-toggle-pivots");
  const available = state.chains.length > 0;
  button.disabled = !available;
  button.title = available
    ? `Spotlight ${state.chains.length} cross-layer identity chain(s) and ${pivotCount(state.chains)} pivot node(s)`
    : "No cross-layer identity pivots in this graph";
  for (const item of document.querySelectorAll(".legend-pivot")) {
    item.hidden = !available;
  }
}

/** Re-derive chains from `state.result`, keeping the focused chain if it survives. */
function syncPivots() {
  const previous = activeChain();
  state.chains = state.diff ? [] : crossLayerChains(state.result);
  const chainKey = previous?.nodes.join("|");
  state.activeChainId = state.chains.find((chain) => chain.nodes.join("|") === chainKey)?.id ?? null;
  if (state.chains.length === 0) {
    state.pivotMode = false;
  }
  syncPivotToolbar();
  inspector.setChains(state.chains, state.activeChainId);
}

function selectChain(chainId) {
  const chain = state.chains.find((item) => item.id === chainId);
  if (!chain) {
    return;
  }
  state.activeChainId = chainId;
  state.selectedNodeId = null;
  state.selectedImpact = null;
  if (chain.pathId) {
    state.activePathId = chain.pathId;
    inspector.setActivePath(chain.pathId);
  }
  inspector.setActiveChain(chainId);
  inspector.clearNode();
  refreshHighlight();
}

function clearChain() {
  state.activeChainId = null;
  inspector.setActiveChain(null);
  refreshHighlight();
}

/** Pivot chip: open that identity pivot in Node Impact and pan the graph to it. */
function focusPivot(nodeId) {
  graph.focusNode(nodeId);
  selectNode(nodeId);
}

function togglePivots() {
  if (state.chains.length === 0) {
    toast("No cross-layer identity pivots in this graph", "error");
    return;
  }
  state.pivotMode = !state.pivotMode;
  state.activeChainId = null;
  state.selectedNodeId = null;
  state.selectedImpact = null;
  inspector.setActiveChain(null);
  inspector.clearNode();
  refreshHighlight();
}

function defaultPathId(result) {
  const ranked = result.attack_paths
    .map((path, index) => ({ path, index }))
    .sort((a, b) => SEVERITY_RANK[a.path.severity] - SEVERITY_RANK[b.path.severity] || a.index - b.index);
  return ranked[0]?.path.id ?? null;
}

function renderStage(result, title, format) {
  $("graph-empty").hidden = result.nodes.length > 0;
  $("stage-format").textContent = format;
  $("stage-title").textContent = title;
  graph.render(result);
  inspector.setResult(result);
}

function stageFormat(result) {
  return `${result.source_format.replace("_", " ").toUpperCase()} / ${result.nodes.length} RESOURCES / ${result.edges.length} RELATIONS`;
}

/** Where the What-If simulator can re-play the current baseline from, if anywhere. */
function whatIfSource(result, scenarioId) {
  if (scenarioId) {
    return { scenarioId };
  }
  return result === state.custom ? state.customSource : null;
}

function applyResult(result, scenarioId) {
  leaveDiffMode();
  state.baseline = result;
  state.whatif = null;
  state.result = result;
  state.scenarioId = scenarioId;
  state.selectedNodeId = null;
  state.selectedImpact = null;
  state.activePathId = defaultPathId(result);
  state.pivotMode = false;
  state.activeChainId = null;

  const scenario = state.scenarios.find((item) => item.id === scenarioId);
  const title = scenario ? `${scenario.name}: ${scenario.tagline}` : `Custom analysis: ${result.scenario_name}`;
  renderStage(result, title, stageFormat(result));
  syncPivots();
  inspector.setActivePath(state.activePathId);
  inspector.selectTab("paths");
  renderKpis(result);
  renderSwitcher();
  refreshHighlight();
  whatIf.load(whatIfSource(result, scenarioId), result);
}

/** Keep the focused attack path if the same hop chain survives the simulation. */
function carryActivePath(previous, result) {
  const chain = previous?.attack_paths.find((p) => p.id === state.activePathId)?.nodes.join("|");
  const match = result.attack_paths.find((p) => p.nodes.join("|") === chain);
  return match ? match.id : defaultPathId(result);
}

/** Apply a WhatIfResponse (or `null` to restore the baseline) to every view. */
function applySimulation(response) {
  if (state.diff || !state.baseline) {
    return;
  }
  const result = response ? response.simulated : state.baseline;
  state.activePathId = carryActivePath(state.result, result);
  state.whatif = response;
  state.result = result;
  state.selectedNodeId = null;
  state.selectedImpact = null;
  $("graph-empty").hidden = result.nodes.length > 0;
  $("stage-format").textContent = response
    ? `${stageFormat(result)} / WHAT-IF ${response.active_toggles.length} FIX(ES)`
    : stageFormat(result);
  graph.render(result, { preserveView: true });
  inspector.setResult(result);
  syncPivots();
  inspector.setActivePath(state.activePathId);
  renderKpis(result, response);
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
  state.pivotMode = false;
  state.activeChainId = null;
  inspector.setActiveChain(null);
  if (state.diff) {
    state.diff.activeKey = null;
    syncDiffPanel($("diff-detail"), null);
  }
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
    if (state.activeChainId) {
      clearChain();
    }
    return;
  }
  state.selectedNodeId = null;
  state.selectedImpact = null;
  inspector.clearNode();
  refreshHighlight();
}

/* ---------- PR diff mode ---------- */

function setDiffChrome(active) {
  $("diff-banner").hidden = !active;
  $("cockpit").classList.toggle("is-diff", active);
  for (const item of document.querySelectorAll(".legend-diff")) {
    item.hidden = !active;
  }
}

/** Reset diff-only UI; called whenever a single scenario/result is applied. */
function leaveDiffMode() {
  state.diff = null;
  setDiffChrome(false);
  mount($("diff-detail"), h("p", { class: "empty-state", text: DIFF_EMPTY_TEXT }));
}

function renderDiffDetail() {
  const { merged, response, activeKey } = state.diff;
  renderDiffPanel($("diff-detail"), merged, response, {
    activeKey,
    onSelect: (key) => selectDiffPath(key),
    onOverview: () => selectDiffPath(null),
  });
}

function selectDiffPath(key) {
  if (!state.diff) {
    return;
  }
  state.diff.activeKey = key;
  state.activePathId = null;
  state.selectedNodeId = null;
  state.selectedImpact = null;
  state.overlay = true;
  inspector.setActivePath(null);
  inspector.clearNode();
  syncDiffPanel($("diff-detail"), key);
  refreshHighlight();
}

function enterDiffMode(response, source = null) {
  const baseline = state.baseline ?? state.result;
  const previous = state.diff?.previous ?? (baseline ? { result: baseline, scenarioId: state.scenarioId } : null);
  whatIf.disable();
  state.whatif = null;
  const merged = buildMergedDiffGraph(response);
  state.diff = { response, merged, activeKey: null, source, previous };
  state.result = merged;
  state.scenarioId = null;
  state.selectedNodeId = null;
  state.selectedImpact = null;
  state.activePathId = null;
  state.overlay = true;
  state.pivotMode = false;
  state.activeChainId = null;

  const { base, head, diff } = response;
  renderStage(
    merged,
    `PR Diff: ${base.scenario_name} -> ${head.scenario_name}`,
    `PR DIFF / ${STATUS_LABEL[diff.status]} / ${merged.nodes.length} RESOURCES (UNION) / ${merged.edges.length} RELATIONS`,
  );
  syncPivots();
  inspector.setActivePath(null);
  renderKpis(head);
  renderDiffBanner($("diff-banner-body"), response);
  setDiffChrome(true);
  renderDiffDetail();
  inspector.selectTab("diff");
  renderSwitcher();
  refreshHighlight();
}

async function exitDiffMode() {
  const previous = state.diff?.previous;
  if (previous) {
    applyResult(previous.result, previous.scenarioId);
  } else if (state.scenarios.length > 0) {
    await loadScenario(state.scenarios[0].id);
  } else {
    leaveDiffMode();
    renderSwitcher();
  }
  toast("Exited PR diff mode");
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
  "toggle-pivots": () => togglePivots(),
  clear: () => clearSelection(),
};

function wireToolbar() {
  for (const button of document.querySelectorAll(".toolbar [data-action]")) {
    button.addEventListener("click", () => TOOL_ACTIONS[button.dataset.action]?.());
  }
}

/* ---------- Exports ---------- */

function exportMeta() {
  if (state.diff) {
    const { base, head, diff } = state.diff.response;
    return {
      title: `PR Diff ${base.scenario_name} vs ${head.scenario_name}`,
      score: head.blast_radius_score,
      format: `pr diff ${diff.status} / ${formatSignedUsd(diff.finops_delta_usd)} delta`,
      pathCount: head.attack_paths.length,
      monthlyCost: head.finops.total_monthly_cost_usd,
    };
  }
  const result = state.result;
  const scenario = state.scenarios.find((item) => item.id === state.scenarioId);
  const name = scenario ? scenario.name : result.scenario_name;
  return {
    title: state.whatif ? `${name} What-If` : name,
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

/** Where the PR brief is re-played from: the active PR diff, scenario, or custom payload. */
function briefSource() {
  if (state.diff) {
    const { source, response } = state.diff;
    if (source) {
      return source;
    }
    const { base_snapshot_id: baseSnapshotId, head_snapshot_id: headSnapshotId } = response;
    return baseSnapshotId && headSnapshotId ? { baseSnapshotId, headSnapshotId } : null;
  }
  return whatIfSource(state.baseline, state.scenarioId);
}

/**
 * 1-click PR Security & FinOps Brief: capture the live standalone SVG, ask the
 * engine for the Markdown brief, and download `blastradius-<slug>-brief.md`.
 * What-If simulations are not re-playable server-side, so the brief then covers
 * the un-simulated baseline and the server renders a matching summary card.
 */
async function runBriefExport() {
  const source = state.result ? briefSource() : null;
  if (!source) {
    toast(state.result ? "This view cannot be exported as a PR brief" : "Load a scenario before exporting", "error");
    return;
  }
  const button = $("btn-export-brief");
  button.disabled = true;
  try {
    const svgMarkup = state.whatif ? null : briefSvgMarkup(graph, exportMeta());
    const filename = downloadBrief(await exportBrief(source, svgMarkup));
    toast(state.whatif ? `Exported ${filename} (un-simulated baseline)` : `Exported ${filename}`);
  } catch (error) {
    toast(`Brief export failed: ${error.message}`, "error");
  } finally {
    button.disabled = false;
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

async function runAnalysis(request, save) {
  if (!save) {
    return { result: await analyzePayload(request), note: "" };
  }
  const snapshot = await createSnapshot(request);
  return { result: snapshot.result, note: ` / snapshot ${snapshot.id.slice(0, 8)} saved` };
}

/** Analyze the modal form; resolves to the applied result, or null on error. */
async function runCustomAnalysis() {
  const payload = $("analyze-payload").value;
  const scenarioName = $("analyze-name").value.trim() || "custom-plan";
  if (!payload.trim()) {
    setFormError("Paste a Terraform plan JSON, HCL, Kubernetes YAML, or hybrid payload first.");
    return null;
  }
  const submit = $("btn-analyze-submit");
  submit.disabled = true;
  setFormError("");
  try {
    const request = { format: $("analyze-format").value, payload, scenarioName };
    const { result, note } = await runAnalysis(request, $("analyze-save-snapshot").checked);
    state.custom = result;
    // The What-If simulator re-plays this exact request (hybrid envelopes included).
    state.customSource = { payload, format: request.format, scenarioName };
    applyResult(result, null);
    closeAnalyzeModal();
    toast(`Analyzed ${result.nodes.length} resources${note}`);
    return result;
  } catch (error) {
    setFormError(error.message);
    return null;
  } finally {
    submit.disabled = false;
  }
}

function submitAnalyze(event) {
  event.preventDefault();
  runCustomAnalysis();
}

/** 1-click hybrid EKS IRSA sample: fill the form, analyze, spotlight every pivot chain. */
async function loadHybridSample() {
  const button = $("btn-hybrid-sample");
  button.disabled = true;
  setFormError("");
  try {
    const sample = await fetchHybridSample();
    $("analyze-format").value = "hybrid";
    $("analyze-name").value = sample.scenario_name;
    $("analyze-payload").value = sample.envelope_payload;
    const result = await runCustomAnalysis();
    if (result && state.chains.length) {
      state.pivotMode = true;
      refreshHighlight();
      toast(`${sample.title}: ${state.chains.length} cross-layer chains / ${pivotCount(state.chains)} identity pivots`);
    }
  } catch (error) {
    setFormError(`Hybrid sample unavailable: ${error.message}`);
  } finally {
    button.disabled = false;
  }
}

function wireModal() {
  $("btn-analyze").addEventListener("click", openAnalyzeModal);
  $("btn-analyze-close").addEventListener("click", closeAnalyzeModal);
  $("btn-analyze-cancel").addEventListener("click", closeAnalyzeModal);
  $("btn-hybrid-sample").addEventListener("click", loadHybridSample);
  $("analyze-form").addEventListener("submit", submitAnalyze);
}

/* ---------- Compare PR modal ---------- */

function setDiffError(message) {
  const el = $("diff-error");
  el.textContent = message;
  el.hidden = !message;
}

function snapshotLabel(snapshot) {
  const stamp = String(snapshot.created_at).slice(0, 16).replace("T", " ");
  return [
    snapshot.scenario_name,
    snapshot.source_format.replace("_", " "),
    `score ${snapshot.blast_radius_score}`,
    `${snapshot.attack_path_count} paths`,
    formatUsd(snapshot.monthly_cost_usd),
    stamp,
    snapshot.id.slice(0, 8),
  ].join(" / ");
}

function fillSnapshotSelect(select, selectedId) {
  mount(
    select,
    diffForm.snapshots.map((snapshot) =>
      h("option", { value: snapshot.id, selected: snapshot.id === selectedId, text: snapshotLabel(snapshot) }),
    ),
  );
  select.disabled = diffForm.snapshots.length === 0;
}

async function loadSnapshotOptions() {
  const hint = $("diff-snapshot-hint");
  hint.textContent = "Loading saved snapshots.";
  try {
    diffForm.snapshots = await fetchSnapshots();
  } catch (error) {
    diffForm.snapshots = [];
    hint.textContent = `Snapshots unavailable: ${error.message}`;
    return;
  }
  const [newest, previous] = diffForm.snapshots;
  fillSnapshotSelect($("diff-base-snapshot"), (previous ?? newest)?.id);
  fillSnapshotSelect($("diff-head-snapshot"), newest?.id);
  hint.textContent =
    diffForm.snapshots.length >= 2
      ? `${diffForm.snapshots.length} snapshots available. Head defaults to the most recent run.`
      : "Save at least two runs (Analyze Custom IaC > Save as snapshot) to compare snapshots.";
}

function setDiffMode(mode) {
  diffForm.mode = mode === "snapshots" ? "snapshots" : "inline";
  for (const button of document.querySelectorAll("[data-diff-mode]")) {
    button.setAttribute("aria-pressed", String(button.dataset.diffMode === diffForm.mode));
  }
  $("diff-inline-fields").hidden = diffForm.mode !== "inline";
  $("diff-snapshot-fields").hidden = diffForm.mode !== "snapshots";
  setDiffError("");
  if (diffForm.mode === "snapshots") {
    loadSnapshotOptions();
  }
}

function inlineSide(prefix) {
  return {
    format: $(`diff-${prefix}-format`).value,
    name: $(`diff-${prefix}-name`).value.trim() || prefix,
    payload: $(`diff-${prefix}-payload`).value,
  };
}

/** Validate the form and return `{ run, source }` or `{ error }`. */
function diffRequest() {
  if (diffForm.mode === "snapshots") {
    const baseId = $("diff-base-snapshot").value;
    const headId = $("diff-head-snapshot").value;
    if (!baseId || !headId) {
      return { error: "Select both a base and a head snapshot." };
    }
    if (baseId === headId) {
      return { error: "Pick two different snapshots to compare." };
    }
    return {
      run: () => diffSnapshots(baseId, headId),
      source: { baseSnapshotId: baseId, headSnapshotId: headId },
    };
  }
  const base = inlineSide("base");
  const head = inlineSide("head");
  if (!base.payload.trim() || !head.payload.trim()) {
    return { error: "Paste both a base (before) and a head (after) payload, or use Load Sample PR." };
  }
  return { run: () => diffPayloads({ base, head }), source: { base, head } };
}

function diffToast(response) {
  const { diff } = response;
  return `PR diff ${STATUS_LABEL[diff.status]}: ${diff.resolved_attack_paths.length} closed / ${diff.new_attack_paths.length} new / ${formatSignedUsd(diff.finops_delta_usd)} per month`;
}

async function runDiff() {
  const request = diffRequest();
  if (request.error) {
    setDiffError(request.error);
    return;
  }
  const submit = $("btn-diff-submit");
  submit.disabled = true;
  setDiffError("");
  try {
    const response = await request.run();
    enterDiffMode(response, request.source);
    closeDiffModal();
    toast(diffToast(response), response.diff.status === "regressed" ? "error" : "ok");
  } catch (error) {
    setDiffError(error.message);
  } finally {
    submit.disabled = false;
  }
}

async function loadSamplePr() {
  const button = $("btn-diff-sample");
  button.disabled = true;
  setDiffError("");
  try {
    const sample = await fetchDiffSample();
    setDiffMode("inline");
    for (const side of ["base", "head"]) {
      $(`diff-${side}-format`).value = sample[`${side}_format`];
      $(`diff-${side}-name`).value = sample[`${side}_name`];
      $(`diff-${side}-payload`).value = sample[`${side}_payload`];
    }
    await runDiff();
  } catch (error) {
    setDiffError(`Sample PR unavailable: ${error.message}`);
  } finally {
    button.disabled = false;
  }
}

function openDiffModal() {
  setDiffError("");
  $("diff-modal").showModal();
  if (diffForm.mode === "snapshots") {
    loadSnapshotOptions();
  }
  $(diffForm.mode === "snapshots" ? "diff-base-snapshot" : "diff-base-payload").focus();
}

function closeDiffModal() {
  $("diff-modal").close();
}

function submitDiff(event) {
  event.preventDefault();
  runDiff();
}

function wireDiffModal() {
  $("btn-compare").addEventListener("click", openDiffModal);
  $("btn-diff-close").addEventListener("click", closeDiffModal);
  $("btn-diff-cancel").addEventListener("click", closeDiffModal);
  $("btn-diff-sample").addEventListener("click", loadSamplePr);
  $("btn-exit-diff").addEventListener("click", exitDiffMode);
  $("diff-form").addEventListener("submit", submitDiff);
  for (const button of document.querySelectorAll("[data-diff-mode]")) {
    button.addEventListener("click", () => setDiffMode(button.dataset.diffMode));
  }
}

/* ---------- Keyboard ---------- */

function anyModalOpen() {
  return MODAL_IDS.some((id) => $(id).open);
}

function onKeydown(event) {
  if (event.key !== "Escape" || anyModalOpen()) {
    return;
  }
  if (state.selectedNodeId || state.activeChainId) {
    clearSelection();
  } else if (state.diff?.activeKey) {
    selectDiffPath(null);
  }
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
  wireDiffModal();
  $("btn-export-svg").addEventListener("click", () => runExport("svg"));
  $("btn-export-png").addEventListener("click", () => runExport("png"));
  $("btn-export-brief").addEventListener("click", runBriefExport);
  document.addEventListener("keydown", onKeydown);
  loadHealth();
  loadCatalog();
}

init();
