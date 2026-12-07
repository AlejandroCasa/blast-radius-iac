/**
 * PR Before/After comparator helpers.
 *
 * `buildMergedDiffGraph` folds a `DiffResponse` (base, head, structural diff)
 * into one AnalysisResult-shaped union graph whose nodes and edges carry a
 * `diffState` of "added" | "removed" | "changed" | "unchanged", plus the
 * introduced / resolved / persisting attack paths keyed by node sequence.
 * The render helpers build the banner and inspector panel strictly through
 * `h` / `mount` (no HTML parsing).
 */

import { formatUsd, h, mount, truncate } from "./dom.js";

export const DIFF_KINDS = {
  introduced: { title: "Newly Introduced Attack Paths", empty: "No new attack paths in this change." },
  resolved: { title: "Resolved / Closed Attack Paths", empty: "No attack paths were closed." },
  persisting: { title: "Persisting Attack Paths", empty: "No attack paths persist across both revisions." },
};

export const STATUS_LABEL = { improved: "IMPROVED", regressed: "REGRESSED", unchanged: "UNCHANGED" };

const EPSILON = 0.005;

/** Canonical attack-path identity (mirrors app/engine/diff.py `path_key`). */
export function pathKey(path) {
  return JSON.stringify(path.nodes);
}

/** Canonical edge identity (mirrors app/engine/diff.py `edge_key`). */
export function edgeKey(edge) {
  return JSON.stringify([edge.source, edge.target, edge.relation]);
}

function diffPath(path, kind) {
  return { key: `${kind}:${pathKey(path)}`, kind, nodes: path.nodes, edges: path.edges, path };
}

function nodeState(id, added, changed) {
  if (added.has(id)) {
    return "added";
  }
  return changed.has(id) ? "changed" : "unchanged";
}

/**
 * Merge base and head into one renderable union graph.
 * @returns AnalysisResult-like object with `nodes[].diffState`,
 *          `edges[].diffState`, and `diff.paths` ({key, kind, nodes, edges, path}).
 */
export function buildMergedDiffGraph(response) {
  const { base, head, diff } = response;
  const addedNodes = new Set(diff.added_nodes.map((node) => node.id));
  const changedNodes = new Set(diff.changed_nodes.map((change) => change.id));
  const addedEdges = new Set(diff.added_edges.map(edgeKey));

  const nodes = [
    ...head.nodes.map((node) => ({ ...node, diffState: nodeState(node.id, addedNodes, changedNodes) })),
    ...diff.removed_nodes.map((node) => ({ ...node, diffState: "removed" })),
  ];
  const edges = [
    ...head.edges.map((edge) => ({ ...edge, diffState: addedEdges.has(edgeKey(edge)) ? "added" : "unchanged" })),
    ...diff.removed_edges.map((edge) => ({ ...edge, diffState: "removed" })),
  ];
  const paths = [
    ...diff.new_attack_paths.map((path) => diffPath(path, "introduced")),
    ...diff.resolved_attack_paths.map((path) => diffPath(path, "resolved")),
    ...diff.persisting_attack_paths.map((path) => diffPath(path, "persisting")),
  ];

  return {
    scenario_name: `${base.scenario_name} -> ${head.scenario_name}`,
    source_format: head.source_format,
    nodes,
    edges,
    attack_paths: head.attack_paths,
    blast_radius_score: head.blast_radius_score,
    blast_impacts: { ...base.blast_impacts, ...head.blast_impacts },
    finops: head.finops,
    findings_count: head.findings_count,
    diff: { paths, status: diff.status, baseName: base.scenario_name, headName: head.scenario_name },
  };
}

/** Paths lit in the PR Diff overview: closed (green) and introduced (red). */
export function overviewPaths(merged) {
  return merged.diff.paths.filter((path) => path.kind !== "persisting");
}

export function findDiffPath(merged, key) {
  return merged?.diff.paths.find((path) => path.key === key) ?? null;
}

/* ---------- Formatting ---------- */

function sign(value) {
  if (value > EPSILON) {
    return "+";
  }
  return value < -EPSILON ? "-" : "";
}

/** `+$58.54` / `-$12.00` / `$0.00` */
export function formatSignedUsd(value) {
  const amount = Number.isFinite(value) ? value : 0;
  return `${sign(amount)}${formatUsd(Math.abs(amount) < EPSILON ? 0 : Math.abs(amount))}`;
}

/** `+12` / `-3` / `0` */
export function formatSignedInt(value) {
  return `${sign(value)}${Math.abs(value)}`;
}

/** Lower is better for risk and cost: negative deltas are favorable. */
export function deltaTone(value, lowerIsBetter = true) {
  if (Math.abs(value) < EPSILON) {
    return "is-flat";
  }
  return value < 0 === lowerIsBetter ? "is-good" : "is-bad";
}

/* ---------- Banner ---------- */

function bannerStat(label, main, delta, tone) {
  return h(
    "div",
    { class: "diff-stat" },
    h("span", { class: "diff-stat-label", text: label }),
    h("span", { class: "diff-stat-main num", text: main }),
    h("span", { class: `diff-stat-delta num ${tone}`, text: delta }),
  );
}

function pathCounts(diff) {
  const resolved = diff.resolved_attack_paths.length;
  const introduced = diff.new_attack_paths.length;
  const persisting = diff.persisting_attack_paths.length;
  return h(
    "div",
    { class: "diff-stat" },
    h("span", { class: "diff-stat-label", text: "Attack Paths" }),
    h(
      "span",
      { class: "diff-stat-main num diff-path-counts" },
      h("span", { class: "is-good", text: `-${resolved} resolved` }),
      h("span", { class: "is-bad", text: `+${introduced} introduced` }),
      h("span", { class: "is-flat", text: `${persisting} persisting` }),
    ),
    h("span", {
      class: "diff-stat-delta num is-flat",
      text: `${resolved + persisting} -> ${introduced + persisting} total`,
    }),
  );
}

/** Fill `#diff-banner-body` with verdict, blast, path, and FinOps deltas. */
export function renderDiffBanner(container, response) {
  const { base, head, diff } = response;
  mount(
    container,
    h(
      "div",
      { class: "diff-verdict-block" },
      h("span", { class: `diff-verdict is-${diff.status}`, text: STATUS_LABEL[diff.status] ?? diff.status }),
      h("span", {
        class: "diff-revisions mono",
        title: `${base.scenario_name} -> ${head.scenario_name}`,
        text: `${truncate(base.scenario_name, 22)} -> ${truncate(head.scenario_name, 26)}`,
      }),
    ),
    bannerStat(
      "Blast Radius",
      `${diff.base_blast_score} -> ${diff.head_blast_score}`,
      formatSignedInt(diff.blast_radius_delta),
      deltaTone(diff.blast_radius_delta),
    ),
    pathCounts(diff),
    bannerStat(
      "Monthly FinOps Delta",
      `${formatUsd(diff.base_monthly_cost_usd)} -> ${formatUsd(diff.head_monthly_cost_usd)}`,
      `${formatSignedUsd(diff.finops_delta_usd)} / mo`,
      deltaTone(diff.finops_delta_usd),
    ),
    bannerStat(
      "Potential Savings",
      `${formatUsd(diff.base_potential_savings_usd)} -> ${formatUsd(diff.head_potential_savings_usd)}`,
      `${formatSignedUsd(diff.potential_savings_delta_usd)} / mo`,
      deltaTone(diff.potential_savings_delta_usd, false),
    ),
  );
}

/* ---------- Inspector panel ---------- */

function sevPill(severity) {
  return h("span", { class: `sev-pill sev-${severity}`, text: severity });
}

function labelOf(nodeIndex, id) {
  return nodeIndex.get(id)?.label ?? id;
}

function diffPathCard(entry, nodeIndex, { activeKey, onSelect }) {
  const { path, kind, key } = entry;
  return h(
    "li",
    {},
    h(
      "button",
      {
        type: "button",
        class: `path-card diff-path-card is-${kind}`,
        "aria-pressed": String(key === activeKey),
        dataset: { diffKey: key },
        onclick: () => onSelect(key),
      },
      h(
        "span",
        { class: "path-head" },
        sevPill(path.severity),
        h("span", { class: `diff-kind is-${kind}`, text: kind }),
        h("span", { class: "path-title", title: path.title, text: path.title }),
      ),
      h(
        "ol",
        { class: "hop-chain", "aria-label": "Hop chain" },
        path.nodes.map((id) => h("li", { class: "hop", title: id, text: truncate(labelOf(nodeIndex, id), 34) })),
      ),
      h("p", { class: "path-summary", text: path.summary }),
    ),
  );
}

function pathSection(kind, entries, nodeIndex, options) {
  const meta = DIFF_KINDS[kind];
  return h(
    "section",
    { class: `diff-section is-${kind}` },
    h(
      "h3",
      { class: "section-title diff-section-title" },
      h("span", { text: meta.title }),
      h("span", { class: "diff-count num", text: String(entries.length) }),
    ),
    entries.length
      ? h("ol", { class: "path-list diff-path-list" }, entries.map((entry) => diffPathCard(entry, nodeIndex, options)))
      : h("p", { class: "empty-state", text: meta.empty }),
  );
}

function changeLines(change) {
  const lines = [];
  if (change.changed_fields.includes("risk_score")) {
    const delta = change.head_risk_score - change.base_risk_score;
    lines.push([`risk ${change.base_risk_score} -> ${change.head_risk_score}`, formatSignedInt(delta), deltaTone(delta)]);
  }
  if (change.changed_fields.includes("exposure")) {
    lines.push([`exposure ${change.base_exposure} -> ${change.head_exposure}`, "", "is-flat"]);
  }
  if (change.changed_fields.includes("monthly_cost_usd")) {
    const delta = change.head_monthly_cost_usd - change.base_monthly_cost_usd;
    lines.push([
      `cost ${formatUsd(change.base_monthly_cost_usd)} -> ${formatUsd(change.head_monthly_cost_usd)}`,
      `${formatSignedUsd(delta)} / mo`,
      deltaTone(delta),
    ]);
  }
  return lines;
}

function deltaRow(marker, tone, label, detail, lines = []) {
  return h(
    "li",
    { class: `node-delta ${tone}` },
    h("span", { class: "node-delta-marker mono", "aria-hidden": "true", text: marker }),
    h(
      "div",
      { class: "node-delta-body" },
      h("span", { class: "node-delta-label", title: label, text: label }),
      h("span", { class: "node-delta-detail mono", text: detail }),
      lines.map(([text, delta, deltaClass]) =>
        h(
          "span",
          { class: "node-delta-line num" },
          h("span", { text }),
          delta ? h("span", { class: deltaClass, text: delta }) : null,
        ),
      ),
    ),
  );
}

function nodeDeltas(diff) {
  const rows = [
    ...diff.added_nodes.map((node) =>
      deltaRow("+", "is-added", node.label, `added / ${node.resource_type} / risk ${node.risk_score}`),
    ),
    ...diff.removed_nodes.map((node) =>
      deltaRow("-", "is-removed", node.label, `removed / ${node.resource_type} / risk ${node.risk_score}`),
    ),
    ...diff.changed_nodes.map((change) =>
      deltaRow("~", "is-changed", change.label, `changed / ${change.changed_fields.join(", ")}`, changeLines(change)),
    ),
  ];
  return h(
    "section",
    { class: "diff-section" },
    h(
      "h3",
      { class: "section-title diff-section-title" },
      h("span", { text: "Node Deltas" }),
      h("span", { class: "diff-count num", text: String(rows.length) }),
    ),
    rows.length
      ? h("ul", { class: "node-delta-list" }, rows)
      : h("p", { class: "empty-state", text: "No resource-level changes." }),
  );
}

function metricCell(label, value, tone) {
  return h(
    "div",
    { class: "metric" },
    h("span", { class: "metric-label", text: label }),
    h("span", { class: `metric-value ${tone}`, text: value }),
  );
}

/**
 * Render the `PR Diff` inspector panel.
 * @param {{activeKey: string|null, onSelect: (key: string) => void, onOverview: () => void}} options
 */
export function renderDiffPanel(container, merged, response, options) {
  const nodeIndex = new Map(merged.nodes.map((node) => [node.id, node]));
  const byKind = (kind) => merged.diff.paths.filter((path) => path.kind === kind);
  const { diff } = response;
  mount(
    container,
    h(
      "header",
      { class: "diff-panel-head" },
      h(
        "div",
        { class: "diff-panel-heading" },
        h("span", { class: `diff-verdict is-${diff.status}`, text: STATUS_LABEL[diff.status] ?? diff.status }),
        h("span", { class: "node-sub", text: `${response.base.scenario_name} -> ${response.head.scenario_name}` }),
      ),
      h(
        "button",
        {
          type: "button",
          class: "btn btn-small",
          id: "btn-diff-overview",
          "aria-pressed": String(!options.activeKey),
          onclick: () => options.onOverview(),
        },
        "Show All Changes",
      ),
    ),
    h(
      "div",
      { class: "metric-grid" },
      metricCell("Blast Delta", formatSignedInt(diff.blast_radius_delta), deltaTone(diff.blast_radius_delta)),
      metricCell("FinOps Delta / mo", formatSignedUsd(diff.finops_delta_usd), deltaTone(diff.finops_delta_usd)),
    ),
    ["introduced", "resolved", "persisting"].map((kind) => pathSection(kind, byKind(kind), nodeIndex, options)),
    nodeDeltas(diff),
  );
}

/** Mark the pressed path card / overview button without re-rendering. */
export function syncDiffPanel(container, activeKey) {
  for (const card of container.querySelectorAll("[data-diff-key]")) {
    card.setAttribute("aria-pressed", String(card.dataset.diffKey === activeKey));
  }
  container.querySelector("#btn-diff-overview")?.setAttribute("aria-pressed", String(!activeKey));
}
