/**
 * Right-hand inspector drawer: Attack Paths (+ cross-layer identity pivot
 * chains and remediation preview), Node Impact (+ IDENTITY PIVOT callout),
 * FinOps, and PR Diff tabs (the PR Diff panel body is rendered by diff.js and
 * shows an empty state until a PR comparison is run).
 */

import { pivotCallout, renderCrossLayerPanel, syncCrossLayerPanel } from "./cross_layer.js";
import { formatUsd, h, mount, truncate } from "./dom.js";

const TABS = ["paths", "node", "finops", "diff"];

const REMEDIATION_FIELDS = {
  terraform: { field: "remediation_terraform", label: "Terraform HCL" },
  rego: { field: "remediation_opa_rego", label: "OPA / Rego" },
  k8s: { field: "remediation_k8s", label: "Kubernetes YAML" },
};

/** Wire a WAI-ARIA tablist (click + arrow-key roving focus). */
function wireTablist(tabs, onSelect) {
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => onSelect(index));
    tab.addEventListener("keydown", (event) => {
      const delta = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
      if (delta) {
        event.preventDefault();
        const next = (index + delta + tabs.length) % tabs.length;
        onSelect(next);
        tabs[next].focus();
      }
    });
  });
}

function markSelected(tabs, selectedIndex) {
  tabs.forEach((tab, index) => {
    const selected = index === selectedIndex;
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
  });
}

function sevPill(severity) {
  return h("span", { class: `sev-pill sev-${severity}`, text: severity });
}

function metric(label, value, tone = "") {
  return h(
    "div",
    { class: "metric" },
    h("span", { class: "metric-label", text: label }),
    h("span", { class: `metric-value ${tone}`.trim(), text: value }),
  );
}

function chips(ids, nodeIndex, tone) {
  if (ids.length === 0) {
    return h("p", { class: "node-sub", text: "None" });
  }
  return h(
    "ul",
    { class: "chip-list" },
    ids.map((id) =>
      h("li", { class: `chip ${tone}`, title: id, text: truncate(nodeIndex.get(id)?.label ?? id, 40) }),
    ),
  );
}

export class Inspector {
  constructor({
    onPathSelect = () => {},
    onChainSelect = () => {},
    onPivotSelect = () => {},
    onNotify = () => {},
  } = {}) {
    this.onPathSelect = onPathSelect;
    this.onChainSelect = onChainSelect;
    this.onPivotSelect = onPivotSelect;
    this.onNotify = onNotify;
    this.result = null;
    this.nodeIndex = new Map();
    this.activePathId = null;
    this.format = "terraform";
    this.crossLayer = {
      root: document.getElementById("cross-layer-panel"),
      list: document.getElementById("cross-layer-list"),
      count: document.getElementById("cross-layer-count"),
    };

    this.tabs = TABS.map((name) => document.getElementById(`tab-${name}`));
    this.panels = TABS.map((name) => document.getElementById(`panel-${name}`));
    this.pathList = document.getElementById("path-list");
    this.code = document.getElementById("remediation-code");
    this.nodeDetail = document.getElementById("node-detail");
    this.finopsDetail = document.getElementById("finops-detail");
    this.subtabs = [...document.querySelectorAll("[data-remediation]")];

    wireTablist(this.tabs, (index) => this.selectTab(TABS[index]));
    wireTablist(this.subtabs, (index) => this.selectFormat(this.subtabs[index].dataset.remediation));
    document.getElementById("btn-copy-patch").addEventListener("click", () => this.copyPatch());
  }

  selectTab(name) {
    const index = Math.max(0, TABS.indexOf(name));
    markSelected(this.tabs, index);
    this.panels.forEach((panel, i) => {
      panel.hidden = i !== index;
    });
  }

  /** Load a new AnalysisResult into every tab. */
  setResult(result) {
    this.result = result;
    this.nodeIndex = new Map(result.nodes.map((node) => [node.id, node]));
    this.activePathId = null;
    this.renderPaths();
    this.renderFinops();
    this.clearNode();
  }

  setActivePath(pathId) {
    this.activePathId = pathId;
    for (const card of this.pathList.querySelectorAll(".path-card")) {
      card.setAttribute("aria-pressed", String(card.dataset.pathId === pathId));
    }
    this.renderRemediation();
  }

  activePath() {
    return this.result?.attack_paths.find((p) => p.id === this.activePathId) ?? null;
  }

  /* ---------- Cross-layer identity pivot chains ---------- */

  /** Render the chains derived from the current result (empty list hides the section). */
  setChains(chains, activeChainId = null) {
    renderCrossLayerPanel(this.crossLayer, this.result, chains, {
      activeChainId,
      onChainSelect: (chainId) => this.onChainSelect(chainId),
      onPivotSelect: (nodeId) => this.onPivotSelect(nodeId),
    });
  }

  setActiveChain(chainId) {
    syncCrossLayerPanel(this.crossLayer.list, chainId);
  }

  /* ---------- Attack paths ---------- */

  renderPaths() {
    const paths = this.result.attack_paths;
    if (paths.length === 0) {
      mount(this.pathList, h("li", {}, h("p", { class: "empty-state", text: "No exploitable attack paths detected." })));
      this.renderRemediation();
      return;
    }
    mount(
      this.pathList,
      paths.map((path) =>
        h(
          "li",
          {},
          h(
            "button",
            {
              type: "button",
              class: "path-card",
              "aria-pressed": "false",
              dataset: { pathId: path.id },
              onclick: () => this.onPathSelect(path.id),
            },
            h(
              "span",
              { class: "path-head" },
              sevPill(path.severity),
              h("span", { class: "path-title", title: path.title, text: path.title }),
            ),
            h(
              "ol",
              { class: "hop-chain", "aria-label": "Hop chain" },
              path.nodes.map((id) =>
                h("li", { class: "hop", title: id, text: truncate(this.nodeIndex.get(id)?.label ?? id, 34) }),
              ),
            ),
            h("p", { class: "path-summary", text: path.summary }),
          ),
        ),
      ),
    );
  }

  selectFormat(format) {
    this.format = REMEDIATION_FIELDS[format] ? format : "terraform";
    markSelected(
      this.subtabs,
      this.subtabs.findIndex((tab) => tab.dataset.remediation === this.format),
    );
    this.renderRemediation();
  }

  patchText() {
    const path = this.activePath();
    if (!path) {
      return "";
    }
    const { field, label } = REMEDIATION_FIELDS[this.format];
    const text = (path[field] ?? "").trim();
    return text || `# No ${label} patch is required for this attack path.`;
  }

  renderRemediation() {
    const text = this.patchText() || "Select an attack path to preview its remediation patch.";
    mount(this.code, h("code", { text }));
  }

  async copyPatch() {
    const text = this.patchText();
    if (!text) {
      this.onNotify("Select an attack path first", "error");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      this.onNotify(`${REMEDIATION_FIELDS[this.format].label} patch copied`);
    } catch {
      const range = document.createRange();
      range.selectNodeContents(this.code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      this.onNotify("Clipboard unavailable: patch selected, press Ctrl+C", "error");
    }
  }

  /* ---------- Node impact ---------- */

  clearNode() {
    mount(
      this.nodeDetail,
      h("p", {
        class: "empty-state",
        text: "Click a node in the graph to simulate its compromise and inspect the blast radius.",
      }),
    );
  }

  showNode(node, impact) {
    const metadata = Object.entries(node.metadata ?? {}).filter(([, value]) => value !== "");
    const blast = impact ?? {
      blast_radius_score: 0,
      max_depth: 0,
      affected_node_ids: [],
      critical_assets_reached: [],
    };
    mount(
      this.nodeDetail,
      h(
        "header",
        { class: "node-head" },
        h("span", { class: "path-head" }, sevPill(node.severity), h("span", { class: "eyebrow eyebrow-muted", text: "SIMULATED COMPROMISE" })),
        h("h3", { class: "node-title", text: node.label }),
        h("p", { class: "node-sub", text: `${node.resource_type} / ${node.provider} / ${node.category}` }),
      ),
      pivotCallout(node, this.result, impact),
      h(
        "div",
        { class: "metric-grid" },
        metric("Blast Score", `${blast.blast_radius_score} / 100`, blast.blast_radius_score >= 60 ? "is-coral" : "is-amber"),
        metric("Max Depth", String(blast.max_depth)),
        metric("Affected Nodes", String(blast.affected_node_ids.length), "is-amber"),
        metric("Crown Jewels", String(blast.critical_assets_reached.length), "is-coral"),
        metric("Node Risk", `${node.risk_score} / 100`),
        metric("Monthly Cost", formatUsd(node.monthly_cost_usd)),
      ),
      h("h4", { class: "section-title", text: "Critical Assets Reached" }),
      chips(blast.critical_assets_reached, this.nodeIndex, "is-critical"),
      h("h4", { class: "section-title", text: "Downstream Blast Radius" }),
      chips(blast.affected_node_ids, this.nodeIndex, "is-hit"),
      h("h4", { class: "section-title", text: "Resource Metadata" }),
      h(
        "dl",
        { class: "kv-list" },
        [["exposure", node.exposure], ["id", node.id], ...metadata].flatMap(([key, value]) => [
          h("dt", { text: key }),
          h("dd", { text: String(value) }),
        ]),
      ),
    );
  }

  /* ---------- FinOps ---------- */

  renderFinops() {
    const finops = this.result.finops;
    const total = finops.total_monthly_cost_usd;
    const categories = Object.entries(finops.cost_by_category)
      .filter(([, cost]) => cost > 0)
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    const peak = Math.max(1, ...categories.map(([, cost]) => cost));
    mount(
      this.finopsDetail,
      h(
        "section",
        { class: "finops-total" },
        h("h3", { class: "section-title", text: "Estimated Monthly Run-Rate" }),
        h("p", { class: "finops-total-value", text: `${formatUsd(total)} / mo` }),
        h("span", { class: "finops-savings", text: `${formatUsd(finops.potential_savings_usd)} / mo potential savings` }),
      ),
      h("h3", { class: "section-title", text: "Cost by Category" }),
      categories.length
        ? h(
            "ul",
            { class: "bar-list" },
            categories.map(([category, cost]) =>
              h(
                "li",
                { class: "bar-row" },
                h("span", { class: "bar-label", text: category.replace("k8s_", "k8s ") }),
                h(
                  "span",
                  { class: "bar-track" },
                  h("span", { class: "bar-fill", style: `width: ${((cost / peak) * 100).toFixed(1)}%` }),
                ),
                h("span", { class: "bar-value", text: formatUsd(cost) }),
              ),
            ),
          )
        : h("p", { class: "empty-state", text: "No billable resources detected." }),
      h("h3", { class: "section-title", text: "Top Cost Drivers" }),
      finops.top_cost_drivers.length
        ? h(
            "ol",
            { class: "driver-list" },
            finops.top_cost_drivers.map((driver) =>
              h(
                "li",
                { class: "driver" },
                h(
                  "div",
                  { class: "driver-head" },
                  h("span", { class: "driver-label", title: driver.label, text: driver.label }),
                  h("span", { class: "driver-cost", text: `${formatUsd(driver.monthly_cost_usd)} / mo` }),
                ),
                h("span", { class: "driver-type", text: driver.resource_type }),
                h("p", { class: "driver-hint", text: driver.optimization_hint }),
              ),
            ),
          )
        : h("p", { class: "empty-state", text: "No cost drivers." }),
    );
  }
}
