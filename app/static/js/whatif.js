/**
 * What-If Remediation Simulator (Attack Paths panel).
 *
 * Renders remediation switches for the loaded analysis, posts the active set
 * to /api/v1/whatif (debounced, stale responses dropped), and hands each
 * simulated AnalysisResult back to the cockpit so the KPI strip, graph, attack
 * path list, and FinOps panel re-render from the authoritative engine.
 */

import { fetchWhatIfCatalog, runWhatIf } from "./api.js";
import { formatUsd, h, mount } from "./dom.js";

export const WHATIF_DEBOUNCE_MS = 180;

const CATEGORY_BADGES = {
  security: [{ text: "SECURITY", tone: "is-security" }],
  finops: [{ text: "FINOPS", tone: "is-finops" }],
  both: [
    { text: "SECURITY", tone: "is-security" },
    { text: "FINOPS", tone: "is-finops" },
  ],
};

/** `+$12.34` / `-$5.00` with an ASCII sign. */
function signedUsd(value) {
  return `${value < 0 ? "-" : "+"}${formatUsd(Math.abs(value))}`;
}

function signedInt(value) {
  return value > 0 ? `+${value}` : String(value);
}

function estimateText(toggle) {
  const parts = [];
  if (toggle.estimated_score_delta !== 0) {
    parts.push(`Score ${signedInt(toggle.estimated_score_delta)}`);
  }
  if (toggle.estimated_savings_usd !== 0) {
    parts.push(`${signedUsd(toggle.estimated_savings_usd)} / mo`);
  }
  const count = toggle.affected_node_ids.length;
  parts.push(`${count} resource${count === 1 ? "" : "s"}`);
  return parts.join(" / ");
}

function summaryCell(label, value, tone = "") {
  return h(
    "div",
    { class: "whatif-stat" },
    h("span", { class: "whatif-stat-label", text: label }),
    h("span", { class: `whatif-stat-value num ${tone}`.trim(), text: value }),
  );
}

function deltaTone(delta, betterWhenNegative = true) {
  if (delta === 0) {
    return "";
  }
  return (delta < 0) === betterWhenNegative ? "is-good" : "is-bad";
}

export class WhatIfPanel {
  /**
   * @param {object} options
   * @param {HTMLElement} options.root `#whatif-panel` section
   * @param {(response: object | null) => void} options.onSimulated
   *   Receives a WhatIfResponse, or `null` when every toggle is off (baseline).
   * @param {(message: string, tone?: string) => void} options.onNotify
   */
  constructor({ root, onSimulated = () => {}, onNotify = () => {} }) {
    this.root = root;
    this.onSimulated = onSimulated;
    this.onNotify = onNotify;
    this.list = root.querySelector("#whatif-toggles");
    this.summary = root.querySelector("#whatif-summary");
    this.resetButton = root.querySelector("#btn-whatif-reset");
    this.resetButton.addEventListener("click", () => this.reset());

    this.source = null;
    this.baseline = null;
    this.toggles = [];
    this.active = new Set();
    this.response = null;
    this.pending = false;
    /** Bumped on every load / disable so in-flight work for an old analysis is dropped. */
    this.generation = 0;
    /** Bumped on every simulation request so only the latest response is applied. */
    this.sequence = 0;
    this.timer = 0;
    this.controller = null;
  }

  isActive() {
    return this.active.size > 0;
  }

  /** Cancel timers and in-flight requests, and forget the active toggle set. */
  cancel() {
    this.generation += 1;
    this.sequence += 1;
    clearTimeout(this.timer);
    this.controller?.abort();
    this.controller = null;
    this.active.clear();
    this.response = null;
    this.pending = false;
  }

  /** Hide the simulator (PR diff mode, or results without a re-playable source). */
  disable() {
    this.cancel();
    this.source = null;
    this.baseline = null;
    this.toggles = [];
    this.root.hidden = true;
  }

  /**
   * Load the toggles applicable to a baseline analysis.
   * `source` is `{ scenarioId }` or `{ payload, format, scenarioName }`.
   */
  async load(source, baseline) {
    this.disable();
    if (!source || !baseline) {
      return;
    }
    const generation = this.generation;
    this.source = source;
    this.baseline = baseline;
    this.root.hidden = false;
    mount(this.list, h("li", { class: "whatif-loading", text: "Discovering applicable remediations." }));
    this.syncSwitches();
    this.renderSummary();
    try {
      const catalog = source.scenarioId ? await fetchWhatIfCatalog(source.scenarioId) : await runWhatIf(source, []);
      if (generation !== this.generation) {
        return;
      }
      this.toggles = catalog.available_toggles;
    } catch (error) {
      if (generation === this.generation) {
        mount(this.list, h("li", { class: "whatif-loading", text: `What-If unavailable: ${error.message}` }));
      }
      return;
    }
    this.renderToggles();
    this.renderSummary();
  }

  toggle(toggleId) {
    if (this.active.has(toggleId)) {
      this.active.delete(toggleId);
    } else {
      this.active.add(toggleId);
    }
    this.syncSwitches();
    this.schedule();
  }

  /** Switch every remediation off and restore the baseline analysis. */
  reset() {
    if (!this.isActive() && !this.response) {
      return;
    }
    this.active.clear();
    this.syncSwitches();
    this.schedule(0);
  }

  schedule(delay = WHATIF_DEBOUNCE_MS) {
    clearTimeout(this.timer);
    this.pending = true;
    this.renderSummary();
    this.timer = setTimeout(() => this.simulate(), delay);
  }

  /** Ordered (catalog order) list of active toggle ids. */
  activeIds() {
    return this.toggles.map((toggle) => toggle.id).filter((id) => this.active.has(id));
  }

  async simulate() {
    const sequence = ++this.sequence;
    this.controller?.abort();
    this.controller = null;
    if (!this.isActive()) {
      this.finish(null);
      return;
    }
    const controller = new AbortController();
    this.controller = controller;
    try {
      const response = await runWhatIf(this.source, this.activeIds(), { signal: controller.signal });
      if (sequence === this.sequence) {
        this.finish(response);
      }
    } catch (error) {
      if (sequence === this.sequence && !controller.signal.aborted) {
        this.controller = null;
        this.pending = false;
        this.renderSummary();
        this.onNotify(`What-If simulation failed: ${error.message}`, "error");
      }
    }
  }

  finish(response) {
    this.controller = null;
    this.pending = false;
    this.response = response;
    this.syncSwitches();
    this.renderSummary();
    this.onSimulated(response);
  }

  /* ---------- Rendering ---------- */

  renderToggles() {
    if (this.toggles.length === 0) {
      mount(this.list, h("li", { class: "whatif-loading", text: "No simulated remediations apply to this analysis." }));
      return;
    }
    mount(
      this.list,
      this.toggles.map((toggle) =>
        h(
          "li",
          { class: "whatif-item" },
          h(
            "button",
            {
              type: "button",
              role: "switch",
              class: "whatif-switch",
              "aria-checked": "false",
              dataset: { toggleId: toggle.id, category: toggle.category },
              title: toggle.description,
              onclick: () => this.toggle(toggle.id),
            },
            h("span", { class: "switch-track", "aria-hidden": "true" }, h("span", { class: "switch-thumb" })),
            h(
              "span",
              { class: "whatif-body" },
              h(
                "span",
                { class: "whatif-head" },
                h("span", { class: "whatif-label", text: toggle.label }),
                CATEGORY_BADGES[toggle.category].map((badge) =>
                  h("span", { class: `whatif-badge ${badge.tone}`, text: badge.text }),
                ),
              ),
              h("span", { class: "whatif-desc", text: toggle.description }),
              h("span", { class: "whatif-estimate num", text: estimateText(toggle) }),
            ),
          ),
        ),
      ),
    );
    this.syncSwitches();
  }

  syncSwitches() {
    for (const button of this.list.querySelectorAll(".whatif-switch")) {
      button.setAttribute("aria-checked", String(this.active.has(button.dataset.toggleId)));
    }
    this.resetButton.hidden = !this.isActive() && !this.response;
  }

  renderSummary() {
    const base = this.baseline;
    if (!base) {
      mount(this.summary);
      return;
    }
    const response = this.response;
    const baseScore = base.blast_radius_score;
    const basePaths = base.attack_paths.length;
    const score = response ? response.simulated_score : baseScore;
    const paths = response ? response.simulated_attack_path_count : basePaths;
    const savings = response ? response.monthly_savings_usd : 0;
    let note = "Toggle a remediation to re-score the graph live.";
    if (this.pending) {
      note = "Recalculating.";
    } else if (response) {
      note = `${response.active_toggles.length} remediation(s) simulated / ${response.resolved_path_ids.length} attack path(s) closed`;
    }
    mount(
      this.summary,
      h(
        "div",
        { class: "whatif-stats" },
        summaryCell("Score", `${baseScore} -> ${score}`, deltaTone(score - baseScore)),
        summaryCell("Paths", `${basePaths} -> ${paths}`, deltaTone(paths - basePaths)),
        summaryCell("Savings", `${signedUsd(savings)} / mo`, deltaTone(savings, false)),
      ),
      h("p", { class: "whatif-note", text: note }),
    );
    this.summary.dataset.state = this.pending ? "pending" : response ? "simulated" : "baseline";
  }
}
