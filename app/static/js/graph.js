/**
 * Interactive blast-radius SVG graph.
 *
 * Deterministic layered DAG layout: nodes are grouped into four security bands
 * (Ingress -> Compute -> IAM/RBAC -> Data/Secrets/Network). Inside a band,
 * intra-band dependencies (e.g. LB -> listener -> target group) are spread into
 * sub-columns by longest-path rank so cards never overlap. Row order inside each
 * column is refined by barycenter sweeps with id tie-breaks, so the same input
 * always produces the same picture.
 */

import { bridgeKind, isIdentityPivot, isPivotBridge, layerLabel, layerOf } from "./cross_layer.js";
import { s, truncate } from "./dom.js";

export const CARD_W = 228;
export const CARD_H = 56;
const COL_GAP = 96;
const BAND_GAP = 36;
const ROW_GAP = 22;
const PAD_X = 48;
const PAD_TOP = 64;
const PAD_BOTTOM = 40;
const MAX_SUB_RANK = 3;
const SWEEPS = 4;
const ZOOM_STEP = 1.25;

export const BANDS = [
  { label: "INGRESS / PUBLIC", categories: ["ingress"] },
  { label: "COMPUTE / WORKLOAD", categories: ["compute", "k8s_workload"] },
  { label: "IAM / RBAC", categories: ["iam", "k8s_rbac"] },
  { label: "DATA / SECRETS / NETWORK", categories: ["storage", "database", "secret", "network"] },
];

const BAND_OF = new Map(BANDS.flatMap((band, index) => band.categories.map((c) => [c, index])));

function bandOf(node) {
  return BAND_OF.get(node.category) ?? BANDS.length - 1;
}

function byId(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Longest-path rank of each node restricted to edges inside its own band. */
function subRanks(nodes, edges, band) {
  const rank = new Map(nodes.map((n) => [n.id, 0]));
  const intra = edges.filter(
    (e) => rank.has(e.source) && rank.has(e.target) && band.get(e.source) === band.get(e.target),
  );
  for (let pass = 0; pass <= nodes.length; pass += 1) {
    let changed = false;
    for (const edge of intra) {
      const next = rank.get(edge.source) + 1;
      if (next <= MAX_SUB_RANK && rank.get(edge.target) < next) {
        rank.set(edge.target, next);
        changed = true;
      }
    }
    if (!changed) {
      break;
    }
  }
  return rank;
}

/** Group node ids into ordered (band, sub-rank) columns. */
function buildColumns(nodes, edges) {
  const band = new Map(nodes.map((n) => [n.id, bandOf(n)]));
  const rank = subRanks(nodes, edges, band);
  const columns = [];
  BANDS.forEach((_meta, bandIndex) => {
    const members = nodes.filter((n) => band.get(n.id) === bandIndex);
    for (let r = 0; r <= MAX_SUB_RANK; r += 1) {
      const ids = members.filter((n) => rank.get(n.id) === r).map((n) => n.id);
      if (ids.length > 0) {
        columns.push({ band: bandIndex, ids: ids.sort(byId) });
      }
    }
  });
  return columns;
}

function centeredRows(columns) {
  const rowOf = new Map();
  for (const column of columns) {
    const offset = (column.ids.length - 1) / 2;
    column.ids.forEach((id, index) => rowOf.set(id, index - offset));
  }
  return rowOf;
}

function sweep(columns, neighbors, colOf, forward) {
  const order = [...columns.keys()];
  if (!forward) {
    order.reverse();
  }
  for (const c of order.slice(1)) {
    const rowOf = centeredRows(columns);
    const keyed = columns[c].ids.map((id) => {
      const refs = (neighbors.get(id) ?? []).filter((n) =>
        forward ? colOf.get(n) < c : colOf.get(n) > c,
      );
      const key = refs.length
        ? refs.reduce((sum, n) => sum + rowOf.get(n), 0) / refs.length
        : rowOf.get(id);
      return { id, key };
    });
    keyed.sort((a, b) => a.key - b.key || byId(a.id, b.id));
    columns[c].ids = keyed.map((k) => k.id);
  }
}

/** Reduce edge crossings with alternating barycenter sweeps. */
function orderColumns(columns, edges) {
  const colOf = new Map();
  columns.forEach((column, index) => column.ids.forEach((id) => colOf.set(id, index)));
  const neighbors = new Map();
  const link = (a, b) => neighbors.set(a, [...(neighbors.get(a) ?? []), b]);
  for (const edge of edges) {
    if (colOf.has(edge.source) && colOf.has(edge.target)) {
      link(edge.source, edge.target);
      link(edge.target, edge.source);
    }
  }
  for (let i = 0; i < SWEEPS; i += 1) {
    sweep(columns, neighbors, colOf, i % 2 === 0);
  }
}

/** Pure layout: node positions, band headers, and canvas size. */
export function computeLayout(nodes, edges) {
  const columns = buildColumns(nodes, edges);
  orderColumns(columns, edges);

  const maxRows = Math.max(1, ...columns.map((c) => c.ids.length));
  const rowPitch = CARD_H + ROW_GAP;
  const colX = [];
  let cursor = PAD_X;
  columns.forEach((column, index) => {
    if (index > 0) {
      cursor += COL_GAP + (column.band !== columns[index - 1].band ? BAND_GAP : 0);
    }
    colX.push(cursor);
    cursor += CARD_W;
  });

  const positions = new Map();
  columns.forEach((column, index) => {
    const top = PAD_TOP + ((maxRows - column.ids.length) * rowPitch) / 2;
    column.ids.forEach((id, row) => {
      positions.set(id, { x: colX[index], y: top + row * rowPitch, column: index });
    });
  });

  const bands = BANDS.flatMap((meta, bandIndex) => {
    const cols = columns.flatMap((c, i) => (c.band === bandIndex ? [i] : []));
    if (cols.length === 0) {
      return [];
    }
    const x = colX[cols[0]];
    return [{ label: meta.label, x, width: colX[cols[cols.length - 1]] + CARD_W - x }];
  });

  return {
    positions,
    bands,
    width: cursor + PAD_X,
    height: PAD_TOP + maxRows * rowPitch - ROW_GAP + PAD_BOTTOM,
  };
}

/** Cubic Bezier between two cards plus the curve midpoint for the label. */
export function edgeGeometry(a, b) {
  const y1 = a.y + CARD_H / 2;
  const y2 = b.y + CARD_H / 2;
  let x1;
  let x2;
  let c1;
  let c2;
  if (b.x > a.x + 1) {
    x1 = a.x + CARD_W;
    x2 = b.x - 3;
    const dx = (x2 - x1) * 0.5;
    c1 = x1 + dx;
    c2 = x2 - dx;
  } else if (b.x < a.x - 1) {
    x1 = a.x;
    x2 = b.x + CARD_W + 3;
    const dx = (x1 - x2) * 0.5;
    c1 = x1 - dx;
    c2 = x2 + dx;
  } else {
    x1 = a.x + CARD_W;
    x2 = b.x + CARD_W + 3;
    const bulge = 44 + Math.abs(y2 - y1) * 0.18;
    c1 = x1 + bulge;
    c2 = x2 + bulge;
  }
  const mx = (x1 + 3 * c1 + 3 * c2 + x2) / 8;
  const my = (y1 + 3 * y1 + 3 * y2 + y2) / 8;
  return { d: `M${x1},${y1} C${c1},${y1} ${c2},${y2} ${x2},${y2}`, mx, my };
}

/** Strip the resource type prefix from Terraform addresses for compact cards. */
export function displayLabel(node) {
  const marker = `${node.resource_type}.`;
  const index = node.label.indexOf(marker);
  if (index < 0) {
    return node.label;
  }
  const prefix = node.label.slice(0, index).replace(/\.$/, "");
  const name = node.label.slice(index + marker.length);
  return prefix ? `${prefix}.${name}` : name;
}

function arrowMarker(id, color) {
  return s(
    "marker",
    {
      id,
      viewBox: "0 0 10 10",
      refX: 9,
      refY: 5,
      markerWidth: 8,
      markerHeight: 8,
      markerUnits: "userSpaceOnUse",
      orient: "auto-start-reverse",
    },
    s("path", { d: "M0,1 L10,5 L0,9 z", fill: color }),
  );
}

function buildDefs() {
  return s(
    "defs",
    {},
    arrowMarker("br-arrow", "rgba(152,162,179,0.6)"),
    arrowMarker("br-arrow-attack", "#ff3366"),
    arrowMarker("br-arrow-blast", "#e5a93c"),
    arrowMarker("br-arrow-resolved", "#22c55e"),
    arrowMarker("br-arrow-introduced", "#ff3366"),
    arrowMarker("br-arrow-pivot", "#22d3ee"),
    s(
      "pattern",
      { id: "br-dot-grid", width: 22, height: 22, patternUnits: "userSpaceOnUse" },
      s("circle", { cx: 1, cy: 1, r: 1, class: "grid-dot" }),
    ),
  );
}

/** Structural diff class for merged PR graphs: diff-added / diff-removed / diff-changed. */
export function diffStateClass(item) {
  return DIFF_STATES.has(item.diffState) ? `diff-${item.diffState}` : "";
}

const DIFF_STATES = new Set(["added", "removed", "changed"]);
const DIFF_PATH_CLASSES = ["diff-resolved", "diff-introduced", "diff-persisting"];
const PIVOT_CLASSES = ["pivot-chain", "pivot-node", "pivot-bridge"];

function nodeTag(node) {
  if (node.diffState === "added" || node.diffState === "removed") {
    return node.diffState.toUpperCase();
  }
  return node.exposure === "public" ? "PUBLIC" : node.category.replace("k8s_", "k8s ").toUpperCase();
}

/** Nodes remediated by the What-If simulator carry `metadata.whatif_applied`. */
function whatIfClass(node) {
  return node.metadata?.whatif_applied ? "whatif-fixed" : "";
}

const PIVOT_BADGE_W = 82;

/**
 * Identity pivot decoration: an outer amber hairline ring (the cyan inner ring
 * is the halo, styled by `.node.is-pivot`) plus a `PIVOT | K8S / AWS` badge
 * straddling the top edge of the card.
 */
function pivotDecor(node) {
  if (!isIdentityPivot(node)) {
    return [];
  }
  return [
    s("rect", { class: "node-pivot-ring", x: -10, y: -10, width: CARD_W + 20, height: CARD_H + 20, rx: 14 }),
    s(
      "g",
      { class: "node-pivot-badge", transform: `translate(${CARD_W - PIVOT_BADGE_W - 10},-8)` },
      s("rect", { class: "node-pivot-badge-bg", width: PIVOT_BADGE_W, height: 15, rx: 3 }),
      s("text", { class: "node-pivot-text", x: 7, y: 10.5, text: "PIVOT" }),
      s("text", {
        class: `node-pivot-layer is-${layerOf(node)}`,
        x: PIVOT_BADGE_W - 7,
        y: 10.5,
        text: layerLabel(node),
      }),
    ),
  ];
}

function nodeClass(node) {
  return ["node", diffStateClass(node), whatIfClass(node), isIdentityPivot(node) ? "is-pivot" : ""]
    .filter(Boolean)
    .join(" ");
}

function buildNode(node, pos) {
  const isPublic = node.exposure === "public";
  const tag = nodeTag(node);
  const [ring, badge] = pivotDecor(node);
  const pivotNote = isIdentityPivot(node) ? `, identity pivot (${layerLabel(node)})` : "";
  return s(
    "g",
    {
      class: nodeClass(node),
      transform: `translate(${pos.x},${pos.y})`,
      tabindex: 0,
      role: "button",
      "aria-label": `${node.label}, ${node.resource_type}, risk ${node.risk_score}${pivotNote}`,
      dataset: { id: node.id, exposure: node.exposure, severity: node.severity, layer: layerOf(node) },
    },
    s("title", { text: `${node.label}\n${node.resource_type} | risk ${node.risk_score}${pivotNote}` }),
    ring,
    s("rect", { class: "node-halo", x: -6, y: -6, width: CARD_W + 12, height: CARD_H + 12, rx: 11 }),
    s("rect", { class: "node-card", width: CARD_W, height: CARD_H, rx: 7 }),
    s("rect", { class: "node-accent", x: 0, y: 9, width: 3, height: CARD_H - 18, rx: 1.5 }),
    s("text", { class: "node-label", x: 15, y: 24, text: truncate(displayLabel(node), 24) }),
    s("text", { class: "node-type", x: 15, y: 41, text: truncate(node.resource_type, 28) }),
    s("text", { class: "node-score", x: CARD_W - 12, y: 24, text: node.risk_score }),
    s("text", {
      class: isPublic || node.diffState === "added" || node.diffState === "removed" ? "node-tag" : "node-tag is-muted",
      x: CARD_W - 12,
      y: 41,
      text: truncate(tag, 12),
    }),
    badge,
  );
}

/** Cross-layer identity bridge edges (`assumes` from K8s into cloud IAM). */
function buildEdge(edge, positions, nodeIndex) {
  const geometry = edgeGeometry(positions.get(edge.source), positions.get(edge.target));
  const bridge = isPivotBridge(edge, nodeIndex);
  return s(
    "g",
    {
      class: ["edge", diffStateClass(edge), bridge ? "is-pivot-bridge" : ""].filter(Boolean).join(" "),
      dataset: {
        id: `${edge.source}->${edge.target}`,
        source: edge.source,
        target: edge.target,
        attack: String(edge.is_attack_vector),
      },
    },
    s("title", { text: `${edge.label} (${edge.relation})${bridge ? " | cross-layer identity pivot" : ""}` }),
    s("path", { class: "edge-line", d: geometry.d }),
    s("text", {
      class: "edge-label",
      x: geometry.mx,
      y: geometry.my,
      text: bridge ? `assumes / ${bridgeKind(edge)}` : edge.relation.replace(/_/g, " "),
    }),
  );
}

function buildBands(layout) {
  return layout.bands.map((band) =>
    s(
      "g",
      { class: "band" },
      s("text", { class: "band-label", x: band.x, y: 30, text: band.label }),
      s("line", {
        class: "band-rule",
        x1: band.x,
        x2: band.x + band.width,
        y1: 40,
        y2: 40,
      }),
    ),
  );
}

/** Interactive graph controller bound to a container element. */
export class BlastGraph {
  constructor(container, { onNodeSelect = () => {}, onBackgroundClick = () => {} } = {}) {
    this.container = container;
    this.onNodeSelect = onNodeSelect;
    this.onBackgroundClick = onBackgroundClick;
    this.svg = null;
    this.layout = null;
    this.view = null;
    this.nodeEls = new Map();
    this.edgeEls = [];
  }

  /**
   * Render a full AnalysisResult, replacing any previous graph.
   * `preserveView` keeps the current pan / zoom (used by What-If re-renders).
   */
  render(result, { preserveView = false } = {}) {
    const previousView = preserveView ? this.view : null;
    const nodes = [...result.nodes].sort((a, b) => byId(a.id, b.id));
    const ids = new Set(nodes.map((n) => n.id));
    const edges = result.edges.filter((e) => ids.has(e.source) && ids.has(e.target));
    this.layout = computeLayout(nodes, edges);
    const { positions, width, height } = this.layout;

    const nodeIndex = new Map(nodes.map((n) => [n.id, n]));
    const edgeLayer = s("g", { class: "edges" }, edges.map((e) => buildEdge(e, positions, nodeIndex)));
    const nodeLayer = s("g", { class: "nodes" }, nodes.map((n) => buildNode(n, positions.get(n.id))));
    const svg = s(
      "svg",
      {
        class: "graph-svg",
        xmlns: "http://www.w3.org/2000/svg",
        role: "img",
        "aria-label": `Blast-radius graph for ${result.scenario_name}`,
        preserveAspectRatio: "xMidYMid meet",
      },
      buildDefs(),
      s("rect", {
        class: "grid-backdrop",
        x: -4000,
        y: -4000,
        width: width + 8000,
        height: height + 8000,
        fill: "url(#br-dot-grid)",
      }),
      s("g", { class: "bands" }, buildBands(this.layout)),
      edgeLayer,
      nodeLayer,
    );

    this.svg = svg;
    this.nodeEls = new Map([...nodeLayer.children].map((el) => [el.dataset.id, el]));
    this.edgeEls = [...edgeLayer.children];
    this.container.querySelector("svg.graph-svg")?.remove();
    this.container.append(svg);
    this.bindInteractions();
    if (previousView) {
      this.setView(previousView);
    } else {
      this.resetView();
    }
  }

  /** Content bounds in SVG user units (used by exports). */
  contentBox() {
    return this.layout ? { x: 0, y: 0, w: this.layout.width, h: this.layout.height } : null;
  }

  /**
   * Apply a highlight state.
   *
   * `diffPath` focuses one PR-diff hop chain in its kind color; `diffPaths`
   * is the PR Diff overview (every listed path lit at once, plus all added,
   * removed, and changed resources kept fully visible).
   *
   * @param {{path?: {nodes: string[], edges: string[]}|null,
   *          blast?: {origin: string, affected: string[], critical: string[]}|null,
   *          diffPath?: {nodes: string[], edges: string[], kind: "resolved"|"introduced"|"persisting"}|null,
   *          diffPaths?: Array<{nodes: string[], edges: string[], kind: string}>|null,
   *          pivotChain?: PivotChain|PivotChain[]|null}} state
   *
   * `pivotChain` (`{nodes, edges, pivots, bridges}`, or an array of them for
   * the "Identity Pivots" overview) spotlights cross-layer chains: every hop
   * gets `pivot-chain`, the exact identity pivot nodes `pivot-node`, and the
   * K8s -> cloud IAM handoff edges `pivot-bridge`.
   */
  highlight({ path = null, blast = null, diffPath = null, diffPaths = null, pivotChain = null } = {}) {
    if (!this.svg) {
      return;
    }
    const nodeClasses = ["is-lit", "on-path", "blast-origin", "blast-hit", "blast-critical", ...DIFF_PATH_CLASSES, ...PIVOT_CLASSES];
    const edgeClasses = ["is-lit", "on-path", "blast-edge", ...DIFF_PATH_CLASSES, ...PIVOT_CLASSES];
    this.nodeEls.forEach((el) => el.classList.remove(...nodeClasses));
    this.edgeEls.forEach((el) => el.classList.remove(...edgeClasses));
    const diffSet = diffPath ? [diffPath] : diffPaths ?? [];
    const pivotSet = [pivotChain ?? []].flat();
    this.svg.classList.toggle("is-focused", Boolean(blast || path || diffSet.length || pivotSet.length));
    if (blast) {
      this.applyBlast(blast);
    } else if (pivotSet.length) {
      pivotSet.forEach((chain) => this.applyPivotChain(chain));
    } else if (path) {
      this.applyPath(path);
    } else if (diffSet.length) {
      diffSet.forEach((entry) => this.applyDiffPath(entry));
      if (!diffPath) {
        this.lightStructuralChanges();
      }
    }
  }

  applyPivotChain({ nodes = [], edges = [], pivots = [], bridges = [] }) {
    const pivotIds = new Set(pivots);
    const edgeIds = new Set(edges);
    const bridgeIds = new Set(bridges);
    for (const id of nodes) {
      const el = this.nodeEls.get(id);
      el?.classList.add("is-lit", "pivot-chain");
      if (pivotIds.has(id)) {
        el?.classList.add("pivot-node");
      }
    }
    for (const el of this.edgeEls) {
      const id = el.dataset.id;
      if (edgeIds.has(id)) {
        el.classList.add("is-lit", "pivot-chain");
      }
      if (bridgeIds.has(id) || (edgeIds.has(id) && el.classList.contains("is-pivot-bridge"))) {
        el.classList.add("is-lit", "pivot-bridge");
      }
    }
  }

  /** Pan (keeping the zoom level) so a node sits in the middle of the view. */
  focusNode(nodeId) {
    const pos = this.layout?.positions.get(nodeId);
    if (!pos || !this.view) {
      return;
    }
    const cx = pos.x + CARD_W / 2;
    const cy = pos.y + CARD_H / 2;
    this.setView({ ...this.view, x: cx - this.view.w / 2, y: cy - this.view.h / 2 });
  }

  applyDiffPath({ nodes, edges, kind }) {
    const kindClass = `diff-${kind}`;
    const edgeIds = new Set(edges);
    for (const id of nodes) {
      this.nodeEls.get(id)?.classList.add("is-lit", kindClass);
    }
    for (const el of this.edgeEls) {
      if (edgeIds.has(el.dataset.id)) {
        el.classList.add("is-lit", kindClass);
      }
    }
  }

  lightStructuralChanges() {
    const states = [...DIFF_STATES].map((state) => `diff-${state}`);
    for (const el of [...this.nodeEls.values(), ...this.edgeEls]) {
      if (states.some((cls) => el.classList.contains(cls))) {
        el.classList.add("is-lit");
      }
    }
  }

  applyPath(path) {
    const edgeIds = new Set(path.edges);
    for (const id of path.nodes) {
      this.nodeEls.get(id)?.classList.add("is-lit", "on-path");
    }
    for (const el of this.edgeEls) {
      if (edgeIds.has(el.dataset.id)) {
        el.classList.add("is-lit", "on-path");
      }
    }
  }

  applyBlast(blast) {
    const affected = new Set(blast.affected);
    const critical = new Set(blast.critical);
    const reach = new Set([blast.origin, ...affected]);
    this.nodeEls.get(blast.origin)?.classList.add("is-lit", "blast-origin");
    for (const id of affected) {
      const el = this.nodeEls.get(id);
      el?.classList.add("is-lit", "blast-hit");
      if (critical.has(id)) {
        el?.classList.add("blast-critical");
      }
    }
    for (const el of this.edgeEls) {
      const { source, target } = el.dataset;
      if (reach.has(source) && affected.has(target)) {
        el.classList.add("is-lit", "blast-edge");
      }
    }
  }

  /* ---------- View (pan / zoom) ---------- */

  setView(view) {
    this.view = view;
    this.svg?.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
  }

  resetView() {
    const box = this.contentBox();
    if (box) {
      this.setView({ ...box });
    }
  }

  zoomBy(factor, anchor = null) {
    const box = this.contentBox();
    if (!box || !this.view) {
      return;
    }
    const w = Math.min(box.w * 4, Math.max(box.w / 6, this.view.w / factor));
    const k = this.view.w / w;
    const h = this.view.h / k;
    const ax = anchor ? anchor.x : this.view.x + this.view.w / 2;
    const ay = anchor ? anchor.y : this.view.y + this.view.h / 2;
    this.setView({ x: ax - (ax - this.view.x) / k, y: ay - (ay - this.view.y) / k, w, h });
  }

  zoomIn() {
    this.zoomBy(ZOOM_STEP);
  }

  zoomOut() {
    this.zoomBy(1 / ZOOM_STEP);
  }

  /** SVG user units per CSS pixel under `meet` scaling. */
  unitsPerPixel() {
    const rect = this.svg.getBoundingClientRect();
    if (!rect.width || !rect.height) {
      return 1;
    }
    return Math.max(this.view.w / rect.width, this.view.h / rect.height);
  }

  toSvgPoint(clientX, clientY) {
    const matrix = this.svg.getScreenCTM();
    if (!matrix) {
      return null;
    }
    const point = new DOMPoint(clientX, clientY).matrixTransform(matrix.inverse());
    return { x: point.x, y: point.y };
  }

  bindInteractions() {
    const svg = this.svg;
    svg.addEventListener("click", (event) => {
      const node = event.target.closest?.(".node");
      if (node) {
        this.onNodeSelect(node.dataset.id);
      }
    });
    svg.addEventListener("keydown", (event) => {
      const node = event.target.closest?.(".node");
      if (node && (event.key === "Enter" || event.key === " ")) {
        event.preventDefault();
        this.onNodeSelect(node.dataset.id);
      }
    });
    svg.addEventListener(
      "wheel",
      (event) => {
        event.preventDefault();
        const anchor = this.toSvgPoint(event.clientX, event.clientY);
        this.zoomBy(event.deltaY < 0 ? 1.12 : 1 / 1.12, anchor);
      },
      { passive: false },
    );
    this.bindPan(svg);
  }

  bindPan(svg) {
    let drag = null;
    svg.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || event.target.closest?.(".node")) {
        return;
      }
      drag = { x: event.clientX, y: event.clientY, view: { ...this.view }, moved: false, id: event.pointerId };
    });
    svg.addEventListener("pointermove", (event) => {
      if (!drag || event.pointerId !== drag.id) {
        return;
      }
      const dx = event.clientX - drag.x;
      const dy = event.clientY - drag.y;
      if (!drag.moved && Math.hypot(dx, dy) < 4) {
        return;
      }
      if (!drag.moved) {
        drag.moved = true;
        svg.setPointerCapture(event.pointerId);
        this.container.classList.add("is-panning");
      }
      const upp = this.unitsPerPixel();
      this.setView({ ...drag.view, x: drag.view.x - dx * upp, y: drag.view.y - dy * upp });
    });
    const finish = (event) => {
      if (!drag || event.pointerId !== drag.id) {
        return;
      }
      if (!drag.moved && event.type === "pointerup") {
        this.onBackgroundClick();
      }
      this.container.classList.remove("is-panning");
      drag = null;
    };
    svg.addEventListener("pointerup", finish);
    svg.addEventListener("pointercancel", finish);
  }
}
