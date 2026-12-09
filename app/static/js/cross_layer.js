/**
 * Cross-layer identity pivot model and inspector views.
 *
 * A hybrid analysis links Kubernetes workload identity to cloud IAM with
 * `assumes` edges (ServiceAccount -> aws_iam_role / google_service_account /
 * azurerm_user_assigned_identity); both endpoints carry
 * `metadata.identity_pivot === true`. This module derives the unified
 * Ingress -> Pod -> ServiceAccount [PIVOT] -> IAM [PIVOT] -> data chains from
 * an AnalysisResult and renders them in the Attack Paths and Node Impact tabs.
 *
 * Pure helpers (no DOM) are exported for graph.js; render helpers only use the
 * XSS-safe `h()` builder.
 */

import { h, mount, truncate } from "./dom.js";

/** Node metadata keys that describe the workload identity federation. */
export const FEDERATION_KEYS = [
  "irsa_role_arn",
  "irsa_role_name",
  "irsa_subjects",
  "gcp_service_account",
  "gcp_email",
  "gcp_account_id",
  "gcp_project",
  "azure_client_id",
];

const CLOUD_PREFIXES = [
  ["aws_", "AWS"],
  ["google_", "GCP"],
  ["azurerm_", "AZURE"],
];

const DATA_CATEGORIES = new Set(["storage", "database", "secret"]);

/** Whether the hybrid linker tagged this node as a workload identity pivot. */
export function isIdentityPivot(node) {
  return node?.metadata?.identity_pivot === true;
}

/** Coarse layer of a node: `"k8s"` for Kubernetes objects, `"cloud"` otherwise. */
export function layerOf(node) {
  return node?.provider === "kubernetes" ? "k8s" : "cloud";
}

/** Short provider / layer cue rendered on pivot badges: K8S, AWS, GCP, AZURE, CLOUD. */
export function layerLabel(node) {
  if (layerOf(node) === "k8s") {
    return "K8S";
  }
  const type = node?.resource_type ?? "";
  const match = CLOUD_PREFIXES.find(([prefix]) => type.startsWith(prefix));
  return match ? match[1] : "CLOUD";
}

/** An `assumes` edge whose endpoints live in different layers (K8s -> cloud IAM). */
export function isPivotBridge(edge, nodeIndex) {
  if (edge.relation !== "assumes") {
    return false;
  }
  const source = nodeIndex.get(edge.source);
  const target = nodeIndex.get(edge.target);
  return Boolean(source && target) && layerOf(source) !== layerOf(target);
}

/** Federation mechanism of a bridge edge, derived from the hybrid linker label. */
export function bridgeKind(edge) {
  const label = edge?.label ?? "";
  if (label.startsWith("IRSA")) {
    return "IRSA";
  }
  if (label.includes("GCP")) {
    return "GKE WI";
  }
  return label.includes("Azure") ? "AZURE WI" : "FEDERATION";
}

function edgeKey(edge) {
  return `${edge.source}->${edge.target}`;
}

function buildChain(base, nodeIndex, bridgeByKey) {
  const bridges = base.edges.filter((key) => bridgeByKey.has(key));
  return {
    ...base,
    bridges,
    kinds: [...new Set(bridges.map((key) => bridgeKind(bridgeByKey.get(key))))],
    pivots: base.nodes.filter((nodeId) => isIdentityPivot(nodeIndex.get(nodeId))),
  };
}

function uncoveredBridgeChain(edge, nodeIndex, bridgeByKey) {
  const key = edgeKey(edge);
  const label = (id) => nodeIndex.get(id)?.label ?? id;
  return buildChain(
    {
      id: `bridge:${key}`,
      title: `${label(edge.source)} -> ${label(edge.target)}`,
      severity: "medium",
      pathId: null,
      nodes: [edge.source, edge.target],
      edges: [key],
    },
    nodeIndex,
    bridgeByKey,
  );
}

/**
 * Every cross-layer identity chain in an AnalysisResult.
 *
 * Attack paths that cross at least one identity bridge become full chains;
 * bridges not covered by any attack path (e.g. no public entrypoint) still
 * surface as two-hop `ServiceAccount -> identity` chains.
 */
export function crossLayerChains(result) {
  if (!result) {
    return [];
  }
  const nodeIndex = new Map(result.nodes.map((node) => [node.id, node]));
  const bridgeByKey = new Map(
    result.edges.filter((edge) => isPivotBridge(edge, nodeIndex)).map((edge) => [edgeKey(edge), edge]),
  );
  const chains = result.attack_paths
    .filter((path) => path.edges.some((key) => bridgeByKey.has(key)))
    .map((path) =>
      buildChain(
        { id: path.id, title: path.title, severity: path.severity, pathId: path.id, nodes: path.nodes, edges: path.edges },
        nodeIndex,
        bridgeByKey,
      ),
    );
  const covered = new Set(chains.flatMap((chain) => chain.bridges));
  for (const [key, edge] of bridgeByKey) {
    if (!covered.has(key)) {
      chains.push(uncoveredBridgeChain(edge, nodeIndex, bridgeByKey));
    }
  }
  return chains;
}

/** Graph highlight payload (`BlastGraph.highlight({ pivotChain })`) for chains. */
export function pivotHighlight(chains) {
  return chains.map(({ nodes, edges, pivots, bridges }) => ({ nodes, edges, pivots, bridges }));
}

/**
 * Split a chain into its K8s hops, identity pivot bridge, and cloud target hops.
 * The bridge spans from the first to the last pivot node of the chain.
 */
export function segmentChain(chain) {
  const pivotSet = new Set(chain.pivots);
  const first = chain.nodes.findIndex((id) => pivotSet.has(id));
  if (first < 0) {
    return { k8s: chain.nodes, bridge: [], cloud: [] };
  }
  let last = first;
  chain.nodes.forEach((id, index) => {
    if (pivotSet.has(id)) {
      last = index;
    }
  });
  return {
    k8s: chain.nodes.slice(0, first),
    bridge: chain.nodes.slice(first, last + 1),
    cloud: chain.nodes.slice(last + 1),
  };
}

/** `[key, value]` federation details recorded on the given pivot nodes. */
export function federationDetails(nodeIds, nodeIndex) {
  return nodeIds.flatMap((id) => {
    const metadata = nodeIndex.get(id)?.metadata ?? {};
    return FEDERATION_KEYS.filter((key) => metadata[key] !== undefined && metadata[key] !== "").map((key) => [
      key,
      String(metadata[key]),
    ]);
  });
}

function federationList(details) {
  if (details.length === 0) {
    return null;
  }
  return h(
    "dl",
    { class: "kv-list xl-federation" },
    details.flatMap(([key, value]) => [h("dt", { text: key }), h("dd", { text: value })]),
  );
}

function layerTag(node) {
  return h("span", { class: `xl-layer-tag is-${layerOf(node)}`, text: layerLabel(node) });
}

/* ---------- Inspector: Cross-Layer Identity Pivot Chains ---------- */

function labelOf(nodeIndex, id, max = 30) {
  return truncate(nodeIndex.get(id)?.label ?? id, max);
}

function layerHops(ids, nodeIndex, tone) {
  return ids.map((id) => h("li", { class: `xl-hop is-${tone}`, title: id, text: labelOf(nodeIndex, id) }));
}

function pivotChip(id, node, nodeIndex, onPivotSelect) {
  return h(
    "button",
    {
      type: "button",
      class: "xl-pivot-chip",
      title: `Inspect identity pivot ${id}`,
      dataset: { nodeId: id },
      onclick: (event) => {
        event.stopPropagation();
        onPivotSelect(id);
      },
    },
    h("span", { class: "xl-pivot-tag", text: "PIVOT" }),
    layerTag(node),
    h("span", { class: "xl-pivot-label", text: labelOf(nodeIndex, id, 26) }),
  );
}

function bridgeHops(ids, nodeIndex, onPivotSelect) {
  return ids.map((id) => {
    const node = nodeIndex.get(id);
    return isIdentityPivot(node)
      ? h("li", { class: "xl-hop is-pivot" }, pivotChip(id, node, nodeIndex, onPivotSelect))
      : h("li", { class: "xl-hop is-bridge", title: id, text: labelOf(nodeIndex, id) });
  });
}

function segmentBlock(title, tone, items) {
  if (items.length === 0) {
    return null;
  }
  return h(
    "div",
    { class: `xl-segment is-${tone}` },
    h("span", { class: "xl-segment-title", text: title }),
    h("ol", { class: "xl-hops", "aria-label": title }, items),
  );
}

function chainCard(chain, nodeIndex, { activeChainId, onChainSelect, onPivotSelect }) {
  const segments = segmentChain(chain);
  const active = chain.id === activeChainId;
  return h(
    "li",
    {},
    h(
      "article",
      {
        class: "xl-card",
        dataset: { chainId: chain.id },
        "aria-current": String(active),
        onclick: () => onChainSelect(chain.id),
      },
      h(
        "button",
        {
          type: "button",
          class: "xl-card-select",
          "aria-pressed": String(active),
          title: `Spotlight ${chain.title}`,
          onclick: (event) => {
            event.stopPropagation();
            onChainSelect(chain.id);
          },
        },
        h("span", { class: `sev-pill sev-${chain.severity}`, text: chain.severity }),
        h("span", { class: "path-title", text: chain.title }),
        h("span", { class: "xl-kind", text: chain.kinds.join(" / ") || "FEDERATION" }),
      ),
      segmentBlock("K8S LAYER", "k8s", layerHops(segments.k8s, nodeIndex, "k8s")),
      segmentBlock("IDENTITY PIVOT BRIDGE", "bridge", bridgeHops(segments.bridge, nodeIndex, onPivotSelect)),
      segmentBlock("CLOUD TARGETS", "cloud", layerHops(segments.cloud, nodeIndex, "cloud")),
      federationList(federationDetails(chain.pivots, nodeIndex)),
    ),
  );
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "S"}`;
}

/**
 * Render the Cross-Layer Identity Pivot Chains section (hidden when empty).
 *
 * @param {{root: HTMLElement, list: HTMLElement, count: HTMLElement}} els
 * @param {object|null} result AnalysisResult the chains were derived from
 * @param {Array} chains output of `crossLayerChains(result)`
 * @param {{activeChainId?: string|null, onChainSelect: Function, onPivotSelect: Function}} handlers
 */
export function renderCrossLayerPanel(els, result, chains, handlers) {
  els.root.hidden = chains.length === 0;
  if (chains.length === 0) {
    mount(els.list);
    els.count.textContent = "";
    return;
  }
  const nodeIndex = new Map(result.nodes.map((node) => [node.id, node]));
  const pivotCount = new Set(chains.flatMap((chain) => chain.pivots)).size;
  els.count.textContent = `${plural(chains.length, "CHAIN")} / ${plural(pivotCount, "PIVOT")}`;
  mount(
    els.list,
    chains.map((chain) => chainCard(chain, nodeIndex, handlers)),
  );
}

/** Reflect the active chain on already-rendered cards without re-rendering. */
export function syncCrossLayerPanel(list, activeChainId) {
  for (const card of list.querySelectorAll(".xl-card")) {
    const active = card.dataset.chainId === activeChainId;
    card.setAttribute("aria-current", String(active));
    card.querySelector(".xl-card-select")?.setAttribute("aria-pressed", String(active));
  }
}

/* ---------- Inspector: Node Impact callout ---------- */

function neighborIds(result, nodeId, direction) {
  const [self, other] = direction === "in" ? ["target", "source"] : ["source", "target"];
  return result.edges.filter((edge) => edge[self] === nodeId).map((edge) => edge[other]);
}

function calloutChips(ids, nodeIndex, tone) {
  if (ids.length === 0) {
    return h("p", { class: "node-sub", text: "None" });
  }
  return h(
    "ul",
    { class: "chip-list" },
    ids.map((id) =>
      h(
        "li",
        { class: `chip ${tone}`.trim(), title: id },
        layerTag(nodeIndex.get(id)),
        h("span", { text: truncate(nodeIndex.get(id)?.label ?? id, 36) }),
      ),
    ),
  );
}

function calloutRow(title, body) {
  return h("div", { class: "pivot-callout-row" }, h("span", { class: "pivot-callout-label", text: title }), body);
}

const CALLOUT_COPY = {
  k8s: "This ServiceAccount token is exchanged for cloud IAM credentials: compromising the workload crosses from the cluster into the cloud control plane.",
  cloud: "This cloud identity trusts a Kubernetes ServiceAccount: any pod running as that account inherits these cloud permissions.",
};

function cloudTargets(ids, nodeIndex) {
  return ids.filter((id) => {
    const target = nodeIndex.get(id);
    return Boolean(target) && layerOf(target) === "cloud" && DATA_CATEGORIES.has(target.category);
  });
}

/**
 * IDENTITY PIVOT banner for `showNode()`: the federation bridge this node sits
 * on, its upstream callers, and the downstream cloud data targets it unlocks.
 * Returns `null` for nodes that are not identity pivots.
 */
export function pivotCallout(node, result, impact) {
  if (!isIdentityPivot(node) || !result) {
    return null;
  }
  const nodeIndex = new Map(result.nodes.map((item) => [item.id, item]));
  const bridges = result.edges.filter(
    (edge) => (edge.source === node.id || edge.target === node.id) && isPivotBridge(edge, nodeIndex),
  );
  const partners = bridges.map((edge) => (edge.source === node.id ? edge.target : edge.source));
  const partnerSet = new Set(partners);
  const upstream = neighborIds(result, node.id, "in").filter((id) => !partnerSet.has(id));
  const reach = impact?.affected_node_ids ?? neighborIds(result, node.id, "out");
  return h(
    "section",
    { class: "pivot-callout", "aria-label": "Identity pivot" },
    h(
      "header",
      { class: "pivot-callout-head" },
      h("span", { class: "xl-pivot-tag", text: "IDENTITY PIVOT" }),
      layerTag(node),
      h("span", { class: "pivot-callout-kind", text: [...new Set(bridges.map(bridgeKind))].join(" / ") || "FEDERATION" }),
    ),
    h("p", { class: "pivot-callout-copy", text: CALLOUT_COPY[layerOf(node)] }),
    calloutRow("Federation bridge", calloutChips(partners, nodeIndex, "is-pivot")),
    calloutRow("Upstream callers", calloutChips(upstream, nodeIndex, "")),
    calloutRow("Downstream cloud targets", calloutChips(cloudTargets(reach, nodeIndex), nodeIndex, "is-critical")),
    federationList(federationDetails([node.id, ...partners], nodeIndex)),
  );
}
