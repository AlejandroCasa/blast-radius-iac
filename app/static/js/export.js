/**
 * 1-click SVG / PNG export of the live blast-radius graph.
 *
 * The export is a standalone SVG: dark background, embedded design tokens and
 * graph styles, and a scenario title / score watermark, so it renders crisply
 * in any viewer. PNG is rasterized from that SVG through an offscreen canvas.
 */

import { formatUsd, s } from "./dom.js";

const PAD = 36;
const HEADER = 84;
const PNG_SCALE = 2;
const MAX_CANVAS_EDGE = 16000;

/** Collect `:root` tokens, `.graph-svg` rules, and `br-*` keyframes from loaded sheets. */
export function collectGraphCss() {
  const chunks = [];
  for (const sheet of document.styleSheets) {
    let rules;
    try {
      rules = sheet.cssRules;
    } catch {
      continue;
    }
    for (const rule of rules) {
      const isGraphRule =
        rule instanceof CSSStyleRule &&
        (rule.selectorText === ":root" || rule.selectorText.includes(".graph-svg"));
      const isGraphKeyframes = rule instanceof CSSKeyframesRule && rule.name.startsWith("br-");
      if (isGraphRule || isGraphKeyframes) {
        chunks.push(rule.cssText);
      }
    }
  }
  return chunks.join("\n");
}

/** Filesystem-safe slug for download names. */
export function slugify(text) {
  const slug = String(text)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return slug || "scenario";
}

function watermark(box, meta) {
  const left = box.x;
  const right = box.x + box.w;
  const top = box.y;
  return s(
    "g",
    { class: "watermark" },
    s("text", { class: "watermark-brand", x: left, y: top + 24, text: "BLASTRADIUS-IAC / ZERO-TRUST IAC SIMULATOR" }),
    s("text", { class: "watermark-title", x: left, y: top + 50, text: meta.title }),
    s("text", {
      class: "watermark-meta",
      x: left,
      y: top + 70,
      text: `${meta.format.toUpperCase()}  /  ${meta.pathCount} ATTACK PATHS  /  ${formatUsd(meta.monthlyCost)} / MO`,
    }),
    s("text", { class: "watermark-meta", x: right, y: top + 24, "text-anchor": "end", text: "BLAST RADIUS SCORE" }),
    s("text", { class: "watermark-score", x: right, y: top + 52, text: `${meta.score} / 100` }),
    s("line", {
      x1: left,
      x2: right,
      y1: top + HEADER - 4,
      y2: top + HEADER - 4,
      stroke: "rgba(255,255,255,0.08)",
      "stroke-width": 1,
    }),
  );
}

/**
 * Build a standalone SVG element from the live graph.
 * @returns {{svg: SVGSVGElement, width: number, height: number}}
 */
export function buildStandaloneSvg(graph, meta) {
  const box = graph.contentBox();
  if (!graph.svg || !box) {
    throw new Error("Nothing to export yet");
  }
  const x = box.x - PAD;
  const y = box.y - HEADER - PAD / 2;
  const width = Math.ceil(box.w + PAD * 2);
  const height = Math.ceil(box.h + HEADER + PAD * 1.5);

  const clone = graph.svg.cloneNode(true);
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("viewBox", `${x} ${y} ${width} ${height}`);
  clone.setAttribute("width", String(width));
  clone.setAttribute("height", String(height));
  clone.setAttribute("style", `width:${width}px;height:${height}px`);
  for (const el of clone.querySelectorAll("[tabindex]")) {
    el.removeAttribute("tabindex");
  }

  clone.insertBefore(s("style", { text: collectGraphCss() }), clone.firstChild);
  const background = s("rect", { x, y, width, height, fill: "#090B10" });
  clone.insertBefore(background, clone.querySelector(".grid-backdrop"));
  clone.append(watermark({ x: box.x, y: y + PAD / 2, w: box.w }, meta));
  return { svg: clone, width, height };
}

export function serializeSvg(svg) {
  return `<?xml version="1.0" encoding="UTF-8"?>\n${new XMLSerializer().serializeToString(svg)}`;
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Download the live graph as `blastradius-<scenario>.svg`. */
export function exportSvg(graph, meta) {
  const { svg } = buildStandaloneSvg(graph, meta);
  const blob = new Blob([serializeSvg(svg)], { type: "image/svg+xml;charset=utf-8" });
  const filename = `blastradius-${slugify(meta.title)}.svg`;
  triggerDownload(blob, filename);
  return filename;
}

/** Serialized standalone SVG for the PR brief, or null when no graph is rendered. */
export function briefSvgMarkup(graph, meta) {
  try {
    return serializeSvg(buildStandaloneSvg(graph, meta).svg);
  } catch {
    return null;
  }
}

const BRIEF_FILENAME = /^blastradius-[a-z0-9-]+-brief\.md$/;

/** Download a BriefResponse as `blastradius-<slug>-brief.md`. */
export function downloadBrief(brief) {
  const filename = BRIEF_FILENAME.test(brief.filename)
    ? brief.filename
    : `blastradius-${slugify(brief.title)}-brief.md`;
  triggerDownload(new Blob([brief.markdown], { type: "text/markdown;charset=utf-8" }), filename);
  return filename;
}

function loadImage(src) {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("Could not rasterize SVG"));
    image.src = src;
  });
}

/** Download a high-DPI (2x) `blastradius-<scenario>.png` rasterized offscreen. */
export async function exportPng(graph, meta) {
  const { svg, width, height } = buildStandaloneSvg(graph, meta);
  const markup = serializeSvg(svg);
  const image = await loadImage(`data:image/svg+xml;charset=utf-8,${encodeURIComponent(markup)}`);
  const scale = Math.min(PNG_SCALE, MAX_CANVAS_EDGE / Math.max(width, height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const context = canvas.getContext("2d");
  context.fillStyle = "#090B10";
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.drawImage(image, 0, 0, canvas.width, canvas.height);
  const blob = await new Promise((resolve, reject) => {
    canvas.toBlob((result) => (result ? resolve(result) : reject(new Error("PNG encoding failed"))), "image/png");
  });
  const filename = `blastradius-${slugify(meta.title)}.png`;
  triggerDownload(blob, filename);
  return filename;
}
