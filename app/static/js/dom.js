/**
 * Minimal, XSS-safe DOM builders shared by the cockpit modules.
 *
 * All text is assigned through `textContent`; user-controlled strings from
 * custom IaC payloads are never parsed as HTML.
 */

export const SVG_NS = "http://www.w3.org/2000/svg";

function applyAttrs(element, attrs) {
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) {
      continue;
    }
    if (key === "text") {
      element.textContent = String(value);
    } else if (key === "dataset") {
      Object.assign(element.dataset, value);
    } else if (key.startsWith("on") && typeof value === "function") {
      element.addEventListener(key.slice(2), value);
    } else {
      element.setAttribute(key, value === true ? "" : String(value));
    }
  }
}

function appendChildren(element, children) {
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) {
      continue;
    }
    element.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

/** Create an HTML element: h("div", { class: "x", text: "y" }, ...children). */
export function h(tag, attrs = {}, ...children) {
  const element = document.createElement(tag);
  applyAttrs(element, attrs);
  appendChildren(element, children);
  return element;
}

/** Create an SVG element in the SVG namespace. */
export function s(tag, attrs = {}, ...children) {
  const element = document.createElementNS(SVG_NS, tag);
  applyAttrs(element, attrs);
  appendChildren(element, children);
  return element;
}

/** Replace all children of `element` with `children`. */
export function mount(element, ...children) {
  element.replaceChildren();
  appendChildren(element, children);
  return element;
}

const USD = new Intl.NumberFormat("en-US", {
  style: "currency",
  currency: "USD",
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
});

/** Format a number as `$1,234.56`. */
export function formatUsd(value) {
  return USD.format(Number.isFinite(value) ? value : 0);
}

/** Truncate a label to `max` characters with an ASCII ellipsis. */
export function truncate(text, max) {
  const value = String(text);
  return value.length <= max ? value : `${value.slice(0, Math.max(0, max - 3))}...`;
}

/** Map a 0-100 score to a severity band (mirrors app/engine/graph.py). */
export function severityForScore(score) {
  if (score >= 80) {
    return "critical";
  }
  if (score >= 60) {
    return "high";
  }
  if (score >= 35) {
    return "medium";
  }
  return "low";
}
