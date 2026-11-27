/**
 * BlastRadius-IaC cockpit bootstrap module.
 */
async function initCockpit() {
  const badge = document.getElementById("status-badge");
  if (!badge) {
    return;
  }
  try {
    const response = await fetch("/health");
    if (response.ok) {
      const data = await response.json();
      badge.textContent = `v${data.version} · ${data.status.toUpperCase()}`;
    }
  } catch {
    badge.textContent = "OFFLINE";
  }
}

initCockpit();
