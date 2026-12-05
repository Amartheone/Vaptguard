(() => {
  "use strict";

  const SEVERITY_ORDER = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
  };

  const state = {
    sourceLabel: "Sample Bundle",
    manifest: null,
    artifactBytes: new Map(),
    originalArtifactBytes: new Map(),
    findings: [],
    originalFindings: [],
    advisory: null,
    tampered: false,
  };

  const els = {
    bundleFileInput: document.getElementById("bundle-file-input"),
    loadSampleBtn: document.getElementById("load-sample-btn"),
    bundleSourceBadge: document.getElementById("bundle-source-badge"),
    metaAssessmentId: document.getElementById("meta-assessment-id"),
    metaTargetUrl: document.getElementById("meta-target-url"),
    metaTimestamp: document.getElementById("meta-timestamp"),
    metaIntegrityBadge: document.getElementById("meta-integrity-badge"),
    simulateTamperBtn: document.getElementById("simulate-tamper-btn"),
    resetBundleBtn: document.getElementById("reset-bundle-btn"),
    reverifyBtn: document.getElementById("reverify-btn"),
    tamperAlert: document.getElementById("tamper-alert"),
    manifestTableBody: document.getElementById("manifest-table-body"),
    advisorMetaLabel: document.getElementById("advisor-meta-label"),
    advisorOnlyBadge: document.getElementById("advisor-only-badge"),
    advisorPanelBody: document.getElementById("advisor-panel-body"),
    severityFilter: document.getElementById("severity-filter"),
    confidenceFilter: document.getElementById("confidence-filter"),
    findingsCountLabel: document.getElementById("findings-count-label"),
    findingsList: document.getElementById("findings-list"),
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function computeSha256Hex(uint8Array) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error("Web Crypto API (crypto.subtle) is not available in this browser context.");
    }
    const digestBuffer = await window.crypto.subtle.digest("SHA-256", uint8Array);
    const hashArray = Array.from(new Uint8Array(digestBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  function decodeUtf8(uint8Array) {
    return new TextDecoder("utf-8").decode(uint8Array);
  }

  function encodeUtf8(text) {
    return new TextEncoder().encode(text);
  }

  function snapshotOriginalBundle() {
    state.originalArtifactBytes = new Map();
    for (const [key, bytes] of state.artifactBytes.entries()) {
      state.originalArtifactBytes.set(key, new Uint8Array(bytes));
    }
    state.originalFindings = JSON.parse(JSON.stringify(state.findings));
  }

  async function verifyAllArtifacts() {
    const manifest = state.manifest;
    if (!manifest || !Array.isArray(manifest.artifacts)) {
      els.manifestTableBody.innerHTML =
        '<tr><td colspan="5" class="empty-cell">No manifest.json loaded.</td></tr>';
      setOverallIntegrity("NEUTRAL", "NO MANIFEST");
      return;
    }

    const rows = [];
    let allVerified = true;

    for (const artifact of manifest.artifacts) {
      const bytes = state.artifactBytes.get(artifact.path);
      if (!bytes) {
        allVerified = false;
        rows.push(`
          <tr>
            <td class="mono">${escapeHtml(artifact.path)}</td>
            <td class="size-cell">${escapeHtml(artifact.size_bytes)} B</td>
            <td class="hash-cell">${escapeHtml(artifact.sha256)}</td>
            <td class="hash-cell">—</td>
            <td><span class="status-badge status-tampered">MISSING</span></td>
          </tr>
        `);
        continue;
      }

      const computedHash = await computeSha256Hex(bytes);
      const matches = computedHash.toLowerCase() === String(artifact.sha256).toLowerCase();
      if (!matches) {
        allVerified = false;
      }

      const badgeClass = matches ? "status-verified" : "status-tampered";
      const badgeText = matches ? "VERIFIED" : "TAMPERED";

      rows.push(`
        <tr>
          <td class="mono">${escapeHtml(artifact.path)}</td>
          <td class="size-cell">${bytes.byteLength} B</td>
          <td class="hash-cell">${escapeHtml(artifact.sha256)}</td>
          <td class="hash-cell">${escapeHtml(computedHash)}</td>
          <td><span class="status-badge ${badgeClass}">${badgeText}</span></td>
        </tr>
      `);
    }

    els.manifestTableBody.innerHTML = rows.join("");
    setOverallIntegrity(allVerified ? "VERIFIED" : "TAMPERED", allVerified ? "VERIFIED" : "TAMPERED");
  }

  function setOverallIntegrity(kind, label) {
    els.metaIntegrityBadge.textContent = label;
    els.metaIntegrityBadge.className = "status-badge";
    if (kind === "VERIFIED") {
      els.metaIntegrityBadge.classList.add("status-verified");
    } else if (kind === "TAMPERED") {
      els.metaIntegrityBadge.classList.add("status-tampered");
    } else {
      els.metaIntegrityBadge.classList.add("status-neutral");
    }
  }

  function renderSummary() {
    const manifest = state.manifest || {};
    const firstFindingTarget =
      state.findings.length > 0 ? state.findings[0].target_url : null;
    const targetDisplay =
      manifest.target_url ||
      (state.advisory && state.advisory.target_url) ||
      firstFindingTarget ||
      "—";
    const scopeDisplay = manifest.scope_policy
      ? `${targetDisplay} (${manifest.scope_policy})`
      : targetDisplay;

    els.bundleSourceBadge.textContent = state.sourceLabel;
    els.metaAssessmentId.textContent = manifest.assessment_id || "—";
    els.metaTargetUrl.textContent = scopeDisplay;
    els.metaTimestamp.textContent = manifest.created_at || "—";
    els.tamperAlert.classList.toggle("hidden", !state.tampered);
  }

  function renderAdvisorPanel() {
    const advisory = state.advisory;
    if (!advisory) {
      els.advisorMetaLabel.textContent = "No advisory artifact included in this bundle";
      els.advisorOnlyBadge.textContent = "advisory_only: n/a";
      els.advisorPanelBody.innerHTML =
        '<p class="empty-cell">No <code>advisory.json</code> or <code>sample-advisory.json</code> was found in the loaded bundle.</p>';
      return;
    }

    const provider = advisory.provider_name || "unknown-provider";
    const generatedAt = advisory.generated_at || "—";
    els.advisorMetaLabel.innerHTML = `Provider: <span class="mono">${escapeHtml(
      provider
    )}</span> • Generated: <span class="mono">${escapeHtml(generatedAt)}</span>`;
    els.advisorOnlyBadge.textContent = `advisory_only: ${String(advisory.advisory_only !== false)}`;

    const commands = Array.isArray(advisory.general_verification_commands)
      ? advisory.general_verification_commands
      : [];

    const commandsHtml =
      commands.length > 0
        ? `
          <div class="advisor-commands">
            <h3 class="advisor-commands-title">General Verification Commands</h3>
            <ul>
              ${commands.map((cmd) => `<li><code class="mono">${escapeHtml(cmd)}</code></li>`).join("")}
            </ul>
          </div>
        `
        : "";

    els.advisorPanelBody.innerHTML = `
      <p class="advisor-summary-text">${escapeHtml(advisory.executive_summary || "")}</p>
      ${commandsHtml}
    `;
  }

  function findAdvisoryForFinding(finding) {
    if (!state.advisory || !Array.isArray(state.advisory.prioritized_findings)) {
      return null;
    }
    return (
      state.advisory.prioritized_findings.find(
        (item) =>
          (finding.fingerprint && item.fingerprint === finding.fingerprint) ||
          item.rule_id === finding.rule_id
      ) || null
    );
  }

  function renderFindings() {
    const sevFilter = els.severityFilter.value;
    const confFilter = els.confidenceFilter.value;

    const filtered = state.findings
      .filter((f) => sevFilter === "all" || String(f.severity).toLowerCase() === sevFilter)
      .filter((f) => confFilter === "all" || String(f.confidence).toLowerCase() === confFilter)
      .sort((a, b) => {
        const sa = SEVERITY_ORDER[String(a.severity).toLowerCase()] ?? 99;
        const sb = SEVERITY_ORDER[String(b.severity).toLowerCase()] ?? 99;
        if (sa !== sb) return sa - sb;
        return String(a.rule_id).localeCompare(String(b.rule_id));
      });

    els.findingsCountLabel.textContent = `${filtered.length} of ${state.findings.length} finding(s) shown`;

    if (filtered.length === 0) {
      els.findingsList.innerHTML =
        '<div class="empty-cell">No findings match the selected severity/confidence filters.</div>';
      return;
    }

    els.findingsList.innerHTML = filtered
      .map((finding) => {
        const sev = String(finding.severity || "info").toLowerCase();
        const conf = String(finding.confidence || "low").toLowerCase();
        const cwes =
          Array.isArray(finding.cwe_ids) && finding.cwe_ids.length > 0
            ? finding.cwe_ids.join(", ")
            : "N/A";
        const evidenceJson = JSON.stringify(finding.evidence || {}, null, 2);
        const advisoryItem = findAdvisoryForFinding(finding);

        const advisoryHtml = advisoryItem
          ? `
            <div class="advisory-box">
              <div class="advisory-box-header">
                <span>AI Triage Note — Priority #${escapeHtml(advisoryItem.priority_rank)}</span>
                <span class="pill pill-advisory">Non-Authoritative</span>
              </div>
              <p>${escapeHtml(advisoryItem.triage_rationale)}</p>
              <ul>
                ${(advisoryItem.remediation_steps || [])
                  .map((step) => `<li>${escapeHtml(step)}</li>`)
                  .join("")}
              </ul>
              ${
                advisoryItem.verification_checks && advisoryItem.verification_checks.length > 0
                  ? `<p class="advisory-verify"><strong>Verification:</strong> <code class="mono">${escapeHtml(
                      advisoryItem.verification_checks.join(" | ")
                    )}</code></p>`
                  : ""
              }
            </div>
          `
          : "";

        return `
          <article class="finding-card">
            <div class="finding-top">
              <div>
                <div class="finding-badges">
                  <span class="pill sev-${escapeHtml(sev)}">${escapeHtml(sev)}</span>
                  <span class="pill pill-neutral">Confidence: ${escapeHtml(conf)}</span>
                  <code class="mono">${escapeHtml(finding.rule_id)}</code>
                </div>
                <h3 class="finding-title">${escapeHtml(finding.title)}</h3>
              </div>
            </div>
            <div class="finding-meta">
              <span><strong>Target:</strong> <code class="mono">${escapeHtml(finding.target_url)}</code></span>
              <span><strong>CWE:</strong> ${escapeHtml(cwes)}</span>
              <span><strong>Fingerprint:</strong> <code class="mono">${escapeHtml(
                finding.fingerprint || "N/A"
              )}</code></span>
            </div>
            <div class="finding-section">
              <h4>Description</h4>
              <p>${escapeHtml(finding.description)}</p>
            </div>
            <div class="finding-section">
              <h4>Deterministic Remediation</h4>
              <p>${escapeHtml(finding.remediation)}</p>
            </div>
            <div class="finding-section">
              <h4>Sanitized Evidence Preview</h4>
              <pre class="evidence-pre">${escapeHtml(evidenceJson)}</pre>
            </div>
            ${advisoryHtml}
          </article>
        `;
      })
      .join("");
  }

  async function renderAll() {
    renderSummary();
    await verifyAllArtifacts();
    renderAdvisorPanel();
    renderFindings();
  }

  async function loadSampleBundle() {
    state.sourceLabel = "Sample Bundle";
    state.tampered = false;
    state.artifactBytes.clear();

    const manifestResp = await fetch("sample-data/sample-manifest.json");
    if (!manifestResp.ok) {
      throw new Error(`Failed to load sample-manifest.json (${manifestResp.status})`);
    }
    const manifest = await manifestResp.json();
    state.manifest = manifest;

    for (const artifact of manifest.artifacts || []) {
      const resp = await fetch(`sample-data/${artifact.path}`);
      if (resp.ok) {
        const buf = await resp.arrayBuffer();
        state.artifactBytes.set(artifact.path, new Uint8Array(buf));
      }
    }

    const findingsBytes = state.artifactBytes.get("sample-findings.json");
    state.findings = findingsBytes ? JSON.parse(decodeUtf8(findingsBytes)) : [];

    const advisoryBytes = state.artifactBytes.get("sample-advisory.json");
    state.advisory = advisoryBytes ? JSON.parse(decodeUtf8(advisoryBytes)) : null;

    snapshotOriginalBundle();
    await renderAll();
  }

  async function handleFileUpload(event) {
    const files = Array.from(event.target.files || []);
    if (files.length === 0) return;

    state.sourceLabel = "Local Uploaded Bundle";
    state.tampered = false;
    state.artifactBytes.clear();
    state.manifest = null;
    state.findings = [];
    state.advisory = null;

    const fileByName = new Map();
    for (const file of files) {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      fileByName.set(file.name, bytes);
      if (file.webkitRelativePath) {
        fileByName.set(file.webkitRelativePath, bytes);
      }
    }

    const manifestBytes =
      fileByName.get("manifest.json") || fileByName.get("sample-manifest.json");
    if (!manifestBytes) {
      alert("Please include manifest.json (or sample-manifest.json) in the selected files.");
      return;
    }

    const manifest = JSON.parse(decodeUtf8(manifestBytes));
    state.manifest = manifest;

    for (const artifact of manifest.artifacts || []) {
      const basename = artifact.path.split("/").pop();
      const matched = fileByName.get(artifact.path) || fileByName.get(basename);
      if (matched) {
        state.artifactBytes.set(artifact.path, matched);
      }
    }

    const findingsBytes =
      state.artifactBytes.get("findings.json") ||
      state.artifactBytes.get("sample-findings.json") ||
      fileByName.get("findings.json") ||
      fileByName.get("sample-findings.json");
    if (findingsBytes) {
      state.findings = JSON.parse(decodeUtf8(findingsBytes));
    }

    const advisoryBytes =
      state.artifactBytes.get("advisory.json") ||
      state.artifactBytes.get("sample-advisory.json") ||
      fileByName.get("advisory.json") ||
      fileByName.get("sample-advisory.json");
    if (advisoryBytes) {
      state.advisory = JSON.parse(decodeUtf8(advisoryBytes));
    }

    snapshotOriginalBundle();
    await renderAll();
    event.target.value = "";
  }

  async function simulateTamperTest() {
    if (!state.manifest || !state.manifest.artifacts || state.manifest.artifacts.length === 0) {
      return;
    }

    const targetArtifact =
      state.manifest.artifacts.find((a) => a.path.includes("findings")) ||
      state.manifest.artifacts[0];

    const originalBytes = state.artifactBytes.get(targetArtifact.path);
    if (!originalBytes) return;

    if (targetArtifact.path.endsWith(".json") && state.findings.length > 0) {
      const tamperedFindings = JSON.parse(JSON.stringify(state.findings));
      tamperedFindings[0].severity = "critical";
      tamperedFindings[0].title = `${tamperedFindings[0].title} [TAMPERED IN MEMORY]`;
      state.findings = tamperedFindings;
      state.artifactBytes.set(
        targetArtifact.path,
        encodeUtf8(JSON.stringify(tamperedFindings, null, 2) + "\n")
      );
    } else {
      const modified = decodeUtf8(originalBytes) + "\n<!-- TAMPERED IN MEMORY -->\n";
      state.artifactBytes.set(targetArtifact.path, encodeUtf8(modified));
    }

    state.tampered = true;
    await renderAll();
  }

  async function resetBundle() {
    if (state.originalArtifactBytes.size === 0) {
      await loadSampleBundle();
      return;
    }
    state.artifactBytes = new Map();
    for (const [key, bytes] of state.originalArtifactBytes.entries()) {
      state.artifactBytes.set(key, new Uint8Array(bytes));
    }
    state.findings = JSON.parse(JSON.stringify(state.originalFindings));
    state.tampered = false;
    await renderAll();
  }

  els.bundleFileInput.addEventListener("change", (e) => {
    handleFileUpload(e).catch((err) => alert(`Failed to load bundle: ${err.message}`));
  });
  els.loadSampleBtn.addEventListener("click", () => {
    loadSampleBundle().catch((err) => alert(`Failed to load sample bundle: ${err.message}`));
  });
  els.simulateTamperBtn.addEventListener("click", () => {
    simulateTamperTest().catch((err) => alert(`Tamper simulation failed: ${err.message}`));
  });
  els.resetBundleBtn.addEventListener("click", () => {
    resetBundle().catch((err) => alert(`Reset bundle failed: ${err.message}`));
  });
  els.reverifyBtn.addEventListener("click", () => {
    verifyAllArtifacts().catch((err) => alert(`Verification failed: ${err.message}`));
  });
  els.severityFilter.addEventListener("change", renderFindings);
  els.confidenceFilter.addEventListener("change", renderFindings);

  loadSampleBundle().catch((err) => {
    els.manifestTableBody.innerHTML = `<tr><td colspan="5" class="empty-cell">Error loading sample bundle (${escapeHtml(
      err.message
    )}). Serve via a static HTTP server (e.g. <code class="mono">python3 -m http.server</code>) or use Load Local Bundle.</td></tr>`;
  });
})();
