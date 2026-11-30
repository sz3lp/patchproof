(function () {
  "use strict";

  const Core = window.PatchProofCore;
  let bundle = null;
  let fleetAssets = [];

  const SAMPLE_CSV = [
    "client,hostname,vendor,model,version,ssl_vpn,wan_admin",
    "Northstar Legal,FW-NS-60F,Fortinet,FortiGate-60F,7.2.4,true,false",
    "Harbor Dental,FW-HD-100F,Fortinet,FortiGate-100F,7.4.3,false,true",
    "Apex Logistics,FW-APEX-40F,Fortinet,FortiGate-40F,7.0.12,true,false",
    "Summit Ortho,FW-SUM-80F,Fortinet,FortiGate-80F,7.6.8,false,false",
    "Redwood CPA,ASA-RW-5516,Cisco,ASA 5516-X,9.16(4),true,false",
    "Metro Clinic,FTD-METRO-1120,Cisco,Firepower 1120,7.2.5,false,false"
  ].join("\n");

  const feedMetaEl = document.getElementById("feedMeta");
  const bulkInput = document.getElementById("bulkInput");
  const checkBulkBtn = document.getElementById("checkBulkBtn");
  const dropArea = document.getElementById("dropArea");
  const sanitizedDrawer = document.getElementById("sanitizedDrawer");
  const sanitizedPreview = document.getElementById("sanitizedPreview");
  const resultsSection = document.getElementById("resultsSection");
  const resultsSummary = document.getElementById("resultsSummary");
  const deviceCards = document.getElementById("deviceCards");
  const proCard = document.getElementById("proCard");
  const subscribedBanner = document.getElementById("subscribedBanner");

  function decodeHtmlEntities(str) {
    return String(str || "")
      .replace(/&nbsp;/gi, " ")
      .replace(/&amp;/gi, "&")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&quot;/gi, '"');
  }

  function esc(str) {
    return decodeHtmlEntities(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function shortSentence(text, maxLen = 155) {
    const clean = decodeHtmlEntities(text).replace(/\s+/g, " ").trim();
    if (clean.length <= maxLen) return clean;
    const cut = clean.slice(0, maxLen).replace(/\s+\S*$/, "");
    return cut + "...";
  }

  async function loadBundle() {
    try {
      const resp = await fetch("data/advisories.json", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      bundle = await resp.json();
      const c = bundle.counts || {};
      const dateStr = (bundle.generated_at || "").slice(0, 10) || "local";
      feedMetaEl.textContent = `Catalog ${dateStr} · ${c.total_advisories || 0} advisories (${c.kev_advisories || 0} KEV) · Runs locally`;
      if (fleetAssets.length) render();
    } catch (err) {
      feedMetaEl.textContent = `Could not load advisory catalog (${err.message})`;
    }
  }

  function buildPlainExplanation(d) {
    if (d.matched_count === 0) {
      return `No known vulnerabilities in the current catalog match <strong>${esc(d.version)}</strong>.`;
    }

    const parts = [];
    if (d.kev_count > 0) {
      parts.push(
        `<strong>${d.kev_count} actively exploited (CISA KEV)</strong> ${d.kev_count === 1 ? "vulnerability" : "vulnerabilities"} and ${d.matched_count} total advisories affect <code>${esc(d.version)}</code>.`
      );
    } else {
      parts.push(
        `<strong>${d.matched_count} advisories</strong> affect <code>${esc(d.version)}</code> (none currently on CISA KEV).`
      );
    }

    if (d.exposed_count > 0) {
      const surfaces = [];
      if (d.ssl_vpn_enabled) surfaces.push("SSL-VPN");
      if (d.wan_admin_exposed) surfaces.push("WAN admin access");
      parts.push(`<strong>${esc(surfaces.join(" and ") || "An affected service")} is enabled in the config.</strong>`);
    } else if (d.ssl_vpn_enabled === false && d.wan_admin_exposed === false) {
      parts.push("SSL-VPN and WAN admin appear disabled in the config.");
    } else {
      parts.push("Config not attached—verify manually whether SSL-VPN or WAN admin is open.");
    }

    return parts.join(" ");
  }

  function renderCveRow(m) {
    const link = m.advisory_url || m.nvd_url;
    const linkLabel = m.advisory_id && !m.advisory_id.startsWith("CVE-") ? m.advisory_id : "Advisory";

    let cvssPill = "";
    if (m.cvss_score) {
      const score = Number(m.cvss_score) || 0;
      const cvssClass = score >= 9.0 ? "pill-crit" : score >= 7.0 ? "pill-high" : "pill-med";
      cvssPill = `<span class="pill ${cvssClass}">CVSS ${m.cvss_score}</span>`;
    }

    const kevPill = m.is_kev ? '<span class="pill pill-kev">Actively exploited (KEV)</span>' : '';

    let expPill = "";
    if (m.exposure_status === "EXPOSED") {
      expPill = '<span class="pill pill-exposed">Exposed in config</span>';
    } else if (m.exposure_status === "MITIGATED_BY_CONFIG") {
      expPill = '<span class="pill pill-mitigated">Mitigated in config</span>';
    }

    return `
      <li class="cve-item">
        <div class="cve-item-top">
          <div class="cve-item-badges">
            <span class="cve-id">${esc(m.cve_id)}</span>
            ${kevPill}
            ${cvssPill}
            ${expPill}
          </div>
          ${link ? `<a class="cve-link" href="${esc(link)}" target="_blank" rel="noopener">${esc(linkLabel)} &nearr;</a>` : ""}
        </div>
        <p class="cve-desc">${esc(shortSentence(m.summary || m.title))}</p>
      </li>
    `;
  }

  function render() {
    if (!fleetAssets.length) {
      resultsSection.hidden = true;
      if (proCard) proCard.hidden = true;
      deviceCards.innerHTML = "";
      return;
    }

    const evalRes = Core.evaluateFleet(fleetAssets, bundle || { advisories: [] });
    const s = evalRes.summary;
    const needUpdate = s.total_devices - s.passing_devices;
    const exposedDevs = s.exposed_devices ?? s.total_exposed_hits;
    const totalKevHits = s.total_kev_hits ?? 0;

    const elTotal = document.getElementById("kpiTotal");
    const elKev = document.getElementById("kpiKev");
    const elExposed = document.getElementById("kpiExposed");
    const elAction = document.getElementById("kpiAction");

    if (elTotal) elTotal.textContent = s.total_devices;
    if (elKev) elKev.textContent = totalKevHits;
    if (elExposed) elExposed.textContent = exposedDevs;
    if (elAction) elAction.textContent = needUpdate;

    if (needUpdate === 0) {
      resultsSummary.textContent = `All ${s.total_devices} checked ${s.total_devices === 1 ? "device is" : "devices are"} up to date`;
    } else {
      const expStr = exposedDevs > 0 ? ` (${exposedDevs} with exposed services)` : "";
      resultsSummary.textContent = `${needUpdate} of ${s.total_devices} ${s.total_devices === 1 ? "device needs" : "devices need"} updates${expStr}`;
    }

    document.getElementById("printMeta").textContent =
      `Generated ${evalRes.evaluated_at} · Catalog ${evalRes.advisory_bundle_generated_at} · ${resultsSummary.textContent}`;

    resultsSection.hidden = false;
    if (proCard) proCard.hidden = false;
    deviceCards.innerHTML = "";

    evalRes.devices.forEach((d) => {
      const card = document.createElement("article");
      card.className = "device-card";

      let statusClass = "status-pass";
      let statusText = "Up to date";
      if (d.risk_tier === "CRITICAL") {
        statusClass = "status-crit";
        statusText = d.exposed_count > 0 ? "Action needed · Exposed" : "Action needed";
      } else if (d.risk_tier === "HIGH" || d.risk_tier === "MEDIUM") {
        statusClass = "status-high";
        statusText = "Update recommended";
      }

      const upg = d.upgrade || {};
      let upgradeHtml = "";
      if (upg.target_version) {
        const seq = upg.train_steps && upg.train_steps.length ? ` (${upg.train_steps.map(esc).join(" → ")})` : "";
        const hopNote = upg.needs_official_path_check && upg.upgrade_tool_url
          ? ` — <a href="${esc(upg.upgrade_tool_url)}" target="_blank" rel="noopener">Verify intermediate hops in vendor tool &nearr;</a>`
          : "";
        upgradeHtml = `
          <div class="upgrade-line">
            <strong>Recommended target:</strong> Update to <code>${esc(upg.target_version)}</code>${seq}${hopNote}
          </div>
        `;
      }

      const topMatches = d.matches.slice(0, 4);
      const extraMatches = d.matches.slice(4, 25);

      const cveListHtml = topMatches.length
        ? `<ul class="cve-list">${topMatches.map(renderCveRow).join("")}</ul>`
        : "";

      const extraHtml = extraMatches.length
        ? `<details class="more-cves"><summary>Show ${d.matches.length - topMatches.length} more advisories</summary><ul class="cve-list">${extraMatches.map(renderCveRow).join("")}</ul></details>`
        : "";

      const subtitleParts = [d.client !== "Default Client" ? d.client : "", d.model, d.version].filter(Boolean);

      card.innerHTML = `
        <div class="device-head">
          <div>
            <h2 class="device-title">${esc(d.hostname)}</h2>
            <p class="device-subtitle">${esc(subtitleParts.join(" · "))}</p>
          </div>
          <div class="status-label ${statusClass}">
            <span class="status-dot"></span>
            <span>${esc(statusText)}</span>
          </div>
        </div>
        <p class="plain-answer">${buildPlainExplanation(d)}</p>
        ${upgradeHtml}
        ${cveListHtml}
        ${extraHtml}
        <div class="card-foot no-print">
          <button class="remove-link" type="button">Remove</button>
        </div>
      `;

      card.querySelector(".remove-link").addEventListener("click", () => {
        const idx = fleetAssets.findIndex((a) => a.hostname === d.hostname && a.client === d.client && a.version === d.version);
        if (idx >= 0) fleetAssets.splice(idx, 1);
        render();
      });

      deviceCards.appendChild(card);
    });
  }

  function processBulkText(rawText) {
    const text = (rawText || "").trim();
    if (!text) return;

    // Detect config vs CSV
    const looksLikeConfig =
      /^#config-version=/m.test(text) ||
      text.includes("config system global") ||
      /ASA\s+Version\s+/i.test(text) ||
      /^\s*hostname\s+/m.test(text);

    if (looksLikeConfig) {
      const sanitized = Core.sanitizeConfigText(text);
      sanitizedPreview.textContent = sanitized.slice(0, 5000);
      sanitizedDrawer.hidden = false;

      const parsed = Core.parseConfigText(text, "Uploaded Config");
      if (parsed && parsed.version) {
        fleetAssets.unshift(parsed);
        render();
        return;
      }
      alert("Could not find a firmware version line in that config.");
      return;
    }

    const csvAssets = Core.parseFleetCsv(text);
    if (csvAssets.length) {
      sanitizedDrawer.hidden = true;
      fleetAssets = fleetAssets.concat(csvAssets);
      render();
      return;
    }

    alert("Could not parse as a FortiGate/Cisco config or CSV with a version column.");
  }

  document.getElementById("quickAddForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const [vendor, product] = document.getElementById("qaProduct").value.split(":");
    const version = document.getElementById("qaVersion").value.trim();
    if (!version) return;
    const label = document.getElementById("qaHost").value.trim() || `${product.replace("cisco_", "Cisco ").replace("fortios", "FortiGate")} (${version})`;

    fleetAssets.unshift({
      client: "Default Client",
      hostname: label,
      vendor,
      product,
      model: product === "fortios" ? "FortiGate" : product.replace("cisco_", "Cisco ").toUpperCase(),
      version,
      ssl_vpn_enabled: null,
      wan_admin_exposed: null,
      source_type: "manual",
    });
    document.getElementById("qaVersion").value = "";
    document.getElementById("qaHost").value = "";
    render();
  });

  bulkInput.addEventListener("input", () => {
    checkBulkBtn.hidden = !bulkInput.value.trim();
  });

  checkBulkBtn.addEventListener("click", () => {
    processBulkText(bulkInput.value);
  });

  document.getElementById("fileInput").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      bulkInput.value = String(reader.result || "");
      checkBulkBtn.hidden = false;
      processBulkText(bulkInput.value);
    };
    reader.readAsText(file);
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropArea.addEventListener(evt, (e) => {
      e.preventDefault();
      dropArea.classList.add("drag-over");
    });
  });
  ["dragleave", "drop"].forEach((evt) => {
    dropArea.addEventListener(evt, (e) => {
      e.preventDefault();
      dropArea.classList.remove("drag-over");
    });
  });
  dropArea.addEventListener("drop", (e) => {
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      bulkInput.value = String(reader.result || "");
      checkBulkBtn.hidden = false;
      processBulkText(bulkInput.value);
    };
    reader.readAsText(file);
  });

  document.getElementById("loadSampleBtn").addEventListener("click", () => {
    sanitizedDrawer.hidden = true;
    fleetAssets = Core.parseFleetCsv(SAMPLE_CSV);
    render();
  });

  document.getElementById("clearBtn").addEventListener("click", () => {
    fleetAssets = [];
    bulkInput.value = "";
    checkBulkBtn.hidden = true;
    sanitizedDrawer.hidden = true;
    render();
  });

  document.getElementById("printBtn").addEventListener("click", () => window.print());

  document.getElementById("downloadWatchlistBtn").addEventListener("click", () => {
    const wl = fleetAssets.map((a) => ({
      client: a.client,
      hostname: a.hostname,
      vendor: a.vendor,
      product: a.product,
      model: a.model,
      version: a.version,
      ssl_vpn_enabled: a.ssl_vpn_enabled,
      wan_admin_exposed: a.wan_admin_exposed,
    }));
    const blob = new Blob([JSON.stringify(wl, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "fw-watchlist.json";
    a.click();
    URL.revokeObjectURL(url);
  });

  try {
    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get("subscribed") === "true" && subscribedBanner) {
      subscribedBanner.hidden = false;
    }
  } catch (err) {}

  loadBundle();
})();
