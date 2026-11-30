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

  const SUPABASE_FN_URL = "https://iwbrjogixccfpnjqicud.supabase.co/functions/v1/pro-auth";
  let currentProUser = null;

  function funnelTrack(step, payload = {}) {
    try {
      const eventDetail = { step, timestamp: new Date().toISOString(), ...payload };
      window.dispatchEvent(new CustomEvent("patchproof:funnel", { detail: eventDetail }));
      if (window.dataLayer && Array.isArray(window.dataLayer)) {
        window.dataLayer.push({ event: "patchproof_" + step, ...payload });
      }
      console.log(`[PatchProof Funnel: ${step}]`, payload);
    } catch (_) {}
  }

  const navGuest = document.getElementById("navGuest");
  const navUser = document.getElementById("navUser");
  const userEmailTag = document.getElementById("userEmailTag");
  const proDashboard = document.getElementById("proDashboard");
  const proWebhookInput = document.getElementById("proWebhookInput");
  const saveWebhookBtn = document.getElementById("saveWebhookBtn");
  const webhookStatusText = document.getElementById("webhookStatusText");
  const syncFleetBtn = document.getElementById("syncFleetBtn");
  const syncFleetStatus = document.getElementById("syncFleetStatus");
  const savedFleetCount = document.getElementById("savedFleetCount");

  const signInModal = document.getElementById("signInModal");
  const openSignInBtn = document.getElementById("openSignInBtn");
  const closeSignInBtn = document.getElementById("closeSignInBtn");
  const signInForm = document.getElementById("signInForm");
  const signInEmail = document.getElementById("signInEmail");
  const signInError = document.getElementById("signInError");
  const signOutBtn = document.getElementById("signOutBtn");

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

    funnelTrack("scan_completed", {
      devices: s.total_devices,
      action_needed: needUpdate,
      kev_hits: totalKevHits,
      exposed_devices: exposedDevs,
    });

    if (needUpdate === 0) {
      resultsSummary.textContent = `All ${s.total_devices} checked ${s.total_devices === 1 ? "device is" : "devices are"} up to date`;
    } else {
      const expStr = exposedDevs > 0 ? ` (${exposedDevs} with exposed services)` : "";
      resultsSummary.textContent = `${needUpdate} of ${s.total_devices} ${s.total_devices === 1 ? "device needs" : "devices need"} updates${expStr}`;
    }

    document.getElementById("printMeta").textContent =
      `Generated ${evalRes.evaluated_at} · Catalog ${evalRes.advisory_bundle_generated_at} · ${resultsSummary.textContent}`;

    resultsSection.hidden = false;
    if (proCard) proCard.hidden = !!currentProUser;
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

  const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5 MB limit
  const ALLOWED_EXTS = [".csv", ".conf", ".txt", ".cfg", ".log"];

  function validateFile(file) {
    if (!file) return false;
    if (file.size > MAX_FILE_SIZE) {
      alert(`File too large (${(file.size / (1024 * 1024)).toFixed(1)} MB). Maximum allowed size is 5 MB.`);
      return false;
    }
    const name = (file.name || "").toLowerCase();
    const hasAllowedExt = ALLOWED_EXTS.some((ext) => name.endsWith(ext));
    if (!hasAllowedExt) {
      alert(`Unsupported file format. Please upload a .conf, .csv, .cfg, or .txt firewall backup.`);
      return false;
    }
    return true;
  }

  document.getElementById("fileInput").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (!validateFile(file)) return;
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
    if (!validateFile(file)) return;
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
    funnelTrack("sample_loaded", { devices: fleetAssets.length });
    render();
  });

  document.getElementById("clearBtn").addEventListener("click", () => {
    fleetAssets = [];
    bulkInput.value = "";
    checkBulkBtn.hidden = true;
    sanitizedDrawer.hidden = true;
    render();
  });

  function exportAuditCsv() {
    if (!fleetAssets.length) return;
    const evalRes = Core.evaluateFleet(fleetAssets, bundle || { advisories: [] });
    const devices = evalRes.devices || [];
    const s = evalRes.summary || {};
    const dateStr = new Date().toISOString().slice(0, 10);
    const needUpdate = s.total_devices - s.passing_devices;

    const banner = [
      "# ===================================================================================================",
      "# PATCHPROOF FIREWALL FIRMWARE & CISA KEV AUDIT REPORT",
      `# Evaluation Date: ${dateStr} | Total Firewalls: ${s.total_devices || 0} | Actively Exploited KEV: ${s.total_kev_hits || 0} | Exposed in Config: ${s.exposed_devices || 0} | Action Needed: ${needUpdate || 0}`,
      "# Official Feeds: Fortinet PSIRT CSAF, Cisco PSIRT OpenVuln, CISA Known Exploited Vulnerabilities (KEV)",
      "# ===================================================================================================",
      ""
    ].join("\r\n");

    const headers = [
      "Client",
      "Hostname",
      "Vendor",
      "Model",
      "Current Firmware",
      "Compliance Status",
      "CISA KEV Exploits",
      "Config Exposure",
      "Recommended Safe Firmware",
      "Safe Upgrade Path Guidance",
      "Matched Vulnerabilities (CVEs)"
    ];

    function csvCell(val) {
      const str = String(val == null ? "" : val);
      if (/[",\n\r]/.test(str)) {
        return '"' + str.replace(/"/g, '""') + '"';
      }
      return str;
    }

    const rows = devices.map((d) => {
      const up = d.upgrade || {};
      const targetVer = up.target_version ? `⚡ ${up.target_version}` : "✔️ Up to date";
      const upNote = up.note || (d.matched_count === 0 ? "Firmware matches no active CVEs" : "");
      
      const kevCves = (d.matches || [])
        .filter((m) => m.is_kev)
        .map((m) => m.cve_id);
      const allCves = (d.matches || []).map((m) => m.cve_id + (m.is_kev ? " [KEV]" : ""));

      let tierBadge = "🟢 PASS (Compliant)";
      if (d.risk_tier === "CRITICAL") tierBadge = "🔴 CRITICAL (Exploited/Exposed)";
      else if (d.risk_tier === "HIGH") tierBadge = "🟠 HIGH (Known Advisory)";
      else if (d.risk_tier === "MEDIUM") tierBadge = "🟡 MEDIUM (Advisory Match)";

      let kevStr = "🛡️ 0 Active KEV";
      if (d.kev_count > 0) {
        kevStr = `🚨 ${d.kev_count} Active KEV (${kevCves.join(", ")})`;
      }

      let exposureStr = "✔️ No Exposed Services";
      if (d.exposed_count > 0) {
        const reasons = (d.matches || [])
          .filter((m) => m.exposure_status === "EXPOSED")
          .map((m) => m.exposure_reason)
          .filter(Boolean);
        exposureStr = reasons.length ? `⚠️ EXPOSED (${reasons[0]})` : "⚠️ EXPOSED in config";
      } else if (d.ssl_vpn_enabled === false) {
        exposureStr = "🛡️ Mitigated (SSL-VPN Disabled)";
      }

      return [
        d.client || "Default Client",
        d.hostname || "firewall",
        d.vendor || "",
        d.model || "",
        d.version || "",
        tierBadge,
        kevStr,
        exposureStr,
        targetVer,
        upNote ? `📋 ${upNote}` : "",
        allCves.join("; ")
      ].map(csvCell).join(",");
    });

    // UTF-8 BOM for automatic Microsoft Excel & Google Sheets character recognition
    const csvContent = "\uFEFF" + banner + [headers.map(csvCell).join(","), ...rows].join("\r\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `patchproof-firewall-audit-${dateStr}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    funnelTrack("audit_csv_exported", { devices: devices.length });
  }

  function exportStyledExcel() {
    if (!fleetAssets.length) return;
    const evalRes = Core.evaluateFleet(fleetAssets, bundle || { advisories: [] });
    const devices = evalRes.devices || [];
    const s = evalRes.summary || {};
    const dateStr = new Date().toISOString().slice(0, 10);
    const needUpdate = s.total_devices - s.passing_devices;

    function escH(str) {
      return String(str || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    const rowsHtml = devices.map((d) => {
      const up = d.upgrade || {};
      const targetVer = up.target_version || "Up to date";
      const upNote = up.note || (d.matched_count === 0 ? "Firmware matches no active CVEs" : "");
      const allCves = (d.matches || []).map((m) => m.cve_id + (m.is_kev ? " [KEV]" : ""));

      let badgeBg = "#DCFCE7";
      let badgeColor = "#166534";
      let statusLabel = "PASS";
      if (d.risk_tier === "CRITICAL") {
        badgeBg = "#FEE2E2";
        badgeColor = "#991B1B";
        statusLabel = "CRITICAL";
      } else if (d.risk_tier === "HIGH") {
        badgeBg = "#FFEDD5";
        badgeColor = "#9A3412";
        statusLabel = "HIGH";
      } else if (d.risk_tier === "MEDIUM") {
        badgeBg = "#FEF3C7";
        badgeColor = "#92400E";
        statusLabel = "MEDIUM";
      }

      let exposureStr = "Not Exposed";
      if (d.exposed_count > 0) {
        const reasons = (d.matches || [])
          .filter((m) => m.exposure_status === "EXPOSED")
          .map((m) => m.exposure_reason)
          .filter(Boolean);
        exposureStr = reasons.length ? `EXPOSED (${reasons[0]})` : "EXPOSED";
      } else if (d.ssl_vpn_enabled === false) {
        exposureStr = "Mitigated (SSL-VPN Disabled)";
      }

      return `
        <tr>
          <td style="font-weight:600; padding:8px 12px; border:1px solid #CBD5E1;">${escH(d.client || "Default Client")}</td>
          <td style="padding:8px 12px; border:1px solid #CBD5E1;">${escH(d.hostname || "firewall")}</td>
          <td style="padding:8px 12px; border:1px solid #CBD5E1;">${escH(d.vendor || "")}</td>
          <td style="padding:8px 12px; border:1px solid #CBD5E1;">${escH(d.model || "")}</td>
          <td style="font-family:Consolas, monospace; padding:8px 12px; border:1px solid #CBD5E1;">${escH(d.version || "")}</td>
          <td style="background:${badgeBg}; color:${badgeColor}; font-weight:bold; text-align:center; padding:8px 12px; border:1px solid #CBD5E1;">${escH(statusLabel)}</td>
          <td style="text-align:center; font-weight:600; padding:8px 12px; border:1px solid #CBD5E1; color:${d.kev_count > 0 ? "#DC2626" : "#4B5563"};">${d.kev_count}</td>
          <td style="padding:8px 12px; border:1px solid #CBD5E1;">${escH(exposureStr)}</td>
          <td style="font-family:Consolas, monospace; font-weight:bold; color:#0284C7; padding:8px 12px; border:1px solid #CBD5E1;">${escH(targetVer)}</td>
          <td style="padding:8px 12px; border:1px solid #CBD5E1; font-size:12px;">${escH(upNote)}</td>
          <td style="font-family:Consolas, monospace; font-size:11px; padding:8px 12px; border:1px solid #CBD5E1;">${escH(allCves.join("; "))}</td>
        </tr>`;
    }).join("");

    const excelHtml = `
      <html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:x="urn:schemas-microsoft-com:office:excel" xmlns="http://www.w3.org/TR/REC-html40">
      <head>
        <meta charset="utf-8">
        <!--[if gte mso 9]>
        <xml>
          <x:ExcelWorkbook>
            <x:ExcelWorksheets>
              <x:ExcelWorksheet>
                <x:Name>Firewall Compliance Audit</x:Name>
                <x:WorksheetOptions>
                  <x:DisplayGridlines/>
                </x:WorksheetOptions>
              </x:ExcelWorksheet>
            </x:ExcelWorksheets>
          </x:ExcelWorkbook>
        </xml>
        <![endif]-->
        <style>
          body { font-family: 'Segoe UI', Calibri, Arial, sans-serif; }
          table { border-collapse: collapse; width: 100%; }
          th { background-color: #0F172A; color: #FFFFFF; font-weight: bold; text-align: left; padding: 10px 12px; border: 1px solid #CBD5E1; font-size: 13px; }
          td { border: 1px solid #CBD5E1; font-size: 12.5px; }
        </style>
      </head>
      <body>
        <h2 style="color:#0F172A; margin:0 0 4px;">PATCHPROOF FIREWALL FIRMWARE &amp; CISA KEV AUDIT REPORT</h2>
        <p style="color:#475569; margin:0 0 16px; font-size:13px;">
          <strong>Date:</strong> ${dateStr} &nbsp;|&nbsp;
          <strong>Total Firewalls:</strong> ${s.total_devices || 0} &nbsp;|&nbsp;
          <strong>Actively Exploited (KEV):</strong> <span style="color:#DC2626; font-weight:bold;">${s.total_kev_hits || 0}</span> &nbsp;|&nbsp;
          <strong>Exposed in Config:</strong> <span style="color:#D97706; font-weight:bold;">${s.exposed_devices || 0}</span> &nbsp;|&nbsp;
          <strong>Action Needed:</strong> ${needUpdate || 0}
        </p>
        <table>
          <thead>
            <tr>
              <th>Client</th>
              <th>Hostname</th>
              <th>Vendor</th>
              <th>Model</th>
              <th>Current Firmware</th>
              <th>Compliance Tier</th>
              <th>KEV Exploits</th>
              <th>Config Exposure</th>
              <th>Safe Target Firmware</th>
              <th>Upgrade Guidance</th>
              <th>Matched CVEs</th>
            </tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
      </body>
      </html>`;

    const blob = new Blob([excelHtml], { type: "application/vnd.ms-excel;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `patchproof-firewall-audit-${dateStr}.xls`;
    a.click();
    URL.revokeObjectURL(url);
    funnelTrack("audit_excel_exported", { devices: devices.length });
  }

  const downloadCsvBtn = document.getElementById("downloadCsvBtn");
  if (downloadCsvBtn) {
    downloadCsvBtn.addEventListener("click", exportAuditCsv);
  }

  const downloadXlsBtn = document.getElementById("downloadXlsBtn");
  if (downloadXlsBtn) {
    downloadXlsBtn.addEventListener("click", exportStyledExcel);
  }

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

  async function verifyAndApplyProUser(email) {
    if (!email) return false;
    try {
      const resp = await fetch(`${SUPABASE_FN_URL}?email=${encodeURIComponent(email)}`);
      if (!resp.ok) return false;
      const data = await resp.json();
      if (data.active && data.account) {
        currentProUser = {
          email: data.account.email,
          token: data.token,
          expires_at: data.expires_at,
          account: data.account,
          saved_assets: data.saved_assets || [],
        };
        localStorage.setItem("patchproof_pro_user", JSON.stringify(currentProUser));
        applyProUI(currentProUser);
        return true;
      }
    } catch (e) {
      console.error("Pro auth check failed:", e);
    }
    return false;
  }

  function openModal() {
    if (signInModal) {
      signInModal.hidden = false;
      signInModal.style.display = "flex";
      if (signInError) signInError.hidden = true;
      if (signInEmail) signInEmail.focus();
    }
  }

  function closeModal() {
    if (signInModal) {
      signInModal.hidden = true;
      signInModal.style.display = "none";
    }
  }

  function applyProUI(user) {
    if (navGuest) {
      navGuest.hidden = true;
      navGuest.style.display = "none";
    }
    if (navUser) {
      navUser.hidden = false;
      navUser.style.display = "flex";
    }
    if (userEmailTag) userEmailTag.textContent = user.email;
    if (proDashboard) {
      proDashboard.hidden = false;
      proDashboard.style.display = "block";
    }
    if (proCard) {
      proCard.hidden = true;
      proCard.style.display = "none";
    }
    closeModal();

    if (proWebhookInput && user.account && user.account.webhook_url) {
      proWebhookInput.value = user.account.webhook_url;
    }
    if (savedFleetCount && user.saved_assets) {
      savedFleetCount.textContent = `${user.saved_assets.length} devices saved in database`;
    }

    if (fleetAssets.length === 0 && user.saved_assets && user.saved_assets.length > 0) {
      fleetAssets = user.saved_assets.map((a) => ({
        client: a.client_name || "Default Client",
        hostname: a.hostname,
        vendor: a.vendor,
        product: a.product,
        model: a.model,
        version: a.version,
        ssl_vpn_enabled: a.ssl_vpn_enabled,
        wan_admin_exposed: a.wan_admin_exposed,
      }));
      render();
    }
  }

  function signOut() {
    currentProUser = null;
    localStorage.removeItem("patchproof_pro_user");
    if (navGuest) {
      navGuest.hidden = false;
      navGuest.style.display = "flex";
    }
    if (navUser) {
      navUser.hidden = true;
      navUser.style.display = "none";
    }
    if (proDashboard) {
      proDashboard.hidden = true;
      proDashboard.style.display = "none";
    }
    if (proCard && fleetAssets.length) {
      proCard.hidden = false;
      proCard.style.display = "flex";
    }
  }

  if (openSignInBtn) {
    openSignInBtn.addEventListener("click", openModal);
  }

  if (signInModal) {
    signInModal.addEventListener("click", (e) => {
      if (e.target === signInModal) closeModal();
    });
  }

  if (closeSignInBtn) {
    closeSignInBtn.addEventListener("click", closeModal);
  }

  if (signInForm) {
    signInForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = (signInEmail.value || "").trim().toLowerCase();
      if (!email) return;

      const submitBtn = document.getElementById("signInSubmitBtn");
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Checking...";
      }

      const ok = await verifyAndApplyProUser(email);
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = "Unlock Pro";
      }

      if (ok) {
        closeModal();
      } else {
        if (signInError) {
          signInError.innerHTML = 'This email isn’t enrolled in Pro yet. <a href="https://buy.stripe.com/fZueVcfSM5ak12zcw39bO00" target="_blank" rel="noopener" style="text-decoration: underline; font-weight: 600; color: inherit;">Please subscribe to unlock &rarr;</a> (or check the email address used at checkout).';
          signInError.hidden = false;
        }
      }
    });
  }

  if (signOutBtn) {
    signOutBtn.addEventListener("click", signOut);
  }

  if (saveWebhookBtn) {
    saveWebhookBtn.addEventListener("click", async () => {
      if (!currentProUser || !currentProUser.token) {
        webhookStatusText.textContent = "Please sign in to update settings.";
        webhookStatusText.style.color = "var(--red)";
        return;
      }
      const hook = (proWebhookInput.value || "").trim();
      saveWebhookBtn.disabled = true;
      saveWebhookBtn.textContent = "Testing...";
      webhookStatusText.textContent = "";

      try {
        const resp = await fetch(SUPABASE_FN_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${currentProUser.token}`,
          },
          body: JSON.stringify({
            token: currentProUser.token,
            webhook_url: hook,
            test_alert: true,
          }),
        });
        const data = await resp.json();
        if (data.status === "ok") {
          currentProUser.account.webhook_url = hook;
          localStorage.setItem("patchproof_pro_user", JSON.stringify(currentProUser));
          const testMsg = data.webhook_test === "delivered" ? "✓ Test alert delivered to webhook!" : `Saved (${data.webhook_test})`;
          webhookStatusText.textContent = `Webhook saved. ${testMsg}`;
          webhookStatusText.style.color = "var(--green)";
        } else {
          webhookStatusText.textContent = data.error || "Failed to save webhook";
          webhookStatusText.style.color = "var(--red)";
        }
      } catch (err) {
        webhookStatusText.textContent = `Error: ${err.message}`;
        webhookStatusText.style.color = "var(--red)";
      }

      saveWebhookBtn.disabled = false;
      saveWebhookBtn.textContent = "Save & Test Alert";
    });
  }

  if (syncFleetBtn) {
    syncFleetBtn.addEventListener("click", async () => {
      if (!currentProUser || !currentProUser.token) {
        syncFleetStatus.textContent = "Please sign in to save monitoring.";
        syncFleetStatus.style.color = "var(--red)";
        return;
      }
      if (!fleetAssets.length) {
        syncFleetStatus.textContent = "Check or drop a fleet above first before saving.";
        syncFleetStatus.style.color = "var(--amber)";
        return;
      }

      syncFleetBtn.disabled = true;
      syncFleetBtn.textContent = "Saving to database...";
      syncFleetStatus.textContent = "";

      try {
        const resp = await fetch(SUPABASE_FN_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${currentProUser.token}`,
          },
          body: JSON.stringify({
            token: currentProUser.token,
            assets: fleetAssets,
          }),
        });
        const data = await resp.json();
        if (data.status === "ok") {
          currentProUser.saved_assets = fleetAssets;
          localStorage.setItem("patchproof_pro_user", JSON.stringify(currentProUser));
          savedFleetCount.textContent = `${data.saved_devices} devices saved in database`;
          syncFleetStatus.textContent = `✓ Saved ${data.saved_devices} firewalls to daily monitoring! Next scan at 06:15 UTC.`;
          syncFleetStatus.style.color = "var(--green)";
        } else {
          syncFleetStatus.textContent = data.error || "Failed to sync fleet";
          syncFleetStatus.style.color = "var(--red)";
        }
      } catch (err) {
        syncFleetStatus.textContent = `Error: ${err.message}`;
        syncFleetStatus.style.color = "var(--red)";
      }

      syncFleetBtn.disabled = false;
      syncFleetBtn.textContent = "Save Scanned Fleet to Daily Monitoring";
    });
  }

  // Restore Pro session or handle checkout redirect
  try {
    const rawStored = localStorage.getItem("patchproof_pro_user");
    if (rawStored) {
      const parsed = JSON.parse(rawStored);
      if (parsed && parsed.token) {
        currentProUser = parsed;
        applyProUI(currentProUser);
        // Verify token with server in background to ensure subscription is still active and unexpired
        fetch(`${SUPABASE_FN_URL}?token=${encodeURIComponent(parsed.token)}`)
          .then((res) => (res.ok ? res.json() : null))
          .then((data) => {
            if (data && data.active) {
              currentProUser = {
                email: data.account.email,
                token: data.token || parsed.token,
                expires_at: data.expires_at,
                account: data.account,
                saved_assets: data.saved_assets || [],
              };
              localStorage.setItem("patchproof_pro_user", JSON.stringify(currentProUser));
              applyProUI(currentProUser);
            } else {
              signOut();
            }
          })
          .catch(() => {});
      } else if (parsed && parsed.email) {
        verifyAndApplyProUser(parsed.email);
      }
    }

    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get("subscribed") === "true") {
      funnelTrack("checkout_returned");
      if (subscribedBanner) subscribedBanner.hidden = false;
      if (!currentProUser) {
        openModal();
      }
    }
  } catch (err) {}

  // Legal Modals
  const legalModal = document.getElementById("legalModal");
  const legalModalTitle = document.getElementById("legalModalTitle");
  const legalModalBody = document.getElementById("legalModalBody");
  const closeLegalBtn = document.getElementById("closeLegalBtn");

  function openLegal(title, html) {
    if (!legalModal) return;
    legalModalTitle.textContent = title;
    legalModalBody.innerHTML = html;
    legalModal.hidden = false;
    legalModal.style.display = "flex";
  }

  function closeLegal() {
    if (!legalModal) return;
    legalModal.hidden = true;
    legalModal.style.display = "none";
  }

  if (closeLegalBtn) closeLegalBtn.addEventListener("click", closeLegal);
  if (legalModal) {
    legalModal.addEventListener("click", (e) => {
      if (e.target === legalModal) closeLegal();
    });
  }

  const openTermsBtn = document.getElementById("openTermsBtn");
  if (openTermsBtn) {
    openTermsBtn.addEventListener("click", () => {
      openLegal(
        "Terms of Service",
        `<h4>1. Scope of Service</h4>
        <p>PatchProof provides automated, deterministic vulnerability and compliance matching against official Fortinet CSAF, Cisco PSIRT, and CISA KEV feeds. PatchProof is provided as an advisory and audit utility.</p>
        <h4>2. Customer Responsibility</h4>
        <p>Network security updates carry operational risk. Customers and MSPs remain solely responsible for validating firmware compatibility, backing up device configurations, and staging firmware upgrades in accordance with vendor release notes before applying updates to production equipment.</p>
        <h4>3. Limitation of Liability</h4>
        <p>PatchProof is provided "as is" without warranty of any kind. Under no circumstances shall PatchProof be liable for network downtime, maintenance window overruns, or damages resulting from third-party vendor software defects.</p>
        <h4>4. Trademarks</h4>
        <p>Fortinet, FortiOS, Cisco, ASA, and Firepower are trademarks of their respective owners. PatchProof is independent and not endorsed by Fortinet, Inc. or Cisco Systems, Inc.</p>`
      );
    });
  }

  const openPrivacyBtn = document.getElementById("openPrivacyBtn");
  if (openPrivacyBtn) {
    openPrivacyBtn.addEventListener("click", () => {
      openLegal(
        "Privacy Policy & GDPR Compliance",
        `<h4>1. Local In-Browser Processing</h4>
        <p>The core firewall audit tool operates entirely client-side. When you drag and drop a <code>.conf</code> backup or paste configuration text, all text parsing, password stripping, and vulnerability checks execute in your browser's local memory. Network configurations, IP addresses, and firewall hostnames are never uploaded or stored on our servers.</p>
        <h4>2. Data Stored for Pro Subscribers</h4>
        <p>When you subscribe to PatchProof Pro, we store:
        <br>&bull; Your checkout email address and Stripe Customer ID (for billing and authentication).
        <br>&bull; Your alert webhook URL (Slack, Teams, or Discord).
        <br>&bull; Monitored fleet device models and firmware versions that you explicitly choose to sync.</p>
        <h4>3. Cookies and Tracking</h4>
        <p>PatchProof does not use advertising, marketing, or cross-site tracking cookies. We utilize strictly necessary browser LocalStorage solely to persist your authenticated Pro session token across browser tabs.</p>
        <h4>4. Data Deletion and GDPR Requests</h4>
        <p>Under GDPR and CCPA, you have the right to inspect, export, or permanently erase your account data. To request immediate deletion of your MSP account and saved fleet monitoring records, contact <a href="mailto:lukepreble@outlook.com">lukepreble@outlook.com</a>.</p>`
      );
    });
  }

  const openRefundBtn = document.getElementById("openRefundBtn");
  if (openRefundBtn) {
    openRefundBtn.addEventListener("click", () => {
      openLegal(
        "Terms of Sale & Refund Policy",
        `<h4>1. Subscription Pricing</h4>
        <p>PatchProof Pro is billed at $49 USD per month recurring. Subscriptions grant unlimited firewall monitoring, daily 06:15 UTC PSIRT/KEV webhook alerts, and white-label printable cyber insurance PDF reports.</p>
        <h4>2. Cancellation</h4>
        <p>You may cancel your subscription at any time with zero penalty. Cancellations take effect at the end of the current billing period, retaining full Pro access until your paid-through date.</p>
        <h4>3. 14-Day Money-Back Guarantee</h4>
        <p>If PatchProof Pro does not meet your MSP's workflow needs, email <a href="mailto:lukepreble@outlook.com">lukepreble@outlook.com</a> within 14 days of your initial purchase for a full refund—no questions asked.</p>`
      );
    });
  }

  // Attach tracking to purchase CTA links
  document.querySelectorAll('a[href*="buy.stripe.com"]').forEach((el) => {
    el.addEventListener("click", () => {
      funnelTrack("pro_checkout_clicked", { source: el.id || el.className });
    });
  });

  funnelTrack("page_view");
  loadBundle();
})();
