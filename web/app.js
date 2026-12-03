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

  const SUPABASE_BASE = "https://iwbrjogixccfpnjqicud.supabase.co/functions/v1";
  const PRO_AUTH_URL = `${SUPABASE_BASE}/pro-auth`;
  const DAILY_MONITOR_URL = `${SUPABASE_BASE}/daily-monitor`;
  const STRIPE_LINK_URL = "https://buy.stripe.com/fZueVcfSM5ak12zcw39bO00";

  let currentProUser = null;
  let activeAuthEmail = "";

  const feedMetaEl = document.getElementById("feedMeta");
  const feedMetaUserEl = document.getElementById("feedMetaUser");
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

  const navGuest = document.getElementById("navGuest");
  const navTabs = Array.from(document.querySelectorAll(".nav-tab"));
  const navWatchlistTab = document.getElementById("navWatchlistTab");
  const auditView = document.getElementById("auditView");
  const faqView = document.getElementById("faqView");
  const modeTabs = Array.from(document.querySelectorAll(".mode-tab"));
  const quickAddForm = document.getElementById("quickAddForm");
  let activeView = "audit";

  const auditErrorAlert = document.getElementById("auditErrorAlert");
  const savedFleetEmpty = document.getElementById("savedFleetEmpty");
  const footerMatrixLink = document.getElementById("footerMatrixLink");
  let lastFocusedEl = null;

  function showAuditError(msg) {
    if (!auditErrorAlert) return;
    auditErrorAlert.textContent = msg;
    auditErrorAlert.hidden = false;
  }

  function clearAuditError() {
    if (!auditErrorAlert) return;
    auditErrorAlert.textContent = "";
    auditErrorAlert.hidden = true;
  }

  function setActiveView(view, updateHash = true) {
    activeView = view;
    navTabs.forEach((t) => {
      const active = t.dataset.view === view;
      t.classList.toggle("is-active", active);
      if (active) t.setAttribute("aria-current", "page");
      else t.removeAttribute("aria-current");
    });

    if (updateHash && window.location.hash !== `#${view}`) {
      try {
        history.replaceState(null, "", `#${view}`);
      } catch (_) {}
    }

    if (view === "watchlist" && currentProUser) {
      renderSavedFleetTable(currentProUser.saved_assets || []);
    }
    if (auditView) auditView.hidden = view !== "audit";
    if (faqView) faqView.hidden = view !== "faq";
    if (proDashboard) {
      const showDash = view === "watchlist" && Boolean(currentProUser);
      proDashboard.hidden = !showDash;
      proDashboard.style.display = showDash ? "block" : "none";
    }
    if (resultsSection) {
      resultsSection.hidden = view !== "audit" || fleetAssets.length === 0;
    }
    if (proCard) {
      const showProCard = view === "audit" && !currentProUser && fleetAssets.length > 0;
      proCard.hidden = !showProCard;
      proCard.style.display = showProCard ? "flex" : "none";
    }
    if (featureMatrix) {
      const showMatrix = view === "audit" && !currentProUser;
      featureMatrix.hidden = !showMatrix;
      featureMatrix.style.display = showMatrix ? "block" : "none";
    }
  }

  navTabs.forEach((tab) => {
    tab.addEventListener("click", () => setActiveView(tab.dataset.view));
  });

  if (footerMatrixLink) {
    footerMatrixLink.addEventListener("click", (e) => {
      e.preventDefault();
      setActiveView("audit");
      if (featureMatrix) {
        featureMatrix.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  }

  window.addEventListener("hashchange", () => {
    const h = window.location.hash.replace("#", "");
    if (h === "audit" || h === "faq" || (h === "watchlist" && currentProUser)) {
      setActiveView(h, false);
    }
  });

  function switchInputMode(mode) {
    modeTabs.forEach((t) => {
      const active = t.dataset.mode === mode;
      t.classList.toggle("is-active", active);
      t.setAttribute("aria-selected", String(active));
    });
    if (dropArea) dropArea.hidden = mode !== "config";
    if (quickAddForm) quickAddForm.hidden = mode !== "single";
    clearAuditError();
  }

  modeTabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => switchInputMode(tab.dataset.mode));
    tab.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const nextIdx = (idx + (e.key === "ArrowRight" ? 1 : -1) + modeTabs.length) % modeTabs.length;
        modeTabs[nextIdx].focus();
        switchInputMode(modeTabs[nextIdx].dataset.mode);
      }
    });
  });
  const navUser = document.getElementById("navUser");
  const userEmailTag = document.getElementById("userEmailTag");
  const proDashboard = document.getElementById("proDashboard");
  const proCompanyInput = document.getElementById("proCompanyInput");
  const saveCompanyBtn = document.getElementById("saveCompanyBtn");
  const proWebhookInput = document.getElementById("proWebhookInput");
  const saveWebhookBtn = document.getElementById("saveWebhookBtn");
  const testWebhookBtn = document.getElementById("testWebhookBtn");
  const webhookStatusText = document.getElementById("webhookStatusText");
  const channelConnBadge = document.getElementById("channelConnBadge");
  const oauthConnectRow = document.getElementById("oauthConnectRow");
  const oauthConnectBtn = document.getElementById("oauthConnectBtn");
  const oauthConnectIcon = document.getElementById("oauthConnectIcon");
  const oauthConnectLabel = document.getElementById("oauthConnectLabel");
  const manualWebhookDrawer = document.getElementById("manualWebhookDrawer");
  const manualWebhookSummary = document.getElementById("manualWebhookSummary");
  const channelTabs = Array.from(document.querySelectorAll(".channel-tab"));
  const syncFleetBtn = document.getElementById("syncFleetBtn");
  const runMonitorNowBtn = document.getElementById("runMonitorNowBtn");
  const syncFleetStatus = document.getElementById("syncFleetStatus");
  const savedFleetCount = document.getElementById("savedFleetCount");
  const lastScanMeta = document.getElementById("lastScanMeta");
  const pendingAuditBanner = document.getElementById("pendingAuditBanner");
  const pendingAuditText = document.getElementById("pendingAuditText");
  const savedFleetTableWrap = document.getElementById("savedFleetTableWrap");
  const savedFleetBody = document.getElementById("savedFleetBody");
  const accountMenuBtn = document.getElementById("accountMenuBtn");
  const accountMenu = document.getElementById("accountMenu");
  const manageBillingBtn = document.getElementById("manageBillingBtn");
  const openDangerModalBtn = document.getElementById("openDangerModalBtn");
  const dangerModal = document.getElementById("dangerModal");
  const closeDangerBtn = document.getElementById("closeDangerBtn");
  const cancelDangerBtn = document.getElementById("cancelDangerBtn");
  const deleteDataBtn = document.getElementById("deleteDataBtn");
  const featureMatrix = document.getElementById("featureMatrix");
  const matrixGuestFooter = document.getElementById("matrixGuestFooter");
  const matrixProFooter = document.getElementById("matrixProFooter");
  const footerProductCol = document.getElementById("footerProductCol");
  const footerProLink = document.getElementById("footerProLink");
  const faqProSales = document.getElementById("faqProSales");

  const signInModal = document.getElementById("signInModal");
  const modalTitle = document.getElementById("modalTitle");
  const openSignInBtn = document.getElementById("openSignInBtn");
  const closeSignInBtn = document.getElementById("closeSignInBtn");
  const signInError = document.getElementById("signInError");
  const signOutBtn = document.getElementById("signOutBtn");

  const authStepEmail = document.getElementById("authStepEmail");
  const authStepSetup = document.getElementById("authStepSetup");
  const authStepPassword = document.getElementById("authStepPassword");
  const authStepReset = document.getElementById("authStepReset");
  const signInEmail = document.getElementById("signInEmail");

  function funnelTrack(step, payload = {}) {
    try {
      const detail = { step, timestamp: new Date().toISOString(), ...payload };
      window.dispatchEvent(new CustomEvent("patchproof:funnel", { detail }));
      if (window.dataLayer && Array.isArray(window.dataLayer)) {
        window.dataLayer.push({ event: "patchproof_" + step, ...payload });
      }
    } catch (_) {}
  }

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
    return cut + "…";
  }

  async function loadBundle() {
    try {
      const resp = await fetch("data/advisories.json", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      bundle = await resp.json();
      const c = bundle.counts || {};
      const dateStr = (bundle.generated_at || "").slice(0, 10) || "unknown";
      const total = c.total_advisories ?? (bundle.advisories ? bundle.advisories.length : 0);
      const kev = c.kev_advisories ?? 0;
      const label = `${total} advisories / ${kev} KEV (${dateStr})`;
      if (feedMetaEl) feedMetaEl.textContent = label;
      if (feedMetaUserEl) feedMetaUserEl.textContent = label;
      if (fleetAssets.length) render();
    } catch (err) {
      console.warn("Could not refresh advisory catalog live:", err);
      if (feedMetaEl) feedMetaEl.textContent = "Advisory catalog unavailable";
      if (feedMetaUserEl) feedMetaUserEl.textContent = "Advisory catalog unavailable";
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
      parts.push("Config not attached. Verify manually whether SSL-VPN or WAN admin is open.");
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
    const kevPill = m.is_kev ? '<span class="pill pill-kev">Actively exploited (KEV)</span>' : "";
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
    updateClearButtonState();

    const companyName = (currentProUser && currentProUser.account && currentProUser.account.company_name) || "";
    const printTitle = document.getElementById("printTitle");
    if (printTitle) {
      printTitle.textContent = companyName
        ? `${companyName}: Firewall Firmware & CISA KEV Compliance Report`
        : "Firewall Firmware & CISA KEV Compliance Report";
    }
    const printMeta = document.getElementById("printMeta");
    if (printMeta) {
      printMeta.textContent = `Generated ${evalRes.evaluated_at} · Catalog ${evalRes.advisory_bundle_generated_at} · ${resultsSummary.textContent}`;
    }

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
          ? `; <a href="${esc(upg.upgrade_tool_url)}" target="_blank" rel="noopener">verify intermediate hops in vendor tool &nearr;</a>`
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
        clearAuditError();
        fleetAssets.unshift(parsed);
        render();
        return;
      }
      showAuditError("No firmware version found. The pasted config is missing a FortiOS #config-version header or Cisco show version line. Paste the full config header or switch to Single Firmware.");
      return;
    }

    const csvAssets = Core.parseFleetCsv(text);
    if (csvAssets.length) {
      clearAuditError();
      sanitizedDrawer.hidden = true;
      fleetAssets = fleetAssets.concat(csvAssets);
      render();
      return;
    }

    showAuditError("Could not read this file or text. It does not match a FortiGate/Cisco config or a CSV with a version column. Check your CSV headers or use Single Firmware.");
  }

  // Quick 1-line check listener
  if (quickAddForm) {
    quickAddForm.addEventListener("submit", (e) => {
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
  }

  function updateClearButtonState() {
    if (!clearBtn) return;
    const hasInput = Boolean(bulkInput && bulkInput.value.trim());
    const hasFleet = fleetAssets.length > 0;
    const canClear = hasInput || hasFleet;
    clearBtn.disabled = !canClear;
    clearBtn.title = canClear ? "Clear pasted text and scan results" : "Nothing to clear";
  }

  if (bulkInput) {
    bulkInput.addEventListener("input", () => {
      if (checkBulkBtn) checkBulkBtn.hidden = !bulkInput.value.trim();
      updateClearButtonState();
    });
  }

  if (checkBulkBtn) {
    checkBulkBtn.addEventListener("click", () => {
      processBulkText(bulkInput.value);
    });
  }

  const MAX_FILE_SIZE = 5 * 1024 * 1024;
  const ALLOWED_EXTS = [".csv", ".conf", ".txt", ".cfg", ".log"];

  function validateFile(file) {
    if (!file) return false;
    if (file.size > MAX_FILE_SIZE) {
      showAuditError(`File too large (${(file.size / (1024 * 1024)).toFixed(1)} MB). Maximum allowed size is 5 MB.`);
      return false;
    }
    const name = (file.name || "").toLowerCase();
    if (!ALLOWED_EXTS.some((ext) => name.endsWith(ext))) {
      showAuditError("Unsupported file type. Upload a .conf, .cfg, .txt, .csv, or .log file.");
      return false;
    }
    return true;
  }

  const fileInput = document.getElementById("fileInput");
  if (fileInput) {
    fileInput.addEventListener("change", (e) => {
      const file = e.target.files[0];
      if (!validateFile(file)) {
        fileInput.value = "";
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        bulkInput.value = String(reader.result || "");
        if (checkBulkBtn) checkBulkBtn.hidden = false;
        updateClearButtonState();
        processBulkText(bulkInput.value);
        fileInput.value = "";
      };
      reader.readAsText(file);
    });
  }

  if (dropArea) {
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
        if (checkBulkBtn) checkBulkBtn.hidden = false;
        processBulkText(bulkInput.value);
      };
      reader.readAsText(file);
    });
  }

  const loadSampleBtn = document.getElementById("loadSampleBtn");
  if (loadSampleBtn) {
    loadSampleBtn.addEventListener("click", () => {
      sanitizedDrawer.hidden = true;
      fleetAssets = Core.parseFleetCsv(SAMPLE_CSV);
      funnelTrack("sample_loaded", { devices: fleetAssets.length });
      render();
    });
  }

  const clearBtn = document.getElementById("clearBtn");
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      fleetAssets = [];
      if (bulkInput) bulkInput.value = "";
      if (checkBulkBtn) checkBulkBtn.hidden = true;
      if (sanitizedDrawer) sanitizedDrawer.hidden = true;
      clearAuditError();
      render();
      updateClearButtonState();
    });
  }

  function exportAuditCsv() {
    if (!fleetAssets.length) return;
    const evalRes = Core.evaluateFleet(fleetAssets, bundle || { advisories: [] });
    const devices = evalRes.devices || [];
    const dateStr = new Date().toISOString().slice(0, 10);

    const headers = [
      "Client",
      "Hostname",
      "Vendor",
      "Model",
      "Current Firmware",
      "Risk Tier",
      "Active KEV Exploits",
      "Config Exposure",
      "Safe Target Firmware",
      "Upgrade Guidance",
      "Matched CVEs"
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
      const targetVer = up.target_version || "Up to date";
      const upNote = up.note || (d.matched_count === 0 ? "Firmware matches no active CVEs" : "");
      const kevCves = (d.matches || []).filter((m) => m.is_kev).map((m) => m.cve_id);
      const allCves = (d.matches || []).map((m) => m.cve_id + (m.is_kev ? " (KEV)" : ""));

      let exposureStr = "None";
      if (d.exposed_count > 0) {
        const reasons = (d.matches || [])
          .filter((m) => m.exposure_status === "EXPOSED")
          .map((m) => m.exposure_reason)
          .filter(Boolean);
        exposureStr = reasons.length ? `Exposed: ${reasons[0]}` : "Exposed in config";
      } else if (d.ssl_vpn_enabled === false) {
        exposureStr = "Mitigated (SSL-VPN Disabled)";
      }

      return [
        d.client || "Default Client",
        d.hostname || "firewall",
        d.vendor || "",
        d.model || "",
        d.version || "",
        d.risk_tier || "PASS",
        d.kev_count > 0 ? `${d.kev_count} (${kevCves.join(", ")})` : "0",
        exposureStr,
        targetVer,
        upNote,
        allCves.join("; ")
      ].map(csvCell).join(",");
    });

    const csvContent = "\uFEFF" + [headers.map(csvCell).join(","), ...rows].join("\r\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `patchproof-firewall-audit-${dateStr}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    funnelTrack("audit_csv_exported", { devices: devices.length });
  }

  const downloadCsvBtn = document.getElementById("downloadCsvBtn");
  if (downloadCsvBtn) {
    downloadCsvBtn.addEventListener("click", exportAuditCsv);
  }

  const printBtn = document.getElementById("printBtn");
  if (printBtn) {
    printBtn.addEventListener("click", () => {
      funnelTrack("audit_printed");
      window.print();
    });
  }

  // =========================================================================
  // Pro Authentication & Workspace Logic
  // =========================================================================
  function showAuthStep(step) {
    if (signInError) {
      signInError.hidden = true;
      signInError.textContent = "";
    }
    if (authStepEmail) authStepEmail.hidden = step !== "email";
    if (authStepSetup) authStepSetup.hidden = step !== "setup";
    if (authStepPassword) authStepPassword.hidden = step !== "password";
    if (authStepReset) authStepReset.hidden = step !== "reset";

    if (modalTitle) {
      if (step === "setup") modalTitle.textContent = "Secure Your Pro Account";
      else if (step === "reset") modalTitle.textContent = "Reset Pro Password";
      else modalTitle.textContent = "Sign in to PatchProof Pro";
    }
  }

  function openModal(initialStep = "email") {
    if (!signInModal) return;
    lastFocusedEl = document.activeElement;
    showAuthStep(initialStep);
    signInModal.hidden = false;
    signInModal.style.display = "flex";
    if (initialStep === "email" && signInEmail) signInEmail.focus();
  }

  function closeModal() {
    if (!signInModal) return;
    signInModal.hidden = true;
    signInModal.style.display = "none";
    if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
      lastFocusedEl.focus();
      lastFocusedEl = null;
    }
  }

  function showAuthError(msg, isHtml = false) {
    if (!signInError) return;
    if (isHtml) signInError.innerHTML = msg;
    else signInError.textContent = msg;
    signInError.hidden = false;
  }

  function formatLocalCronTime() {
    try {
      const utcCron = new Date(Date.UTC(2026, 0, 1, 6, 30));
      return utcCron.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
    } catch (_) {
      return "";
    }
  }

  function formatScanMeta(data) {
    const acc = data.account || {};
    const saved = data.saved_assets || [];
    const localTime = formatLocalCronTime();
    const sched = localTime ? `Daily at 06:30 UTC (${localTime})` : "Daily at 06:30 UTC";

    if (saved.length === 0) return sched;

    const hist = data.recent_history && data.recent_history[0];
    if (hist) {
      const dt = new Date(hist.created_at).toLocaleString();
      return `${sched} · Last checked ${dt}`;
    }
    if (acc.last_monitored_at) {
      return `${sched} · Last checked ${new Date(acc.last_monitored_at).toLocaleString()}`;
    }
    return sched;
  }

  function renderSavedFleetTable(savedAssets) {
    const assets = Array.isArray(savedAssets) ? savedAssets : [];
    if (savedFleetCount) {
      savedFleetCount.textContent = `${assets.length} ${assets.length === 1 ? "device" : "devices"} saved`;
    }
    if (runMonitorNowBtn) {
      const hasDevices = assets.length > 0;
      runMonitorNowBtn.disabled = !hasDevices;
      runMonitorNowBtn.title = hasDevices
        ? "Run cloud CVE check across saved devices now"
        : "Add at least one device from Audit to run a check";
    }
    if (pendingAuditBanner) {
      const hasPending = fleetAssets.length > 0;
      pendingAuditBanner.hidden = !hasPending;
      if (pendingAuditText && hasPending) {
        pendingAuditText.textContent = `${fleetAssets.length} ${fleetAssets.length === 1 ? "device" : "devices"} ready from your last audit`;
      }
    }
    if (!savedFleetTableWrap || !savedFleetBody) return;
    if (savedFleetEmpty) savedFleetEmpty.hidden = assets.length > 0;
    if (assets.length === 0) {
      savedFleetTableWrap.hidden = true;
      savedFleetBody.innerHTML = "";
      return;
    }
    savedFleetTableWrap.hidden = false;
    savedFleetBody.innerHTML = assets.map((a) => {
      const flags = [];
      if (a.ssl_vpn_enabled) flags.push("SSL-VPN");
      if (a.wan_admin_exposed) flags.push("WAN Admin");
      return `
        <tr>
          <td><strong>${esc(a.hostname || "firewall")}</strong></td>
          <td>${esc(a.client_name || "Default Client")}</td>
          <td>${esc(a.model || a.product || "")}</td>
          <td><code>${esc(a.version || "")}</code></td>
          <td>${esc(flags.length ? flags.join(", ") : "None")}</td>
        </tr>
      `;
    }).join("");
  }

  function applyProUI(data) {
    currentProUser = data;
    localStorage.setItem("patchproof_pro_user", JSON.stringify(data));

    if (navGuest) {
      navGuest.hidden = true;
      navGuest.style.display = "none";
    }
    if (navUser) {
      navUser.hidden = false;
      navUser.style.display = "flex";
    }
    if (userEmailTag && data.account) {
      userEmailTag.textContent = data.account.email;
    }
    if (navWatchlistTab) navWatchlistTab.hidden = false;
    setActiveView(activeView === "faq" ? "faq" : activeView);
    if (proCard) {
      proCard.hidden = true;
      proCard.style.display = "none";
    }
    if (featureMatrix) {
      featureMatrix.hidden = true;
      featureMatrix.style.display = "none";
    }
    if (matrixGuestFooter) {
      matrixGuestFooter.hidden = true;
      matrixGuestFooter.style.display = "none";
    }
    if (matrixProFooter) {
      matrixProFooter.hidden = true;
      matrixProFooter.style.display = "none";
    }
    if (footerProductCol) {
      footerProductCol.hidden = true;
      footerProductCol.style.display = "none";
    }
    if (footerProLink) {
      footerProLink.hidden = true;
    }
    if (footerMatrixLink) {
      footerMatrixLink.hidden = true;
    }
    if (faqProSales) {
      faqProSales.hidden = true;
    }

    if (proCompanyInput && data.account) {
      proCompanyInput.value = data.account.company_name || "";
    }
    if (proWebhookInput && data.account) {
      proWebhookInput.value = data.account.webhook_url || "";
    }
    syncChannelUI(data.account && data.account.webhook_url ? data.account.webhook_url : "");
    renderSavedFleetTable(data.saved_assets || []);
    if (lastScanMeta) {
      lastScanMeta.textContent = formatScanMeta(data);
    }

    if (fleetAssets.length === 0 && data.saved_assets && data.saved_assets.length > 0) {
      fleetAssets = data.saved_assets.map((a) => ({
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
    } else if (fleetAssets.length > 0) {
      render();
    }

    funnelTrack("pro_active", { email: data.account && data.account.email });
    closeModal();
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
    if (navWatchlistTab) navWatchlistTab.hidden = true;
    setActiveView("audit");
    if (featureMatrix) {
      featureMatrix.hidden = false;
      featureMatrix.style.display = "block";
    }
    if (matrixGuestFooter) {
      matrixGuestFooter.hidden = false;
      matrixGuestFooter.style.display = "flex";
    }
    if (matrixProFooter) {
      matrixProFooter.hidden = true;
      matrixProFooter.style.display = "none";
    }
    if (footerProductCol) {
      footerProductCol.hidden = false;
      footerProductCol.style.display = "inline-flex";
    }
    if (footerProLink) {
      footerProLink.hidden = false;
    }
    if (footerMatrixLink) {
      footerMatrixLink.hidden = false;
    }
    if (faqProSales) {
      faqProSales.hidden = false;
    }
    if (proCard && fleetAssets.length) {
      proCard.hidden = false;
      proCard.style.display = "flex";
    }
  }

  if (openSignInBtn) openSignInBtn.addEventListener("click", () => openModal("email"));
  if (closeSignInBtn) closeSignInBtn.addEventListener("click", closeModal);
  if (signInModal) {
    signInModal.addEventListener("click", (e) => {
      if (e.target === signInModal) closeModal();
    });
  }
  if (signOutBtn) signOutBtn.addEventListener("click", signOut);

  // Step 1: Check Email
  if (authStepEmail) {
    authStepEmail.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = (signInEmail.value || "").trim().toLowerCase();
      if (!email) return;

      const btn = document.getElementById("checkEmailBtn");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Checking...";
      }

      try {
        const resp = await fetch(PRO_AUTH_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "check_email", email }),
        });
        const data = await resp.json();

        if (!resp.ok) {
          showAuthError(data.error || "Unable to verify email.");
        } else if (!data.active) {
          showAuthError(
            `This email isn't enrolled in Pro yet. <a href="${STRIPE_LINK_URL}" target="_blank" rel="noopener" style="text-decoration:underline;font-weight:600;color:inherit;">Subscribe to unlock &rarr;</a> (or check for typos).`,
            true
          );
        } else {
          activeAuthEmail = email;
          if (data.needs_password_setup) {
            const disp = document.getElementById("setupEmailDisplay");
            if (disp) disp.textContent = email;
            showAuthStep("setup");
            const pwEl = document.getElementById("setupPassword");
            if (pwEl) pwEl.focus();
          } else {
            const disp = document.getElementById("loginEmailDisplay");
            if (disp) disp.textContent = email;
            showAuthStep("password");
            const pwEl = document.getElementById("loginPassword");
            if (pwEl) pwEl.focus();
          }
        }
      } catch (err) {
        showAuthError("Network error checking subscription.");
      }

      if (btn) {
        btn.disabled = false;
        btn.textContent = "Continue";
      }
    });
  }

  // Step 2: Setup Password
  if (authStepSetup) {
    authStepSetup.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = document.getElementById("setupPassword").value;
      const pw2 = document.getElementById("setupPasswordConfirm").value;
      if (pw !== pw2) {
        showAuthError("Passwords do not match.");
        return;
      }

      const btn = document.getElementById("setupPwBtn");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Activating...";
      }

      try {
        const resp = await fetch(PRO_AUTH_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "setup_password", email: activeAuthEmail, password: pw }),
        });
        const data = await resp.json();
        if (resp.ok && data.active) {
          applyProUI(data);
        } else {
          showAuthError(data.error || "Unable to activate account.");
        }
      } catch (_) {
        showAuthError("Network error activating account.");
      }

      if (btn) {
        btn.disabled = false;
        btn.textContent = "Activate Workspace";
      }
    });
  }

  // Step 3: Password Login
  if (authStepPassword) {
    authStepPassword.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = document.getElementById("loginPassword").value;
      const btn = document.getElementById("loginSubmitBtn");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Signing in...";
      }

      try {
        const resp = await fetch(PRO_AUTH_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "login", email: activeAuthEmail, password: pw }),
        });
        const data = await resp.json();
        if (resp.ok && data.active) {
          applyProUI(data);
        } else {
          showAuthError(data.error || "Invalid email or password.");
        }
      } catch (_) {
        showAuthError("Network error signing in.");
      }

      if (btn) {
        btn.disabled = false;
        btn.textContent = "Sign in";
      }
    });
  }

  // Step 4: Billing-Verified Password Reset
  if (authStepReset) {
    authStepReset.addEventListener("submit", async (e) => {
      e.preventDefault();
      const verificationRef = (document.getElementById("resetVerifyRef").value || "").trim();
      const newPassword = document.getElementById("resetNewPassword").value;
      const btn = document.getElementById("resetSubmitBtn");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Verifying...";
      }

      try {
        const resp = await fetch(PRO_AUTH_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            action: "reset_password",
            email: activeAuthEmail,
            verification_ref: verificationRef,
            new_password: newPassword,
          }),
        });
        const data = await resp.json();
        if (resp.ok && data.active) {
          applyProUI(data);
        } else {
          showAuthError(data.error || "Verification failed.");
        }
      } catch (_) {
        showAuthError("Network error resetting password.");
      }

      if (btn) {
        btn.disabled = false;
        btn.textContent = "Reset Password & Sign In";
      }
    });
  }

  const backFromSetupBtn = document.getElementById("backFromSetupBtn");
  if (backFromSetupBtn) backFromSetupBtn.addEventListener("click", () => showAuthStep("email"));
  const backFromLoginBtn = document.getElementById("backFromLoginBtn");
  if (backFromLoginBtn) backFromLoginBtn.addEventListener("click", () => showAuthStep("email"));
  const openResetStepBtn = document.getElementById("openResetStepBtn");
  if (openResetStepBtn) {
    openResetStepBtn.addEventListener("click", () => {
      const disp = document.getElementById("resetEmailDisplay");
      if (disp) disp.textContent = activeAuthEmail;
      showAuthStep("reset");
    });
  }
  const backToLoginBtn = document.getElementById("backToLoginBtn");
  if (backToLoginBtn) backToLoginBtn.addEventListener("click", () => showAuthStep("password"));

  const CHANNEL_GUIDES = {
    slack: {
      label: "Slack",
      cta: "Add to Slack",
      placeholder: "https://hooks.slack.com/services/...",
    },
    discord: {
      label: "Discord",
      cta: "Add to Discord",
      placeholder: "https://discord.com/api/webhooks/...",
    },
    teams: {
      label: "Microsoft Teams",
      cta: "Connect Teams",
      placeholder: "https://prod-xx.westus.logic.azure.com/...",
    },
  };

  let activeChannel = "slack";

  function detectChannelFromUrl(url) {
    const u = (url || "").trim().toLowerCase();
    if (!u) return null;
    if (u.includes("hooks.slack.com")) return "slack";
    if (u.includes("discord.com/api/webhooks") || u.includes("discordapp.com/api/webhooks")) return "discord";
    if (u.includes("logic.azure.com") || u.includes("powerplatform.com") || u.includes("webhook.office.com") || u.includes("office.com/webhook")) return "teams";
    return null;
  }

  const CHANNEL_BUTTON_ICONS = {
    slack: `<svg width="14" height="14" viewBox="0 0 256 256" fill="none"><path d="M53.84 161.32C53.84 176.15 41.85 188.14 27.02 188.14C12.19 188.14 0.2 176.15 0.2 161.32C0.2 146.49 12.19 134.5 27.02 134.5H53.84V161.32ZM67.25 161.32C67.25 146.49 79.24 134.5 94.07 134.5C108.9 134.5 120.89 146.49 120.89 161.32V228.37C120.89 243.2 108.9 255.19 94.07 255.19C79.24 255.19 67.25 243.2 67.25 228.37V161.32Z" fill="currentColor"/><path d="M94.07 53.64C79.24 53.64 67.25 41.65 67.25 26.82C67.25 11.99 79.24 0 94.07 0C108.9 0 120.89 11.99 120.89 26.82V53.64H94.07ZM94.07 67.25C108.9 67.25 120.89 79.24 120.89 94.07C120.89 108.9 108.9 120.89 94.07 120.89H26.82C11.99 120.89 0 108.9 0 94.07C0 79.24 11.99 67.25 26.82 67.25H94.07Z" fill="currentColor"/><path d="M201.55 94.07C201.55 79.24 213.54 67.25 228.37 67.25C243.2 67.25 255.19 79.24 255.19 94.07C255.19 108.9 243.2 120.89 228.37 120.89H201.55V94.07ZM188.14 94.07C188.14 108.9 176.15 120.89 161.32 120.89C146.49 120.89 134.5 108.9 134.5 94.07V26.82C134.5 11.99 146.49 0 161.32 0C176.15 0 188.14 11.99 188.14 26.82V94.07Z" fill="currentColor"/><path d="M161.32 201.55C176.15 201.55 188.14 213.54 188.14 228.37C188.14 243.2 176.15 255.19 161.32 255.19C146.49 255.19 134.5 243.2 134.5 228.37V201.55H161.32ZM161.32 188.14C146.49 188.14 134.5 176.15 134.5 161.32C134.5 146.49 146.49 134.5 161.32 134.5H228.57C243.4 134.5 255.39 146.49 255.39 161.32C255.39 176.15 243.4 188.14 228.57 188.14H161.32Z" fill="currentColor"/></svg>`,
    discord: `<svg width="16" height="13" viewBox="0 0 256 199" fill="none"><path d="M216.86 16.6C200.29 8.84 182.57 3.21 164.04 0C161.77 4.11 159.11 9.65 157.28 14.05C137.58 11.09 118.07 11.09 98.74 14.05C96.91 9.65 94.19 4.11 91.9 0C73.35 3.21 55.61 8.86 39.04 16.64C5.62 67.15 -3.44 116.4 1.09 164.96C23.26 181.51 44.74 191.57 65.86 198.15C71.08 190.97 75.73 183.34 79.74 175.3C72.1 172.4 64.8 168.82 57.89 164.67C59.72 163.31 61.51 161.89 63.24 160.43C105.37 180.13 151.14 180.13 192.76 160.43C194.51 161.89 196.3 163.31 198.11 164.67C191.18 168.84 183.86 172.42 176.22 175.32C180.23 183.34 184.86 190.99 190.1 198.17C211.24 191.59 232.74 181.53 254.91 164.96C260.23 108.67 245.83 59.87 216.86 16.6ZM85.47 135.1C72.83 135.1 62.46 123.29 62.46 108.92C62.46 94.54 72.61 82.71 85.47 82.71C98.34 82.71 108.71 94.52 108.49 108.92C108.51 123.29 98.34 135.1 85.47 135.1ZM170.53 135.1C157.88 135.1 147.51 123.29 147.51 108.92C147.51 94.54 157.66 82.71 170.53 82.71C183.39 82.71 193.76 94.52 193.54 108.92C193.54 123.29 183.39 135.1 170.53 135.1Z" fill="currentColor"/></svg>`,
  };

  function isValidWebhookForChannel(url, channelKey) {
    const u = (url || "").trim().toLowerCase();
    if (!/^https:\/\//.test(u)) return false;
    if (channelKey === "slack") return u.includes("hooks.slack.com");
    if (channelKey === "discord") return u.includes("discord.com/api/webhooks") || u.includes("discordapp.com/api/webhooks");
    if (channelKey === "teams") return u.includes("logic.azure.com") || u.includes("powerplatform.com") || u.includes("webhook.office.com") || u.includes("office.com/webhook");
    return false;
  }

  function updateTestWebhookGate() {
    if (!testWebhookBtn) return;
    const raw = (proWebhookInput ? proWebhookInput.value : "").trim();
    const valid = isValidWebhookForChannel(raw, activeChannel);
    testWebhookBtn.disabled = !valid;
    testWebhookBtn.title = valid
      ? "Save and send a test payload"
      : `Enter a valid ${CHANNEL_GUIDES[activeChannel].label} HTTPS webhook URL first`;
  }

  function applyChannelGuide(channelKey) {
    activeChannel = CHANNEL_GUIDES[channelKey] ? channelKey : "slack";
    const g = CHANNEL_GUIDES[activeChannel];
    channelTabs.forEach((btn) => {
      const isActive = btn.dataset.channel === activeChannel;
      btn.classList.toggle("is-active", isActive);
      btn.setAttribute("aria-pressed", String(isActive));
    });
    if (proWebhookInput) proWebhookInput.placeholder = g.placeholder;

    const supportsOAuth = activeChannel === "slack" || activeChannel === "discord";
    if (oauthConnectRow) oauthConnectRow.hidden = !supportsOAuth;
    if (oauthConnectIcon && supportsOAuth) {
      oauthConnectIcon.innerHTML = CHANNEL_BUTTON_ICONS[activeChannel] || "";
    }
    if (oauthConnectLabel && supportsOAuth) {
      oauthConnectLabel.textContent = g.cta;
    }
    if (manualWebhookSummary) {
      manualWebhookSummary.textContent = supportsOAuth ? "Or enter an incoming webhook URL" : "Or enter a Teams workflow URL";
    }
    updateTestWebhookGate();
  }

  if (proWebhookInput) {
    proWebhookInput.addEventListener("input", updateTestWebhookGate);
  }

  function syncChannelUI(savedUrl) {
    const detected = detectChannelFromUrl(savedUrl);
    if (detected) applyChannelGuide(detected);
    else applyChannelGuide(activeChannel);

    if (!channelConnBadge) return;
    if (savedUrl && /^https:\/\//i.test(savedUrl.trim())) {
      const name = detected ? CHANNEL_GUIDES[detected].label : "Webhook";
      channelConnBadge.textContent = `Connected (${name})`;
      channelConnBadge.classList.add("is-connected");
    } else {
      channelConnBadge.textContent = "Not connected";
      channelConnBadge.classList.remove("is-connected");
    }
  }

  channelTabs.forEach((btn) => {
    btn.addEventListener("click", () => applyChannelGuide(btn.dataset.channel));
  });

  if (oauthConnectBtn) {
    oauthConnectBtn.addEventListener("click", async () => {
      if (!currentProUser || !currentProUser.token) return;
      const provider = activeChannel === "discord" ? "discord" : "slack";
      const prevLabel = oauthConnectLabel ? oauthConnectLabel.textContent : oauthConnectBtn.textContent;
      oauthConnectBtn.disabled = true;
      if (oauthConnectLabel) oauthConnectLabel.textContent = "Redirecting...";
      webhookStatusText.textContent = "";

      try {
        const resp = await fetch(PRO_AUTH_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${currentProUser.token}`,
          },
          body: JSON.stringify({ action: "oauth_start", provider }),
        });
        const data = await resp.json();
        if (resp.ok && data.url) {
          window.location.href = data.url;
          return;
        }
        webhookStatusText.textContent = data.error || `Unable to start ${provider} OAuth.`;
        webhookStatusText.style.color = data.unconfigured ? "var(--amber)" : "var(--red)";
        if (data.unconfigured && manualWebhookDrawer) {
          manualWebhookDrawer.open = true;
        }
      } catch (err) {
        webhookStatusText.textContent = `Error: ${err.message}`;
        webhookStatusText.style.color = "var(--red)";
      }

      oauthConnectBtn.disabled = false;
      if (oauthConnectLabel) oauthConnectLabel.textContent = prevLabel;
    });
  }

  async function saveWebhookSettings(sendTest) {
    if (!currentProUser || !currentProUser.token) return;
    const hook = (proWebhookInput.value || "").trim();
    const detected = detectChannelFromUrl(hook);
    if (detected) applyChannelGuide(detected);

    const companyName = (proCompanyInput ? proCompanyInput.value : "").trim();
    if (saveWebhookBtn) saveWebhookBtn.disabled = true;
    if (testWebhookBtn) testWebhookBtn.disabled = true;
    webhookStatusText.textContent = sendTest ? "Sending test payload..." : "Saving...";
    webhookStatusText.style.color = "var(--text-muted)";

    try {
      const resp = await fetch(PRO_AUTH_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${currentProUser.token}`,
        },
        body: JSON.stringify({
          action: "save_settings",
          company_name: companyName,
          webhook_url: hook,
          test_alert: Boolean(sendTest && hook),
        }),
      });
      const data = await resp.json();
      if (resp.ok && data.status === "ok") {
        currentProUser.account.webhook_url = hook;
        currentProUser.account.company_name = companyName;
        localStorage.setItem("patchproof_pro_user", JSON.stringify(currentProUser));
        syncChannelUI(hook);
        render();
        if (sendTest && hook) {
          const chName = detected ? CHANNEL_GUIDES[detected].label : "Webhook";
          webhookStatusText.textContent = data.webhook_test === "delivered"
            ? `${chName} saved. Test payload delivered.`
            : `${chName} saved (response: ${data.webhook_test}).`;
        } else {
          webhookStatusText.textContent = hook ? "Webhook URL saved." : "Settings saved.";
        }
        webhookStatusText.style.color = "var(--green)";
      } else {
        webhookStatusText.textContent = data.error || "Failed to save settings";
        webhookStatusText.style.color = "var(--red)";
      }
    } catch (err) {
      webhookStatusText.textContent = `Error: ${err.message}`;
      webhookStatusText.style.color = "var(--red)";
    }

    if (saveWebhookBtn) saveWebhookBtn.disabled = false;
    updateTestWebhookGate();
  }

  if (saveCompanyBtn) {
    saveCompanyBtn.addEventListener("click", () => saveWebhookSettings(false));
  }
  if (saveWebhookBtn) {
    saveWebhookBtn.addEventListener("click", () => saveWebhookSettings(false));
  }
  if (testWebhookBtn) {
    testWebhookBtn.addEventListener("click", () => saveWebhookSettings(true));
  }

  // Save Scanned Fleet to Daily Monitoring
  if (syncFleetBtn) {
    syncFleetBtn.addEventListener("click", async () => {
      if (!currentProUser || !currentProUser.token) return;
      if (!fleetAssets.length) {
        syncFleetStatus.textContent = "Add or drop a fleet below first before saving.";
        syncFleetStatus.style.color = "var(--amber)";
        return;
      }

      const companyName = (proCompanyInput ? proCompanyInput.value : "").trim();
      syncFleetBtn.disabled = true;
      syncFleetBtn.textContent = "Saving...";
      syncFleetStatus.textContent = "";

      try {
        const resp = await fetch(PRO_AUTH_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${currentProUser.token}`,
          },
          body: JSON.stringify({
            action: "save_settings",
            company_name: companyName,
            assets: fleetAssets,
          }),
        });
        const data = await resp.json();
        if (resp.ok && data.status === "ok") {
          currentProUser.account.company_name = companyName;
          currentProUser.saved_assets = fleetAssets.map((a) => ({
            client_name: a.client,
            hostname: a.hostname,
            vendor: a.vendor,
            product: a.product,
            model: a.model,
            version: a.version,
            ssl_vpn_enabled: a.ssl_vpn_enabled,
            wan_admin_exposed: a.wan_admin_exposed,
          }));
          localStorage.setItem("patchproof_pro_user", JSON.stringify(currentProUser));
          renderSavedFleetTable(currentProUser.saved_assets);
          if (lastScanMeta) lastScanMeta.textContent = formatScanMeta(currentProUser);
          syncFleetStatus.textContent = `Saved ${data.saved_devices} firewalls to Watchlist.`;
          syncFleetStatus.style.color = "var(--green)";
          funnelTrack("pro_fleet_saved", { count: data.saved_devices });
        } else {
          syncFleetStatus.textContent = data.error || "Failed to sync fleet";
          syncFleetStatus.style.color = "var(--red)";
        }
      } catch (err) {
        syncFleetStatus.textContent = `Error: ${err.message}`;
        syncFleetStatus.style.color = "var(--red)";
      }

      syncFleetBtn.disabled = false;
      syncFleetBtn.textContent = "Save to Watchlist";
    });
  }

  // Trigger Cloud Monitoring Check On-Demand
  if (runMonitorNowBtn) {
    runMonitorNowBtn.addEventListener("click", async () => {
      if (!currentProUser || !currentProUser.token) return;
      runMonitorNowBtn.disabled = true;
      runMonitorNowBtn.textContent = "Running check...";
      syncFleetStatus.textContent = "";

      try {
        const resp = await fetch(DAILY_MONITOR_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${currentProUser.token}`,
          },
          body: JSON.stringify({}),
        });
        const data = await resp.json();
        if (resp.ok && data.status === "ok") {
          if (data.total_devices === 0) {
            syncFleetStatus.textContent = "Save a scanned fleet first before running a cloud check.";
            syncFleetStatus.style.color = "var(--amber)";
          } else {
            const s = data.summary || {};
            if (lastScanMeta) {
              lastScanMeta.textContent = `Last scan ${new Date().toLocaleString()} · ${s.critical_hits || 0} critical (${s.kev_hits || 0} KEV)`;
            }
            const alertTxt = data.webhook_status ? ` · Webhook: ${data.webhook_status}` : "";
            syncFleetStatus.textContent = `Cloud audit completed: ${data.total_devices} device(s), ${s.critical_hits || 0} critical (${s.kev_hits || 0} KEV)${alertTxt}.`;
            syncFleetStatus.style.color = "var(--green)";
          }
        } else {
          syncFleetStatus.textContent = data.error || "Failed to run cloud check";
          syncFleetStatus.style.color = "var(--red)";
        }
      } catch (err) {
        syncFleetStatus.textContent = `Error: ${err.message}`;
        syncFleetStatus.style.color = "var(--red)";
      }

      runMonitorNowBtn.disabled = false;
      runMonitorNowBtn.textContent = "Run Cloud Check Now";
    });
  }

  // Stripe Customer Billing Portal
  if (manageBillingBtn) {
    manageBillingBtn.addEventListener("click", async () => {
      if (!currentProUser || !currentProUser.token) return;
      manageBillingBtn.disabled = true;
      manageBillingBtn.textContent = "Opening portal...";

      try {
        const resp = await fetch(PRO_AUTH_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${currentProUser.token}`,
          },
          body: JSON.stringify({ action: "billing_portal" }),
        });
        const data = await resp.json();
        if (resp.ok && data.url) {
          window.open(data.url, "_blank", "noopener");
        } else {
          syncFleetStatus.textContent = data.error || "Unable to open Stripe portal right now.";
          syncFleetStatus.style.color = "var(--amber)";
        }
      } catch (_) {
        syncFleetStatus.textContent = "Network error opening Stripe billing portal.";
        syncFleetStatus.style.color = "var(--red)";
      }

      manageBillingBtn.disabled = false;
      manageBillingBtn.textContent = "Manage Billing";
    });
  }

  // Navbar Account Menu Dropdown
  function closeAccountMenu() {
    if (accountMenu) accountMenu.hidden = true;
    if (accountMenuBtn) accountMenuBtn.setAttribute("aria-expanded", "false");
  }

  if (accountMenuBtn && accountMenu) {
    accountMenuBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = accountMenu.hidden;
      accountMenu.hidden = !willOpen;
      accountMenuBtn.setAttribute("aria-expanded", String(willOpen));
    });
    document.addEventListener("click", (e) => {
      if (!accountMenu.hidden && !accountMenu.contains(e.target) && e.target !== accountMenuBtn) {
        closeAccountMenu();
      }
    });
  }

  // Danger Zone Confirmation Modal
  function closeDangerModal() {
    if (!dangerModal) return;
    dangerModal.hidden = true;
    dangerModal.style.display = "none";
    if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
      lastFocusedEl.focus();
      lastFocusedEl = null;
    }
  }

  if (openDangerModalBtn && dangerModal) {
    openDangerModalBtn.addEventListener("click", () => {
      lastFocusedEl = document.activeElement;
      closeAccountMenu();
      dangerModal.hidden = false;
      dangerModal.style.display = "flex";
      if (cancelDangerBtn) cancelDangerBtn.focus();
    });
  }
  if (closeDangerBtn) closeDangerBtn.addEventListener("click", closeDangerModal);
  if (cancelDangerBtn) cancelDangerBtn.addEventListener("click", closeDangerModal);
  if (dangerModal) {
    dangerModal.addEventListener("click", (e) => {
      if (e.target === dangerModal) closeDangerModal();
    });
  }

  // Account & Watchlist Data Deletion
  if (deleteDataBtn) {
    deleteDataBtn.addEventListener("click", async () => {
      if (!currentProUser || !currentProUser.token) return;
      deleteDataBtn.disabled = true;
      deleteDataBtn.textContent = "Erasing…";
      try {
        const resp = await fetch(PRO_AUTH_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${currentProUser.token}`,
          },
          body: JSON.stringify({ action: "delete_data" }),
        });
        if (resp.ok) {
          closeDangerModal();
          signOut();
        }
      } catch (_) {}
      deleteDataBtn.disabled = false;
      deleteDataBtn.textContent = "Permanently Erase Data";
    });
  }

  // Restore Pro Session or Handle Checkout Redirect
  (async function initSession() {
    try {
      const urlParams = new URLSearchParams(window.location.search);
      const checkoutSessId = urlParams.get("session_id");

      if (checkoutSessId) {
        funnelTrack("checkout_returned", { has_session_id: true });
        if (subscribedBanner) subscribedBanner.hidden = false;
        try {
          const resp = await fetch(PRO_AUTH_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action: "verify_checkout", session_id: checkoutSessId }),
          });
          const data = await resp.json();
          if (resp.ok && data.active) {
            applyProUI(data);
            return;
          }
        } catch (_) {}
      }

      const rawStored = localStorage.getItem("patchproof_pro_user");
      if (rawStored) {
        const parsed = JSON.parse(rawStored);
        if (parsed && parsed.token) {
          applyProUI(parsed);
          fetch(PRO_AUTH_URL, {
            method: "GET",
            headers: { "Authorization": `Bearer ${parsed.token}` },
          })
            .then((res) => (res.ok ? res.json() : null))
            .then((data) => {
              if (data && data.active) {
                applyProUI(data);
              } else {
                signOut();
              }
            })
            .catch(() => {});
        }
      }

      const oauthConnected = urlParams.get("oauth_connected");
      const oauthChannel = urlParams.get("channel") || "";
      const oauthError = urlParams.get("oauth_error");
      if (oauthConnected || oauthError) {
        const cleanUrl = window.location.pathname;
        window.history.replaceState({}, "", cleanUrl);
      }

      if (urlParams.get("subscribed") === "true" && !currentProUser) {
        funnelTrack("checkout_returned");
        if (subscribedBanner) subscribedBanner.hidden = false;
        openModal("email");
      }

      if (oauthConnected && webhookStatusText) {
        const name = oauthConnected === "discord" ? "Discord" : "Slack";
        const chSuffix = oauthChannel ? ` (${oauthChannel})` : "";
        webhookStatusText.textContent = `${name} connected${chSuffix}. Test payload delivered.`;
        webhookStatusText.style.color = "var(--green)";
        if (currentProUser) setActiveView("watchlist");
      } else if (oauthError && webhookStatusText) {
        webhookStatusText.textContent = `Automatic connection cancelled or failed: ${oauthError}`;
        webhookStatusText.style.color = "var(--red)";
      }
    } catch (_) {}
  })();

  // Legal Modals
  const legalModal = document.getElementById("legalModal");
  const legalModalTitle = document.getElementById("legalModalTitle");
  const legalModalBody = document.getElementById("legalModalBody");
  const closeLegalBtn = document.getElementById("closeLegalBtn");

  function openLegal(title, html) {
    if (!legalModal) return;
    lastFocusedEl = document.activeElement;
    legalModalTitle.textContent = title;
    legalModalBody.innerHTML = html;
    legalModal.hidden = false;
    legalModal.style.display = "flex";
    if (closeLegalBtn) closeLegalBtn.focus();
  }

  function closeLegal() {
    if (!legalModal) return;
    legalModal.hidden = true;
    legalModal.style.display = "none";
    if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
      lastFocusedEl.focus();
      lastFocusedEl = null;
    }
  }

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (signInModal && !signInModal.hidden) closeModal();
    else if (dangerModal && !dangerModal.hidden) closeDangerModal();
    else if (legalModal && !legalModal.hidden) closeLegal();
    else if (accountMenu && !accountMenu.hidden) closeAccountMenu();
  });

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
        <p>PatchProof provides deterministic vulnerability and compliance matching against official Fortinet CSAF, Cisco PSIRT, and CISA KEV feeds. PatchProof is provided as an audit and monitoring utility.</p>
        <h4>2. Customer Responsibility</h4>
        <p>Firmware updates carry operational risk. Customers and MSPs remain solely responsible for verifying hardware compatibility, backing up device configurations, and validating vendor release notes prior to applying upgrades to production systems.</p>
        <h4>3. Limitation of Liability</h4>
        <p>PatchProof is provided "as is" without warranty of any kind. PatchProof shall not be liable for network downtime, maintenance window overruns, or damages resulting from vendor software defects.</p>
        <h4>4. Trademarks</h4>
        <p>Fortinet, FortiOS, Cisco, ASA, and Firepower are registered trademarks of their respective owners. PatchProof is independent and not endorsed by Fortinet, Inc. or Cisco Systems, Inc.</p>`
      );
    });
  }

  const openPrivacyBtn = document.getElementById("openPrivacyBtn");
  if (openPrivacyBtn) {
    openPrivacyBtn.addEventListener("click", () => {
      openLegal(
        "Privacy Policy & GDPR Compliance",
        `<h4>1. Local In-Browser Processing</h4>
        <p>The free firewall audit executes client-side in your browser. Firewall <code>.conf</code> files, hostnames, IP addresses, and inventory CSVs are parsed locally and never uploaded during free scans. Passwords and pre-shared keys are stripped before evaluation.</p>
        <h4>2. Data Stored for Pro Subscribers</h4>
        <p>For paid Pro workspaces, we store your checkout email, PBKDF2 password hash, Stripe customer/subscription ID, MSP company name, alert webhook URL, and the device versions you explicitly save to daily monitoring.</p>
        <h4>3. Cookies &amp; Storage</h4>
        <p>PatchProof uses zero advertising or third-party tracking cookies. Browser localStorage is used strictly to preserve your authenticated Pro session token.</p>
        <h4>4. Data Erasure (GDPR/CCPA)</h4>
        <p>Authenticated Pro subscribers can erase their watchlist, webhook URL, and audit history instantly inside the Pro Workspace ("Erase account data"), or email <a href="mailto:lukepreble@outlook.com">lukepreble@outlook.com</a>.</p>`
      );
    });
  }

  const openRefundBtn = document.getElementById("openRefundBtn");
  if (openRefundBtn) {
    openRefundBtn.addEventListener("click", () => {
      openLegal(
        "Terms of Sale & Refund Policy",
        `<h4>1. Subscription Pricing</h4>
        <p>PatchProof Pro is billed at $49 USD per month recurring, covering unlimited client firewalls, daily 06:30 UTC PSIRT/KEV scans, Slack/Teams/Discord webhook alerts, and white-labeled PDF compliance reports + CSV exports.</p>
        <h4>2. Cancellation</h4>
        <p>Cancel anytime via the Stripe Customer Portal ("Manage Billing" in your Pro Workspace). Access continues until the end of your current paid billing period.</p>
        <h4>3. 14-Day Refund Policy</h4>
        <p>If PatchProof Pro doesn't fit your workflow, email <a href="mailto:lukepreble@outlook.com">lukepreble@outlook.com</a> within 14 days of purchase for a full refund.</p>`
      );
    });
  }

  document.querySelectorAll('a[href*="buy.stripe.com"]').forEach((el) => {
    el.addEventListener("click", () => {
      funnelTrack("pro_checkout_clicked", { source: el.id || el.className });
    });
  });

  funnelTrack("page_view");
  loadBundle();
})();
