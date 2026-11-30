/**
 * PatchProof Client-Side Deterministic Engine (zero server uploads, zero LLM guessing).
 * Shared UMD module usable both in the browser and in Node.js unit tests.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.PatchProofCore = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const FORTIOS_TRAIN_ORDER = ["6.4", "7.0", "7.2", "7.4", "7.6"];
  const FORTINET_UPGRADE_TOOL_URL = "https://docs.fortinet.com/upgrade-tool/fortigate";
  const CISCO_SOFTWARE_CHECKER_URL = "https://sec.cloudapps.cisco.com/security/center/softwarechecker.x";

  function parseVersion(raw) {
    if (!raw || typeof raw !== "string") return null;
    let text = raw.trim();
    const buildSplit = text.split(/[,\s]+build\b/i);
    text = buildSplit[0].trim();

    const m = text.match(/(?:v|fortios[- ]?|ios[- ]?xe[- ]?|asa[- ]?|ftd[- ]?)?\s*(\d+(?:[.\(\)]\d+[a-z]?)*(?:[a-z]\d*)?)/i);
    if (!m) return null;

    const normalized = m[1].replace(/[()]/g, ".");
    const parts = normalized.split(".").filter(Boolean);
    if (!parts.length) return null;

    const segments = [];
    for (const part of parts) {
      let mm = part.match(/^(\d+)([a-z]*)$/i);
      if (mm) {
        segments.push([parseInt(mm[1], 10), mm[2].toLowerCase()]);
        continue;
      }
      mm = part.match(/^([a-z]+)(\d+)$/i);
      if (mm) {
        segments.push([0, mm[1].toLowerCase()]);
        segments.push([parseInt(mm[2], 10), ""]);
        continue;
      }
      mm = part.match(/^([a-z]+)$/i);
      if (mm) {
        segments.push([0, mm[1].toLowerCase()]);
        continue;
      }
      return null;
    }

    const maj = segments[0] ? segments[0][0] : 0;
    const min = segments[1] ? segments[1][0] : 0;
    return {
      raw: raw.trim(),
      segments,
      branchStr: `${maj}.${min}`,
      canonical: segments.map(([n, s]) => `${n}${s}`).join("."),
    };
  }

  function compareParsedVersions(a, b) {
    const n = Math.max(a.segments.length, b.segments.length);
    for (let i = 0; i < n; i++) {
      const sa = a.segments[i] || [0, ""];
      const sb = b.segments[i] || [0, ""];
      if (sa[0] !== sb[0]) return sa[0] < sb[0] ? -1 : 1;
      if (sa[1] !== sb[1]) return sa[1] < sb[1] ? -1 : 1;
    }
    return 0;
  }

  function versionMatchesRange(versionStr, rangeSpec) {
    const ver = parseVersion(versionStr);
    if (!ver || !rangeSpec) return false;

    const exact = rangeSpec.exact_versions || [];
    if (exact.length > 0) {
      for (const ev of exact) {
        const pev = parseVersion(ev);
        if (pev && compareParsedVersions(ver, pev) === 0) return true;
      }
      if (!rangeSpec.min_incl && !rangeSpec.min_excl && !rangeSpec.max_incl && !rangeSpec.max_excl && !rangeSpec.all_on_branch) {
        return false;
      }
    }

    if (rangeSpec.all_on_branch && rangeSpec.branch) {
      return ver.branchStr === rangeSpec.branch;
    }

    const hasBounds = Boolean(rangeSpec.min_incl || rangeSpec.min_excl || rangeSpec.max_incl || rangeSpec.max_excl);
    if (!hasBounds) return false;

    if (rangeSpec.branch && !rangeSpec.min_incl && !rangeSpec.min_excl) {
      if (ver.branchStr !== rangeSpec.branch) return false;
    }

    if (rangeSpec.min_incl) {
      const p = parseVersion(rangeSpec.min_incl);
      if (p && compareParsedVersions(ver, p) < 0) return false;
    }
    if (rangeSpec.min_excl) {
      const p = parseVersion(rangeSpec.min_excl);
      if (p && compareParsedVersions(ver, p) <= 0) return false;
    }
    if (rangeSpec.max_incl) {
      const p = parseVersion(rangeSpec.max_incl);
      if (p && compareParsedVersions(ver, p) > 0) return false;
    }
    if (rangeSpec.max_excl) {
      const p = parseVersion(rangeSpec.max_excl);
      if (p && compareParsedVersions(ver, p) >= 0) return false;
    }
    return true;
  }

  function sanitizeConfigText(rawText) {
    if (!rawText) return "";
    let out = rawText.replace(
      /^(\s*(?:set\s+(?:password|passwd|psksecret|secret|private-key|community|auth-pwd|priv-pwd|api-key|key|enc-algorithm)|enable\s+(?:secret|password)|username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:secret|password)|snmp-server\s+community|pre-shared-key)\s+).*$/gim,
      "$1[REDACTED]"
    );
    out = out.replace(/\bENC\s+[A-Za-z0-9+/=]{12,}/g, "ENC [REDACTED]");
    return out;
  }

  function inferVendorAndProduct(vendorHint = "", productHint = "", modelHint = "", versionHint = "") {
    const blob = `${vendorHint} ${productHint} ${modelHint} ${versionHint}`.toLowerCase();
    if (/(fortinet|fortigate|fortios|fgt|fg-)/.test(blob)) {
      return { vendor: "fortinet", product: "fortios" };
    }
    if (blob.includes("cisco") || /(asa|ftd|firepower|ios-xe|ios xe|catalyst|\bisr\b|\basr\b)/.test(blob)) {
      if (blob.includes("ftd") || blob.includes("firepower threat defense") || (blob.includes("firepower") && !blob.includes("asa"))) {
        return { vendor: "cisco", product: "cisco_ftd" };
      }
      if (blob.includes("ios-xe") || blob.includes("ios xe") || blob.includes("catalyst") || /\b(isr|asr)\b/.test(blob)) {
        return { vendor: "cisco", product: "cisco_ios_xe" };
      }
      if (blob.includes("asa")) return { vendor: "cisco", product: "cisco_asa" };
      if (blob.includes("ios")) return { vendor: "cisco", product: "cisco_ios" };
      return { vendor: "cisco", product: "cisco_asa" };
    }
    return { vendor: "unknown", product: "unknown" };
  }

  function extractFortiBlock(text, header) {
    const escaped = header.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`^${escaped}\\s*$([\\s\\S]*?)^end\\s*$`, "m");
    const m = text.match(re);
    return m ? m[1] : "";
  }

  function parseFortigateConf(rawText, client = "Default Client") {
    let hostname = "FortiGate-Unknown";
    let model = "FortiGate";
    let version = "";
    let build = "";

    const mHdr = rawText.match(/^#config-version=([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+)-FW-build(\d+)/m);
    if (mHdr) {
      model = mHdr[1];
      version = mHdr[2];
      build = mHdr[3];
    }

    const sysGlobal = extractFortiBlock(rawText, "config system global");
    const mHost = sysGlobal.match(/set\s+hostname\s+"?([^"\r\n]+)"?/) || rawText.match(/^\s*set\s+hostname\s+"?([^"\r\n]+)"?/m);
    if (mHost) hostname = mHost[1].trim();

    const sslBlock = extractFortiBlock(rawText, "config vpn ssl settings");
    let sslVpnEnabled = false;
    if (sslBlock) {
      const hasDisable = /\bset\s+status\s+disable\b/.test(sslBlock);
      const hasEnable = /\bset\s+status\s+enable\b/.test(sslBlock);
      const hasSrcIf = /\bset\s+source-interface\b/.test(sslBlock);
      sslVpnEnabled = hasEnable || (hasSrcIf && !hasDisable);
    }

    const ifaceBlock = extractFortiBlock(rawText, "config system interface");
    let wanAdminExposed = false;
    const wanExposedProtocols = [];
    if (ifaceBlock) {
      const chunks = ifaceBlock.split(/^\s*edit\s+"([^"]+)"/m);
      for (let i = 1; i < chunks.length; i += 2) {
        const ifName = (chunks[i] || "").toLowerCase();
        const ifBody = chunks[i + 1] || "";
        const isWan = ifName.includes("wan") || /\bset\s+role\s+wan\b/i.test(ifBody) || ifName === "port1" || ifName === "external";
        if (!isWan) continue;
        const mAcc = ifBody.match(/\bset\s+allowaccess\s+([^\r\n]+)/i);
        if (mAcc) {
          const tokens = mAcc[1].toLowerCase().split(/\s+/);
          for (const proto of ["https", "http", "ssh", "telnet", "fgfm"]) {
            if (tokens.includes(proto)) {
              wanAdminExposed = true;
              if (!wanExposedProtocols.includes(proto)) wanExposedProtocols.push(proto);
            }
          }
        }
      }
    }

    const adminBlock = extractFortiBlock(rawText, "config system admin");
    let unrestrictedTrusthosts = false;
    if (adminBlock) {
      const chunks = adminBlock.split(/^\s*edit\s+"([^"]+)"/m);
      for (let i = 1; i < chunks.length; i += 2) {
        const body = chunks[i + 1] || "";
        if (!body.includes("set trusthost1") || /set\s+trusthost\d+\s+0\.0\.0\.0\s+0\.0\.0\.0/.test(body)) {
          unrestrictedTrusthosts = true;
        }
      }
    }

    return {
      client,
      hostname,
      vendor: "fortinet",
      product: "fortios",
      model,
      version,
      build,
      ssl_vpn_enabled: sslVpnEnabled,
      wan_admin_exposed: wanAdminExposed,
      wan_exposed_protocols: wanExposedProtocols,
      unrestricted_admin_trusthosts: unrestrictedTrusthosts,
      source_type: "fortigate_conf",
    };
  }

  function parseCiscoConfig(rawText, client = "Default Client") {
    const mHost = rawText.match(/^\s*hostname\s+(\S+)/m);
    const hostname = mHost ? mHost[1] : "Cisco-Unknown";
    let product = "cisco_asa";
    let version = "";
    let model = "Cisco Firewall";

    const mAsa = rawText.match(/ASA\s+Version\s+([0-9.()a-zA-Z]+)/i);
    const mIosxe = rawText.match(/^\s*version\s+(\d+\.\d+(?:\.\d+[a-z]?)*)/im);
    if (mAsa) {
      product = "cisco_asa";
      version = mAsa[1];
      model = "Cisco ASA";
    } else if (mIosxe) {
      version = mIosxe[1];
      product = parseInt(version.split(".")[0], 10) >= 16 ? "cisco_ios_xe" : "cisco_ios";
      model = product === "cisco_ios_xe" ? "Cisco IOS-XE" : "Cisco IOS";
    }

    const mHw = rawText.match(/(?:Hardware:|model\s+number\s*:)\s*([^\r\n,]+)/i);
    if (mHw) model = mHw[1].trim();

    const sslVpnEnabled = /^\s*webvpn\b/m.test(rawText) && /^\s*enable\s+outside\b/m.test(rawText);
    const wanExposedProtocols = [];
    if (/^\s*http\s+0\.0\.0\.0\s+0\.0\.0\.0\s+outside\b/m.test(rawText)) wanExposedProtocols.push("https");
    if (/^\s*ssh\s+0\.0\.0\.0\s+0\.0\.0\.0\s+outside\b/m.test(rawText)) wanExposedProtocols.push("ssh");
    if (/^\s*ip\s+http\s+(?:secure-)?server\b/m.test(rawText)) wanExposedProtocols.push("http/https");

    return {
      client,
      hostname,
      vendor: "cisco",
      product,
      model,
      version,
      build: "",
      ssl_vpn_enabled: sslVpnEnabled,
      wan_admin_exposed: wanExposedProtocols.length > 0,
      wan_exposed_protocols: wanExposedProtocols,
      unrestricted_admin_trusthosts: false,
      source_type: "cisco_conf",
    };
  }

  function parseConfigText(rawText, client = "Default Client") {
    if (/^#config-version=/m.test(rawText) || rawText.includes("config system global")) {
      return parseFortigateConf(rawText, client);
    }
    return parseCiscoConfig(rawText, client);
  }

  function parseCsvRows(csvText) {
    const lines = [];
    let row = [];
    let field = "";
    let inQuotes = false;
    const text = (csvText || "").trim();
    if (!text) return [];

    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (inQuotes) {
        if (ch === '"' && text[i + 1] === '"') {
          field += '"';
          i++;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          field += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        row.push(field.trim());
        field = "";
      } else if (ch === "\n" || ch === "\r") {
        if (ch === "\r" && text[i + 1] === "\n") i++;
        row.push(field.trim());
        if (row.some((c) => c !== "")) lines.push(row);
        row = [];
        field = "";
      } else {
        field += ch;
      }
    }
    row.push(field.trim());
    if (row.some((c) => c !== "")) lines.push(row);
    return lines;
  }

  function parseFleetCsv(csvText) {
    const grid = parseCsvRows(csvText);
    if (grid.length < 2) return [];
    const headers = grid[0].map((h) => h.toLowerCase().replace(/\s+/g, "_"));

    const pick = (obj, keys) => {
      for (const k of keys) {
        if (obj[k]) return obj[k];
      }
      return "";
    };
    const parseBool = (val) => {
      if (!val) return null;
      const v = val.toLowerCase();
      if (["true", "yes", "1", "enabled", "open", "exposed"].includes(v)) return true;
      if (["false", "no", "0", "disabled", "closed"].includes(v)) return false;
      return null;
    };

    const assets = [];
    for (let r = 1; r < grid.length; r++) {
      const obj = {};
      headers.forEach((h, idx) => {
        obj[h] = (grid[r][idx] || "").trim();
      });
      const version = pick(obj, ["version", "firmware", "firmware_version", "os_version", "software_version"]);
      if (!version) continue;

      const hostname = pick(obj, ["hostname", "device", "device_name", "name", "asset", "firewall"]) || `Device-${r}`;
      const client = pick(obj, ["client", "customer", "site", "tenant", "company", "organization"]) || "Default Client";
      const vendorRaw = pick(obj, ["vendor", "manufacturer", "make"]);
      const productRaw = pick(obj, ["product", "os", "platform", "firmware_type"]);
      const model = pick(obj, ["model", "hardware", "hardware_model"]) || productRaw || "Firewall";
      const { vendor, product } = inferVendorAndProduct(vendorRaw, productRaw, model, version);

      const sslVpn = parseBool(pick(obj, ["ssl_vpn", "ssl_vpn_enabled", "sslvpn"]));
      const wanExp = parseBool(pick(obj, ["wan_admin", "wan_admin_exposed", "wan_exposed"]));

      assets.push({
        client,
        hostname,
        vendor,
        product,
        model,
        version,
        build: "",
        ssl_vpn_enabled: sslVpn,
        wan_admin_exposed: wanExp,
        wan_exposed_protocols: wanExp ? ["configured"] : [],
        unrestricted_admin_trusthosts: false,
        source_type: "csv",
      });
    }
    return assets;
  }

  function evaluateExposure(asset, advisory) {
    const surfaces = advisory.exposure_surfaces || [];
    const sslVpn = asset.ssl_vpn_enabled;
    const wanAdmin = asset.wan_admin_exposed;

    if (sslVpn === null || sslVpn === undefined) {
      if (wanAdmin === null || wanAdmin === undefined) {
        return {
          exposure_status: "UNVERIFIED",
          exposure_reason: "Config not inspected; verify SSL-VPN / WAN admin exposure manually or drop .conf locally.",
        };
      }
    }

    if (surfaces.includes("ssl-vpn") && !surfaces.includes("wan-mgmt")) {
      if (sslVpn === true) return { exposure_status: "EXPOSED", exposure_reason: "SSL-VPN is enabled in device config." };
      if (sslVpn === false) return { exposure_status: "MITIGATED_BY_CONFIG", exposure_reason: "SSL-VPN appears disabled in config." };
    }
    if (surfaces.includes("wan-mgmt") && !surfaces.includes("ssl-vpn")) {
      if (wanAdmin === true) {
        return {
          exposure_status: "EXPOSED",
          exposure_reason: `WAN admin access (${(asset.wan_exposed_protocols || ["admin"]).join(", ")}) enabled on external interface.`,
        };
      }
      if (wanAdmin === false) {
        return { exposure_status: "MITIGATED_BY_CONFIG", exposure_reason: "WAN administrative protocols not enabled on WAN interface." };
      }
    }
    if (surfaces.includes("ssl-vpn") || surfaces.includes("wan-mgmt")) {
      if ((sslVpn === true && surfaces.includes("ssl-vpn")) || (wanAdmin === true && surfaces.includes("wan-mgmt"))) {
        const reasons = [];
        if (sslVpn === true && surfaces.includes("ssl-vpn")) reasons.push("SSL-VPN enabled");
        if (wanAdmin === true && surfaces.includes("wan-mgmt")) reasons.push("WAN admin access enabled");
        return { exposure_status: "EXPOSED", exposure_reason: `${reasons.join("; ")}.` };
      }
      if (sslVpn === false && wanAdmin === false) {
        return { exposure_status: "MITIGATED_BY_CONFIG", exposure_reason: "Both SSL-VPN and WAN admin appear disabled." };
      }
    }

    return {
      exposure_status: "POTENTIALLY_AFFECTED",
      exposure_reason: "Advisory affects version regardless of SSL-VPN / WAN admin flags.",
    };
  }

  function chooseSafeTargetForBranch(currentVersion, affectedRanges, fixedVersions) {
    const cur = parseVersion(currentVersion);
    if (!cur) return null;

    const candidates = [];
    for (const fv of fixedVersions) {
      const vstr = typeof fv === "string" ? fv : fv.version;
      const pv = parseVersion(vstr);
      if (pv && pv.branchStr === cur.branchStr && compareParsedVersions(pv, cur) > 0) {
        candidates.push(pv);
      }
    }
    for (const rng of affectedRanges) {
      if (rng.branch === cur.branchStr && rng.max_excl) {
        const pv = parseVersion(rng.max_excl);
        if (pv && pv.branchStr === cur.branchStr && compareParsedVersions(pv, cur) > 0) {
          candidates.push(pv);
        }
      }
    }
    if (!candidates.length) return null;

    const dedup = Array.from(new Map(candidates.map((c) => [c.canonical, c])).values());
    dedup.sort(compareParsedVersions);
    for (const cand of dedup) {
      if (!affectedRanges.some((r) => versionMatchesRange(cand.canonical, r))) {
        return cand.canonical;
      }
    }
    return dedup[dedup.length - 1].canonical;
  }

  function latestSafeOnBranch(branch, affectedRanges, fixedVersions) {
    const candidates = [];
    for (const fv of fixedVersions) {
      const vstr = typeof fv === "string" ? fv : fv.version;
      const pv = parseVersion(vstr);
      if (pv && pv.branchStr === branch) candidates.push(pv);
    }
    for (const rng of affectedRanges) {
      if (rng.branch === branch && rng.max_excl) {
        const pv = parseVersion(rng.max_excl);
        if (pv && pv.branchStr === branch) candidates.push(pv);
      }
    }
    if (!candidates.length) return null;
    const safe = candidates.filter((c) => !affectedRanges.some((r) => versionMatchesRange(c.canonical, r)));
    const pool = safe.length ? safe : candidates;
    pool.sort(compareParsedVersions);
    return pool[pool.length - 1].canonical;
  }

  function computeUpgradeGuidance(asset, matchedAdvisories, allProductAdvisories) {
    const cur = parseVersion(asset.version);
    if (!cur) {
      return {
        target_version: null,
        same_branch_target: null,
        requires_train_upgrade: false,
        train_steps: [],
        needs_official_path_check: false,
        upgrade_tool_url: asset.vendor === "fortinet" ? FORTINET_UPGRADE_TOOL_URL : CISCO_SOFTWARE_CHECKER_URL,
        note: "Unable to parse firmware version.",
      };
    }

    const allRanges = [];
    const allFixed = [];
    for (const adv of allProductAdvisories) {
      for (const r of adv.affected_ranges || []) {
        if (!r.product || r.product === asset.product) allRanges.push(r);
      }
      for (const f of adv.fixed_versions || []) {
        if (!f.product || f.product === asset.product) allFixed.push(f);
      }
    }

    const sameBranchTarget = chooseSafeTargetForBranch(asset.version, allRanges, allFixed);
    const branchFullyAffected = matchedAdvisories.some((adv) =>
      (adv.affected_ranges || []).some(
        (r) => (!r.product || r.product === asset.product) && r.branch === cur.branchStr && r.all_on_branch
      )
    );

    if (asset.vendor === "fortinet") {
      const steps = [cur.canonical];
      let requiresTrainUpgrade = false;
      let targetVersion = sameBranchTarget;

      if (branchFullyAffected || !sameBranchTarget) {
        requiresTrainUpgrade = true;
        const idx = FORTIOS_TRAIN_ORDER.indexOf(cur.branchStr);
        if (idx >= 0) {
          for (const nextBranch of FORTIOS_TRAIN_ORDER.slice(idx + 1)) {
            const nextSafe = latestSafeOnBranch(nextBranch, allRanges, allFixed);
            steps.push(nextSafe || `${nextBranch}.x (latest)`);
            if (nextSafe) {
              targetVersion = nextSafe;
              break;
            }
          }
        } else {
          steps.push("7.4.x / 7.6.x (verify supported release)");
        }
      } else {
        steps.push(sameBranchTarget);
      }

      let needsPathCheck = requiresTrainUpgrade;
      if (sameBranchTarget && !requiresTrainUpgrade) {
        const tgt = parseVersion(sameBranchTarget);
        if (tgt && tgt.segments[2] && cur.segments[2] && tgt.segments[2][0] - cur.segments[2][0] > 2) {
          needsPathCheck = true;
        }
      }

      let note = requiresTrainUpgrade
        ? `Branch ${cur.branchStr} has advisories with no fix on-branch (or EOL). Upgrade sequentially across minor trains.`
        : sameBranchTarget
        ? `Patch on branch ${cur.branchStr} to ${sameBranchTarget}.`
        : "No known vulnerability matches on current branch.";
      if (needsPathCheck) {
        note += " Verify model-specific intermediate hops in Fortinet's official Upgrade Path Tool before flashing.";
      }

      return {
        target_version: targetVersion,
        same_branch_target: requiresTrainUpgrade ? null : sameBranchTarget,
        requires_train_upgrade: requiresTrainUpgrade,
        train_steps: steps,
        needs_official_path_check: needsPathCheck,
        upgrade_tool_url: FORTINET_UPGRADE_TOOL_URL,
        note,
      };
    }

    const steps = [cur.canonical];
    if (sameBranchTarget) steps.push(sameBranchTarget);
    return {
      target_version: sameBranchTarget,
      same_branch_target: sameBranchTarget,
      requires_train_upgrade: false,
      train_steps: steps,
      needs_official_path_check: false,
      upgrade_tool_url: CISCO_SOFTWARE_CHECKER_URL,
      note: sameBranchTarget
        ? `Upgrade on train ${cur.branchStr} to ${sameBranchTarget} (or Cisco Suggested Release).`
        : "No active advisory match on current version; confirm against Cisco Software Checker.",
    };
  }

  function evaluateAsset(asset, advisories) {
    const productAdvs = (advisories || []).filter(
      (a) => a.vendor === asset.vendor && (a.products || []).includes(asset.product)
    );

    const matches = [];
    for (const adv of productAdvs) {
      const ranges = (adv.affected_ranges || []).filter((r) => !r.product || r.product === asset.product);
      if (ranges.some((r) => versionMatchesRange(asset.version, r))) {
        const exp = evaluateExposure(asset, adv);
        matches.push({
          cve_id: adv.cve_id,
          title: adv.title,
          summary: adv.summary || "",
          severity: adv.severity || (adv.is_kev ? "CRITICAL" : "MEDIUM"),
          cvss_score: adv.cvss_score ?? null,
          is_kev: Boolean(adv.is_kev),
          kev_due_date: adv.kev_due_date || "",
          kev_ransomware: adv.kev_ransomware || "Unknown",
          advisory_id: adv.advisory_id || "",
          advisory_url: adv.advisory_url || "",
          nvd_url: adv.nvd_url || "",
          exposure_surfaces: adv.exposure_surfaces || [],
          exposure_status: exp.exposure_status,
          exposure_reason: exp.exposure_reason,
        });
      }
    }

    matches.sort((a, b) => {
      if (a.is_kev !== b.is_kev) return a.is_kev ? -1 : 1;
      if ((a.exposure_status === "EXPOSED") !== (b.exposure_status === "EXPOSED")) {
        return a.exposure_status === "EXPOSED" ? -1 : 1;
      }
      return (b.cvss_score || 0) - (a.cvss_score || 0);
    });

    const kevCount = matches.filter((m) => m.is_kev).length;
    const exposedCount = matches.filter((m) => m.exposure_status === "EXPOSED").length;
    const critHighCount = matches.filter((m) => m.severity === "CRITICAL" || m.severity === "HIGH" || (m.cvss_score || 0) >= 7.0).length;

    let riskTier = "PASS";
    if (kevCount > 0 || exposedCount > 0) riskTier = "CRITICAL";
    else if (critHighCount > 0) riskTier = "HIGH";
    else if (matches.length > 0) riskTier = "MEDIUM";

    const matchedIds = new Set(matches.map((m) => m.cve_id));
    const upgrade = computeUpgradeGuidance(
      asset,
      productAdvs.filter((a) => matchedIds.has(a.cve_id)),
      productAdvs
    );

    return {
      ...asset,
      risk_tier: riskTier,
      matched_count: matches.length,
      kev_count: kevCount,
      exposed_count: exposedCount,
      matches,
      upgrade,
    };
  }

  function evaluateFleet(assets, bundle) {
    const advisories = (bundle && bundle.advisories) || [];
    const devices = assets.map((a) => evaluateAsset(a, advisories));
    const tierWeight = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, PASS: 1 };
    devices.sort((a, b) => {
      const tw = (tierWeight[b.risk_tier] || 0) - (tierWeight[a.risk_tier] || 0);
      if (tw !== 0) return tw;
      if (b.kev_count !== a.kev_count) return b.kev_count - a.kev_count;
      return b.matched_count - a.matched_count;
    });

    return {
      evaluated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      advisory_bundle_generated_at: (bundle && bundle.generated_at) || "",
      summary: {
        total_devices: devices.length,
        critical_devices: devices.filter((d) => d.risk_tier === "CRITICAL").length,
        high_devices: devices.filter((d) => d.risk_tier === "HIGH").length,
        passing_devices: devices.filter((d) => d.risk_tier === "PASS").length,
        total_kev_hits: devices.reduce((s, d) => s + d.kev_count, 0),
        total_exposed_hits: devices.reduce((s, d) => s + d.exposed_count, 0),
        exposed_devices: devices.filter((d) => d.exposed_count > 0).length,
      },
      devices,
    };
  }

  return {
    parseVersion,
    compareParsedVersions,
    versionMatchesRange,
    sanitizeConfigText,
    inferVendorAndProduct,
    parseFortigateConf,
    parseCiscoConfig,
    parseConfigText,
    parseFleetCsv,
    evaluateExposure,
    evaluateAsset,
    evaluateFleet,
  };
});
