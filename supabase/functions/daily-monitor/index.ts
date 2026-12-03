import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "jsr:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://sz3lp.github.io",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-cron-secret",
};

const ADVISORIES_URL = "https://sz3lp.github.io/patchproof/data/advisories.json";
const FORTIOS_TRAIN_ORDER = ["6.4", "7.0", "7.2", "7.4", "7.6"];

function constantTimeEqual(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isSafeWebhookUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    const path = u.pathname.toLowerCase();
    if (host === "hooks.slack.com" && path.startsWith("/services/")) return true;
    if ((host === "discord.com" || host === "discordapp.com") && path.startsWith("/api/webhooks/")) return true;
    if (
      host.endsWith(".logic.azure.com") ||
      host.endsWith(".powerplatform.com") ||
      host.endsWith(".webhook.office.com") ||
      (host.endsWith(".office.com") && path.includes("/webhook"))
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

type Segment = [number, string];
interface ParsedVersion {
  raw: string;
  segments: Segment[];
  branchStr: string;
  canonical: string;
}

function parseVersion(raw: string): ParsedVersion | null {
  if (!raw || typeof raw !== "string") return null;
  let text = raw.trim();
  text = text.split(/[,\s]+build\b/i)[0].trim();
  const m = text.match(/(?:v|fortios[- ]?|ios[- ]?xe[- ]?|asa[- ]?|ftd[- ]?)?\s*(\d+(?:[.\(\)]\d+[a-z]?)*(?:[a-z]\d*)?)/i);
  if (!m) return null;

  const parts = m[1].replace(/[()]/g, ".").split(".").filter(Boolean);
  if (!parts.length) return null;

  const segments: Segment[] = [];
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

function compareParsedVersions(a: ParsedVersion, b: ParsedVersion): number {
  const n = Math.max(a.segments.length, b.segments.length);
  for (let i = 0; i < n; i++) {
    const sa = a.segments[i] || [0, ""];
    const sb = b.segments[i] || [0, ""];
    if (sa[0] !== sb[0]) return sa[0] < sb[0] ? -1 : 1;
    if (sa[1] !== sb[1]) return sa[1] < sb[1] ? -1 : 1;
  }
  return 0;
}

function versionMatchesRange(versionStr: string, rangeSpec: any): boolean {
  const ver = parseVersion(versionStr);
  if (!ver || !rangeSpec) return false;

  const exact: string[] = rangeSpec.exact_versions || [];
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

function chooseSafeTargetForBranch(currentVersion: string, affectedRanges: any[], fixedVersions: any[]): string | null {
  const cur = parseVersion(currentVersion);
  if (!cur) return null;

  const candidates: ParsedVersion[] = [];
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

function evaluateExposure(asset: any, advisory: any): string {
  const surfaces: string[] = advisory.exposure_surfaces || [];
  const sslVpn = asset.ssl_vpn_enabled;
  const wanAdmin = asset.wan_admin_exposed;

  if ((sslVpn === null || sslVpn === undefined) && (wanAdmin === null || wanAdmin === undefined)) {
    return "UNVERIFIED";
  }
  if (surfaces.includes("ssl-vpn") && !surfaces.includes("wan-mgmt")) {
    if (sslVpn === true) return "EXPOSED";
    if (sslVpn === false) return "MITIGATED_BY_CONFIG";
  }
  if (surfaces.includes("wan-mgmt") && !surfaces.includes("ssl-vpn")) {
    if (wanAdmin === true) return "EXPOSED";
    if (wanAdmin === false) return "MITIGATED_BY_CONFIG";
  }
  if (surfaces.includes("ssl-vpn") || surfaces.includes("wan-mgmt")) {
    if ((sslVpn === true && surfaces.includes("ssl-vpn")) || (wanAdmin === true && surfaces.includes("wan-mgmt"))) {
      return "EXPOSED";
    }
    if (sslVpn === false && wanAdmin === false) return "MITIGATED_BY_CONFIG";
  }
  return "POTENTIALLY_AFFECTED";
}

function evaluateAccountFleet(assets: any[], advisories: any[], prevSnapshot: Record<string, string[]>) {
  let criticalDevices = 0;
  let highDevices = 0;
  let totalKev = 0;
  let totalExposed = 0;

  const newSnapshot: Record<string, string[]> = {};
  const newAlerts: any[] = [];

  for (const asset of assets) {
    const productAdvs = advisories.filter(
      (a) => a.vendor === asset.vendor && (a.products || []).includes(asset.product)
    );
    const matches: any[] = [];
    for (const adv of productAdvs) {
      const ranges = (adv.affected_ranges || []).filter((r: any) => !r.product || r.product === asset.product);
      if (ranges.some((r: any) => versionMatchesRange(asset.version, r))) {
        const exposureStatus = evaluateExposure(asset, adv);
        matches.push({
          cve_id: adv.cve_id,
          is_kev: Boolean(adv.is_kev),
          severity: adv.severity || (adv.is_kev ? "CRITICAL" : "MEDIUM"),
          cvss_score: adv.cvss_score ?? null,
          exposure_status: exposureStatus,
        });
      }
    }

    const kevCount = matches.filter((m) => m.is_kev).length;
    const exposedCount = matches.filter((m) => m.exposure_status === "EXPOSED").length;
    const critHighCount = matches.filter((m) => m.severity === "CRITICAL" || m.severity === "HIGH" || (m.cvss_score || 0) >= 7.0).length;

    if (kevCount > 0 || exposedCount > 0) criticalDevices++;
    else if (critHighCount > 0) highDevices++;

    totalKev += kevCount;
    if (exposedCount > 0) totalExposed++;

    const allRanges = productAdvs.flatMap((a) => (a.affected_ranges || []).filter((r: any) => !r.product || r.product === asset.product));
    const allFixed = productAdvs.flatMap((a) => (a.fixed_versions || []).filter((f: any) => !f.product || f.product === asset.product));
    let targetVer = chooseSafeTargetForBranch(asset.version, allRanges, allFixed);
    if (!targetVer && asset.vendor === "fortinet") {
      const cur = parseVersion(asset.version);
      if (cur) {
        const idx = FORTIOS_TRAIN_ORDER.indexOf(cur.branchStr);
        if (idx >= 0 && idx + 1 < FORTIOS_TRAIN_ORDER.length) {
          targetVer = `${FORTIOS_TRAIN_ORDER[idx + 1]}.x`;
        }
      }
    }

    const key = `${asset.client_name || ""}::${asset.hostname || ""}::${asset.version || ""}`;
    const curCves = matches.map((m) => m.cve_id);
    newSnapshot[key] = curCves;

    const prevSet = new Set(prevSnapshot[key] || []);
    const freshMatches = matches.filter((m) => !prevSet.has(m.cve_id));
    if (freshMatches.length > 0) {
      newAlerts.push({
        client: asset.client_name || "Default Client",
        hostname: asset.hostname || "firewall",
        model: asset.model || "",
        version: asset.version || "",
        target_version: targetVer,
        fresh_matches: freshMatches,
      });
    }
  }

  return {
    summary: {
      total_devices: assets.length,
      critical_hits: criticalDevices,
      high_hits: highDevices,
      kev_hits: totalKev,
      exposed_hits: totalExposed,
    },
    newSnapshot,
    newAlerts,
  };
}

function buildWebhookPayload(alerts: any[], companyName: string, hookUrl: string) {
  const brand = companyName ? `${companyName} — PatchProof` : "PatchProof Pro";
  const lowerHook = hookUrl.toLowerCase();
  const isDiscord = lowerHook.includes("discord.com/api/webhooks") || lowerHook.includes("discordapp.com/api/webhooks");
  const isTeams = lowerHook.includes("logic.azure.com") || lowerHook.includes("powerplatform.com") || lowerHook.includes("webhook.office.com");
  const b = isDiscord || isTeams ? "**" : "*";

  const lines = [`${b}${brand} Firewall Advisory Alert${b} (${alerts.length} device(s) newly affected)`];
  for (const a of alerts.slice(0, 15)) {
    const tags = a.fresh_matches
      .slice(0, 5)
      .map((m: any) => `${m.cve_id}${m.is_kev ? " [CISA KEV]" : ""}`)
      .join(", ");
    const tgt = a.target_version || "Check Upgrade Path";
    lines.push(`- ${b}${a.client} / ${a.hostname}${b} (${a.model || "Firewall"} \`${a.version}\`) -> Patch to \`${tgt}\`: ${tags}`);
  }
  const text = lines.join("\n");

  if (isDiscord) {
    return { content: text };
  }
  if (isTeams) {
    return {
      text,
      type: "message",
      attachments: [
        {
          contentType: "application/vnd.microsoft.card.adaptive",
          contentUrl: null,
          content: {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            type: "AdaptiveCard",
            version: "1.4",
            body: [
              { type: "TextBlock", text: `${brand} Firewall Advisory Alert (${alerts.length} device(s))`, weight: "Bolder", size: "Medium" },
              { type: "TextBlock", text: lines.slice(1).join("\n\n"), wrap: true },
            ],
          },
        },
      ],
    };
  }
  return { text };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
  const supabaseKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const supabase = createClient(supabaseUrl, supabaseKey);

  const cronHeader = (req.headers.get("x-cron-secret") || "").trim();
  const authHeader = req.headers.get("authorization");
  const bearerToken = authHeader ? authHeader.replace(/^Bearer\s+/i, "").trim() : "";

  let targetAccountId: string | null = null;
  let isCronRun = false;

  if (cronHeader) {
    const { data: keyRow } = await supabase
      .from("internal_cron_keys")
      .select("secret_token")
      .eq("id", "daily_monitor")
      .maybeSingle();

    if (!keyRow || !constantTimeEqual(cronHeader, keyRow.secret_token)) {
      return new Response(JSON.stringify({ error: "Unauthorized" }), {
        status: 401,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
    isCronRun = true;
  } else if (bearerToken) {
    const { data: account } = await supabase
      .from("msp_accounts")
      .select("id, subscription_status, token_expires_at")
      .eq("session_token", bearerToken)
      .maybeSingle();

    if (
      !account ||
      account.subscription_status !== "active" ||
      (account.token_expires_at && new Date(account.token_expires_at).getTime() < Date.now())
    ) {
      return new Response(JSON.stringify({ error: "Unauthorized" }), {
        status: 401,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
    targetAccountId = account.id;
  } else {
    return new Response(JSON.stringify({ error: "Unauthorized" }), {
      status: 401,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  // Fetch latest official advisory catalog
  let advisories: any[] = [];
  try {
    const advResp = await fetch(ADVISORIES_URL, { headers: { "Cache-Control": "no-cache" } });
    if (!advResp.ok) throw new Error(`HTTP ${advResp.status}`);
    const bundle = await advResp.json();
    advisories = bundle.advisories || [];
  } catch (err: any) {
    console.error("Failed to fetch advisories.json:", err.message);
    return new Response(JSON.stringify({ error: "Unable to load advisory catalog" }), {
      status: 502,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  let accQuery = supabase
    .from("msp_accounts")
    .select("id, email, company_name, webhook_url, last_cve_snapshot")
    .eq("subscription_status", "active");

  if (targetAccountId) {
    accQuery = accQuery.eq("id", targetAccountId);
  }

  const { data: accounts, error: accErr } = await accQuery;
  if (accErr) {
    console.error("Error loading active MSP accounts:", accErr);
    return new Response(JSON.stringify({ error: "Database error" }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  let evaluatedAccounts = 0;
  let totalDevices = 0;
  let totalAlertsSent = 0;
  let lastSummary: any = null;
  let lastWebhookStatus: string | null = null;

  for (const acc of accounts || []) {
    const { data: assets } = await supabase
      .from("fleet_assets")
      .select("client_name, hostname, vendor, product, model, version, ssl_vpn_enabled, wan_admin_exposed")
      .eq("msp_id", acc.id);

    if (!assets || assets.length === 0) continue;

    evaluatedAccounts++;
    totalDevices += assets.length;

    const prevSnap = (acc.last_cve_snapshot && typeof acc.last_cve_snapshot === "object") ? acc.last_cve_snapshot : {};
    const evalOut = evaluateAccountFleet(assets, advisories, prevSnap);
    lastSummary = evalOut.summary;

    const nowIso = new Date().toISOString();

    await supabase
      .from("msp_accounts")
      .update({
        last_cve_snapshot: evalOut.newSnapshot,
        last_monitored_at: nowIso,
        updated_at: nowIso,
      })
      .eq("id", acc.id);

    await supabase.from("audit_history").insert({
      msp_id: acc.id,
      total_devices: evalOut.summary.total_devices,
      critical_hits: evalOut.summary.critical_hits,
      high_hits: evalOut.summary.high_hits,
      kev_hits: evalOut.summary.kev_hits,
      exposed_hits: evalOut.summary.exposed_hits,
      summary_json: {
        source: isCronRun ? "daily_cron" : "manual_trigger",
        new_alert_devices: evalOut.newAlerts.length,
        evaluated_at: nowIso,
      },
    });

    if (evalOut.newAlerts.length > 0 && acc.webhook_url && isSafeWebhookUrl(acc.webhook_url)) {
      try {
        const payload = buildWebhookPayload(evalOut.newAlerts, acc.company_name || "", acc.webhook_url);
        const hookResp = await fetch(acc.webhook_url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
          redirect: "error",
        });
        lastWebhookStatus = hookResp.ok ? "delivered" : `HTTP ${hookResp.status}`;
        if (hookResp.ok) totalAlertsSent += evalOut.newAlerts.length;
      } catch (e: any) {
        console.error(`Webhook delivery error for ${acc.id}:`, e.message);
        lastWebhookStatus = "delivery_failed";
      }
    }
  }

  return new Response(
    JSON.stringify({
      status: "ok",
      evaluated_accounts: evaluatedAccounts,
      total_devices: totalDevices,
      new_alert_devices: totalAlertsSent,
      summary: lastSummary,
      webhook_status: lastWebhookStatus,
    }),
    { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
  );
});
