import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "jsr:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

// In-memory rate limiting store for login/auth requests: IP -> { count, resetAt }
const rateLimitMap = new Map<string, { count: number; resetAt: number }>();
const MAX_ATTEMPTS = 10;
const WINDOW_MS = 60 * 1000; // 10 attempts per minute

function isRateLimited(identifier: string): boolean {
  const now = Date.now();
  const entry = rateLimitMap.get(identifier);
  if (!entry || entry.resetAt < now) {
    rateLimitMap.set(identifier, { count: 1, resetAt: now + WINDOW_MS });
    return false;
  }
  entry.count++;
  return entry.count > MAX_ATTEMPTS;
}

function generateSecureToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const clientIp = req.headers.get("x-forwarded-for") || "unknown";
  if (isRateLimited(clientIp)) {
    return new Response(
      JSON.stringify({ error: "Too many requests. Please try again in 60 seconds." }),
      { status: 429, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
  const supabaseKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const supabase = createClient(supabaseUrl, supabaseKey);

  const url = new URL(req.url);

  // 1. Authenticate / Check Pro status
  if (req.method === "GET") {
    const authHeader = req.headers.get("authorization");
    const bearerToken = authHeader ? authHeader.replace(/^Bearer\s+/i, "").trim() : "";
    const tokenParam = (url.searchParams.get("token") || "").trim();
    const token = bearerToken || tokenParam;
    const email = (url.searchParams.get("email") || "").trim().toLowerCase();

    // Case A: Authenticate by existing Session Token
    if (token) {
      const { data: account, error } = await supabase
        .from("msp_accounts")
        .select("id, email, company_name, subscription_status, webhook_url, session_token, token_expires_at")
        .eq("session_token", token)
        .maybeSingle();

      if (error) {
        console.error("DB error looking up token:", error);
        return new Response(JSON.stringify({ error: "Authentication service error" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      if (!account || account.subscription_status !== "active") {
        return new Response(
          JSON.stringify({ active: false, error: "Session invalid or subscription inactive" }),
          { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }

      // Check expiry
      if (account.token_expires_at && new Date(account.token_expires_at).getTime() < Date.now()) {
        return new Response(
          JSON.stringify({ active: false, error: "Session expired. Please sign in again." }),
          { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }

      const { data: assets } = await supabase
        .from("fleet_assets")
        .select("client_name, hostname, vendor, product, model, version, ssl_vpn_enabled, wan_admin_exposed")
        .eq("msp_id", account.id);

      return new Response(
        JSON.stringify({
          active: true,
          token: account.session_token,
          expires_at: account.token_expires_at,
          account: {
            id: account.id,
            email: account.email,
            company_name: account.company_name,
            webhook_url: account.webhook_url,
            subscription_status: account.subscription_status,
          },
          saved_assets: assets || [],
        }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Case B: Unlock Pro via Email lookup
    if (email) {
      const { data: account, error } = await supabase
        .from("msp_accounts")
        .select("id, email, company_name, subscription_status, webhook_url, session_token, token_expires_at")
        .eq("email", email)
        .maybeSingle();

      if (error) {
        console.error("DB error during email lookup:", error);
        return new Response(JSON.stringify({ error: "Authentication service error" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      if (!account || account.subscription_status !== "active") {
        return new Response(
          JSON.stringify({ active: false, message: "This email isn't enrolled in Pro yet. Please subscribe to unlock automated monitoring." }),
          { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }

      // Issue or renew a 30-day session token
      let sessionToken = account.session_token;
      let expiresAt = account.token_expires_at;
      if (!sessionToken || !expiresAt || new Date(expiresAt).getTime() < Date.now()) {
        sessionToken = generateSecureToken();
        expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
        await supabase
          .from("msp_accounts")
          .update({
            session_token: sessionToken,
            token_expires_at: expiresAt,
            updated_at: new Date().toISOString(),
          })
          .eq("id", account.id);
      }

      const { data: assets } = await supabase
        .from("fleet_assets")
        .select("client_name, hostname, vendor, product, model, version, ssl_vpn_enabled, wan_admin_exposed")
        .eq("msp_id", account.id);

      return new Response(
        JSON.stringify({
          active: true,
          token: sessionToken,
          expires_at: expiresAt,
          account: {
            id: account.id,
            email: account.email,
            company_name: account.company_name,
            webhook_url: account.webhook_url,
            subscription_status: account.subscription_status,
          },
          saved_assets: assets || [],
        }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    return new Response(JSON.stringify({ error: "Session token or email required" }), {
      status: 400,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  // 2. Protected Action: Save Webhook & Fleet Assets (Requires Valid Session Token)
  if (req.method === "POST") {
    let body: any = {};
    try {
      body = await req.json();
    } catch {
      return new Response(JSON.stringify({ error: "Malformed JSON payload" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Extract session token from Authorization header or body
    const authHeader = req.headers.get("authorization");
    const bearerToken = authHeader ? authHeader.replace(/^Bearer\s+/i, "").trim() : "";
    const token = bearerToken || (body.token ? String(body.token).trim() : "");

    if (!token) {
      return new Response(
        JSON.stringify({ error: "Authentication required. Missing session token." }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Authenticate caller on server
    const { data: account, error: authErr } = await supabase
      .from("msp_accounts")
      .select("id, email, subscription_status, token_expires_at")
      .eq("session_token", token)
      .maybeSingle();

    if (authErr || !account) {
      return new Response(
        JSON.stringify({ error: "Invalid session token." }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    if (account.subscription_status !== "active") {
      return new Response(
        JSON.stringify({ error: "Active Pro subscription required." }),
        { status: 403, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    if (account.token_expires_at && new Date(account.token_expires_at).getTime() < Date.now()) {
      return new Response(
        JSON.stringify({ error: "Session expired. Please log in again." }),
        { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Tenant isolation: All mutations strictly bound to verified account.id
    if (typeof body.webhook_url === "string") {
      const cleanUrl = body.webhook_url.trim();
      // Basic URL validation
      if (cleanUrl && !cleanUrl.startsWith("https://")) {
        return new Response(
          JSON.stringify({ error: "Webhook URL must be a secure HTTPS endpoint." }),
          { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }
      await supabase
        .from("msp_accounts")
        .update({ webhook_url: cleanUrl, updated_at: new Date().toISOString() })
        .eq("id", account.id);
    }

    if (Array.isArray(body.assets)) {
      // Validate array bounds to prevent payload exhaustion
      if (body.assets.length > 500) {
        return new Response(
          JSON.stringify({ error: "Fleet size exceeds 500 devices limit per batch." }),
          { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }

      // Clear previous fleet assets and insert validated rows
      await supabase.from("fleet_assets").delete().eq("msp_id", account.id);

      const rows = body.assets.map((a: any) => ({
        msp_id: account.id,
        client_name: String(a.client || a.client_name || "Default Client").slice(0, 100),
        hostname: String(a.hostname || "firewall").slice(0, 100),
        vendor: String(a.vendor || "fortinet").slice(0, 50),
        product: String(a.product || "fortios").slice(0, 50),
        model: String(a.model || "").slice(0, 50),
        version: String(a.version || "").slice(0, 50),
        ssl_vpn_enabled: a.ssl_vpn_enabled === true ? true : a.ssl_vpn_enabled === false ? false : null,
        wan_admin_exposed: a.wan_admin_exposed === true ? true : a.wan_admin_exposed === false ? false : null,
        updated_at: new Date().toISOString(),
      }));

      if (rows.length > 0) {
        const { error: insertErr } = await supabase.from("fleet_assets").insert(rows);
        if (insertErr) {
          console.error("Failed to insert fleet assets:", insertErr);
          return new Response(
            JSON.stringify({ error: "Failed to store fleet assets." }),
            { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
          );
        }
      }
    }

    let testResult = null;
    if (body.test_alert && body.webhook_url && body.webhook_url.startsWith("https://")) {
      try {
        const testPayload = {
          text: `🚨 *PatchProof Pro Webhook Test*\nYour automated daily PSIRT/KEV firewall monitoring is connected. Next check scheduled for 06:15 UTC.`,
        };
        const hookResp = await fetch(body.webhook_url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(testPayload),
        });
        testResult = hookResp.ok ? "delivered" : `HTTP ${hookResp.status}`;
      } catch (e: any) {
        console.error("Webhook test failed:", e.message);
        testResult = "failed to connect";
      }
    }

    return new Response(
      JSON.stringify({
        status: "ok",
        saved_devices: Array.isArray(body.assets) ? body.assets.length : 0,
        webhook_test: testResult,
      }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }

  return new Response("Method not allowed", { status: 405, headers: corsHeaders });
});
