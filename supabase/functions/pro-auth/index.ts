import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "jsr:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
  const supabaseKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const supabase = createClient(supabaseUrl, supabaseKey);

  const url = new URL(req.url);

  // 1. Check Pro status by email
  if (req.method === "GET") {
    const email = (url.searchParams.get("email") || "").trim().toLowerCase();
    if (!email) {
      return new Response(JSON.stringify({ error: "Email required" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const { data: account, error } = await supabase
      .from("msp_accounts")
      .select("id, email, company_name, subscription_status, webhook_url, created_at")
      .eq("email", email)
      .maybeSingle();

    if (error) {
      return new Response(JSON.stringify({ error: error.message }), {
        status: 500,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    if (!account || account.subscription_status !== "active") {
      return new Response(
        JSON.stringify({ active: false, message: "No active subscription found for this email." }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Also fetch their currently saved fleet assets
    const { data: assets } = await supabase
      .from("fleet_assets")
      .select("client_name, hostname, vendor, product, model, version, ssl_vpn_enabled, wan_admin_exposed")
      .eq("msp_id", account.id);

    return new Response(
      JSON.stringify({
        active: true,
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

  // 2. Save Webhook & Fleet Assets
  if (req.method === "POST") {
    let body: any = {};
    try {
      body = await req.json();
    } catch {
      return new Response(JSON.stringify({ error: "Invalid JSON" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const email = (body.email || "").trim().toLowerCase();
    if (!email) {
      return new Response(JSON.stringify({ error: "Email required" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Verify active account
    const { data: account, error: accErr } = await supabase
      .from("msp_accounts")
      .select("id, subscription_status")
      .eq("email", email)
      .maybeSingle();

    if (accErr || !account || account.subscription_status !== "active") {
      return new Response(
        JSON.stringify({ error: "Active Pro subscription required to save fleet monitoring." }),
        { status: 403, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Update webhook URL if provided
    if (typeof body.webhook_url === "string") {
      await supabase
        .from("msp_accounts")
        .update({ webhook_url: body.webhook_url.trim(), updated_at: new Date().toISOString() })
        .eq("id", account.id);
    }

    // Save fleet assets if provided
    if (Array.isArray(body.assets)) {
      // Clear previous fleet assets and insert new list
      await supabase.from("fleet_assets").delete().eq("msp_id", account.id);

      const rows = body.assets.map((a: any) => ({
        msp_id: account.id,
        client_name: a.client || a.client_name || "Default Client",
        hostname: a.hostname || "firewall",
        vendor: a.vendor || "fortinet",
        product: a.product || "fortios",
        model: a.model || "",
        version: a.version || "",
        ssl_vpn_enabled: a.ssl_vpn_enabled ?? null,
        wan_admin_exposed: a.wan_admin_exposed ?? null,
        updated_at: new Date().toISOString(),
      }));

      if (rows.length > 0) {
        const { error: insertErr } = await supabase.from("fleet_assets").insert(rows);
        if (insertErr) {
          console.error("Failed to insert fleet assets:", insertErr);
        }
      }
    }

    // If test_alert is true and webhook_url is present, send test ping
    let testResult = null;
    if (body.test_alert && body.webhook_url) {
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
        testResult = `failed: ${e.message}`;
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
