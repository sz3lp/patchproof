import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "jsr:@supabase/supabase-js@2";
import Stripe from "npm:stripe@^14.0.0";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://sz3lp.github.io",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

const stripeKey = Deno.env.get("STRIPE_SECRET_KEY") || "";
const stripe = stripeKey
  ? new Stripe(stripeKey, {
      apiVersion: "2023-10-16",
      httpClient: Stripe.createFetchHttpClient(),
    })
  : null;

const rateLimitMap = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(key: string, max = 12, windowMs = 60_000): boolean {
  const now = Date.now();
  const entry = rateLimitMap.get(key);
  if (!entry || entry.resetAt < now) {
    rateLimitMap.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  entry.count++;
  return entry.count <= max;
}

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function toHex(buf: ArrayBuffer | Uint8Array): string {
  const arr = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function fromHex(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

function constantTimeEqualHex(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function generateSecureToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

async function hashPassword(password: string): Promise<string> {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const derived = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100_000, hash: "SHA-256" },
    keyMaterial,
    256
  );
  return `pbkdf2$100000$${toHex(salt)}$${toHex(derived)}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = parseInt(parts[1], 10);
  const salt = fromHex(parts[2]);
  const expectedHex = parts[3];
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const derived = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    keyMaterial,
    256
  );
  return constantTimeEqualHex(toHex(derived), expectedHex);
}

function isSafeWebhookUrl(raw: string): boolean {
  if (!raw) return true; // empty clears webhook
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

const APP_HOME_URL = "https://sz3lp.github.io/patchproof/";
const PRO_AUTH_SELF_URL = "https://iwbrjogixccfpnjqicud.supabase.co/functions/v1/pro-auth";

async function signOAuthState(secret: string, payload: Record<string, unknown>): Promise<string> {
  const enc = new TextEncoder();
  const data = btoa(JSON.stringify(payload)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return `${data}.${toHex(sig)}`;
}

async function verifyOAuthState(secret: string, token: string): Promise<Record<string, any> | null> {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [data, sigHex] = parts;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const expected = toHex(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
  if (!constantTimeEqualHex(sigHex, expected)) return null;
  try {
    const b64 = data.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((data.length + 3) % 4);
    const parsed = JSON.parse(atob(b64));
    if (!parsed || typeof parsed.exp !== "number" || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

async function sendWelcomePing(hookUrl: string, companyName: string): Promise<string> {
  const lowerHook = hookUrl.toLowerCase();
  const label = companyName || "PatchProof Pro";
  const bodyMsg = "Automated daily 06:30 UTC PSIRT & CISA KEV firewall alerts are active.";
  let payload: Record<string, unknown>;

  if (lowerHook.includes("discord.com/api/webhooks") || lowerHook.includes("discordapp.com/api/webhooks")) {
    payload = { content: `**${label} — Connected**\n${bodyMsg}` };
  } else if (lowerHook.includes("logic.azure.com") || lowerHook.includes("powerplatform.com") || lowerHook.includes("webhook.office.com")) {
    payload = {
      text: `**${label} — Connected**\n\n${bodyMsg}`,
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
              { type: "TextBlock", text: `${label} — Connected`, weight: "Bolder", size: "Medium" },
              { type: "TextBlock", text: bodyMsg, wrap: true },
            ],
          },
        },
      ],
    };
  } else {
    payload = { text: `*${label} — Connected*\n${bodyMsg}` };
  }

  try {
    const hookResp = await fetch(hookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      redirect: "error",
    });
    return hookResp.ok ? "delivered" : `HTTP ${hookResp.status}`;
  } catch (e: any) {
    console.error("Webhook test failed:", e.message);
    return "failed to connect";
  }
}

async function buildAccountPayload(supabase: any, account: any, sessionToken: string, expiresAt: string) {
  const { data: assets } = await supabase
    .from("fleet_assets")
    .select("client_name, hostname, vendor, product, model, version, ssl_vpn_enabled, wan_admin_exposed")
    .eq("msp_id", account.id);

  const { data: history } = await supabase
    .from("audit_history")
    .select("created_at, total_devices, critical_hits, high_hits, kev_hits, exposed_hits, summary_json")
    .eq("msp_id", account.id)
    .order("created_at", { ascending: false })
    .limit(5);

  return {
    active: true,
    token: sessionToken,
    expires_at: expiresAt,
    needs_password_setup: !account.password_hash,
    oauth_providers: {
      slack: Boolean(Deno.env.get("SLACK_CLIENT_ID") && Deno.env.get("SLACK_CLIENT_SECRET")),
      discord: Boolean(Deno.env.get("DISCORD_CLIENT_ID") && Deno.env.get("DISCORD_CLIENT_SECRET")),
    },
    account: {
      id: account.id,
      email: account.email,
      company_name: account.company_name || "",
      webhook_url: account.webhook_url || "",
      subscription_status: account.subscription_status,
      last_monitored_at: account.last_monitored_at || null,
    },
    saved_assets: assets || [],
    recent_history: history || [],
  };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const clientIp = req.headers.get("x-forwarded-for") || "unknown";
  if (!checkRateLimit(`ip:${clientIp}`, 20, 60_000)) {
    return jsonResp({ error: "Too many requests. Please try again in a minute." }, 429);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
  const supabaseKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const supabase = createClient(supabaseUrl, supabaseKey);

  const url = new URL(req.url);
  const authHeader = req.headers.get("authorization");
  const bearerToken = authHeader ? authHeader.replace(/^Bearer\s+/i, "").trim() : "";

  // GET: OAuth callback (Slack/Discord) OR authenticated session fetch
  if (req.method === "GET") {
    const oauthCb = (url.searchParams.get("oauth_callback") || "").trim();
    if (oauthCb === "slack" || oauthCb === "discord") {
      const oauthErr = url.searchParams.get("error");
      if (oauthErr) {
        return Response.redirect(`${APP_HOME_URL}?oauth_error=${encodeURIComponent(oauthErr)}`, 302);
      }
      const code = (url.searchParams.get("code") || "").trim();
      const stateStr = (url.searchParams.get("state") || "").trim();
      const parsedState = await verifyOAuthState(supabaseKey, stateStr);
      if (!code || !parsedState || parsedState.provider !== oauthCb || !parsedState.msp_id) {
        return Response.redirect(`${APP_HOME_URL}?oauth_error=invalid_state`, 302);
      }

      const redirectUri = `${PRO_AUTH_SELF_URL}?oauth_callback=${oauthCb}`;
      let webhookUrl = "";
      let channelLabel = "";

      try {
        if (oauthCb === "slack") {
          const cid = Deno.env.get("SLACK_CLIENT_ID") || "";
          const csec = Deno.env.get("SLACK_CLIENT_SECRET") || "";
          const resp = await fetch("https://slack.com/api/oauth.v2.access", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ client_id: cid, client_secret: csec, code, redirect_uri: redirectUri }),
          });
          const data = await resp.json();
          if (!data.ok || !data.incoming_webhook?.url) {
            throw new Error(data.error || "Slack did not return a webhook URL");
          }
          webhookUrl = data.incoming_webhook.url;
          channelLabel = data.incoming_webhook.channel || "";
        } else {
          const cid = Deno.env.get("DISCORD_CLIENT_ID") || "";
          const csec = Deno.env.get("DISCORD_CLIENT_SECRET") || "";
          const resp = await fetch("https://discord.com/api/oauth2/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              client_id: cid,
              client_secret: csec,
              grant_type: "authorization_code",
              code,
              redirect_uri: redirectUri,
            }),
          });
          const data = await resp.json();
          if (!resp.ok || !data.webhook?.url) {
            throw new Error(data.error_description || data.error || "Discord did not return a webhook URL");
          }
          webhookUrl = data.webhook.url;
          channelLabel = data.webhook.name || "";
        }

        if (!isSafeWebhookUrl(webhookUrl)) {
          throw new Error("Unsafe webhook URL returned");
        }

        const { data: acc } = await supabase
          .from("msp_accounts")
          .select("id, company_name")
          .eq("id", parsedState.msp_id)
          .maybeSingle();

        if (!acc) {
          throw new Error("Account not found");
        }

        await supabase
          .from("msp_accounts")
          .update({ webhook_url: webhookUrl, updated_at: new Date().toISOString() })
          .eq("id", acc.id);

        await sendWelcomePing(webhookUrl, acc.company_name || "");
        const chParam = channelLabel ? `&channel=${encodeURIComponent(channelLabel)}` : "";
        return Response.redirect(`${APP_HOME_URL}?oauth_connected=${oauthCb}${chParam}`, 302);
      } catch (err: any) {
        console.error(`OAuth callback error (${oauthCb}):`, err.message);
        return Response.redirect(`${APP_HOME_URL}?oauth_error=${encodeURIComponent(err.message || "oauth_failed")}`, 302);
      }
    }

    const token = bearerToken;
    if (!token) {
      return jsonResp({ active: false, error: "Authentication token required." }, 401);
    }

    const { data: account, error } = await supabase
      .from("msp_accounts")
      .select("id, email, company_name, subscription_status, webhook_url, session_token, token_expires_at, password_hash, last_monitored_at")
      .eq("session_token", token)
      .maybeSingle();

    if (error) {
      console.error("Token lookup DB error:", error);
      return jsonResp({ error: "Authentication service error" }, 500);
    }

    if (!account || account.subscription_status !== "active") {
      return jsonResp({ active: false, error: "Session invalid or subscription inactive." }, 401);
    }

    if (account.token_expires_at && new Date(account.token_expires_at).getTime() < Date.now()) {
      return jsonResp({ active: false, error: "Session expired. Please sign in again." }, 401);
    }

    return jsonResp(await buildAccountPayload(supabase, account, account.session_token, account.token_expires_at));
  }

  if (req.method === "POST") {
    let body: any = {};
    try {
      body = await req.json();
    } catch {
      return jsonResp({ error: "Malformed JSON payload" }, 400);
    }

    const action = String(body.action || "").trim();
    const email = String(body.email || "").trim().toLowerCase();

    // 1. Check whether an email is an active subscriber and whether password is set
    if (action === "check_email") {
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return jsonResp({ error: "Please enter a valid email address." }, 400);
      }
      if (!checkRateLimit(`chk:${clientIp}:${email}`, 10, 60_000)) {
        return jsonResp({ error: "Too many login attempts. Please wait a minute." }, 429);
      }

      const { data: account, error } = await supabase
        .from("msp_accounts")
        .select("id, subscription_status, password_hash")
        .eq("email", email)
        .maybeSingle();

      if (error) {
        console.error("check_email DB error:", error);
        return jsonResp({ error: "Unable to verify account status." }, 500);
      }

      if (!account || account.subscription_status !== "active") {
        return jsonResp({
          active: false,
          needs_password_setup: false,
          message: "This email isn't enrolled in Pro yet. Subscribe to unlock automated monitoring.",
        });
      }

      return jsonResp({
        active: true,
        needs_password_setup: !account.password_hash,
      });
    }

    // 2. First-time password setup right after Stripe activation
    if (action === "setup_password") {
      const password = String(body.password || "");
      if (!email || password.length < 8 || password.length > 128) {
        return jsonResp({ error: "Password must be 8–128 characters." }, 400);
      }

      const { data: account, error } = await supabase
        .from("msp_accounts")
        .select("id, email, company_name, subscription_status, webhook_url, password_hash, last_monitored_at")
        .eq("email", email)
        .maybeSingle();

      if (error || !account || account.subscription_status !== "active") {
        return jsonResp({ error: "Active Pro subscription required." }, 403);
      }

      if (account.password_hash) {
        return jsonResp({ error: "Account already has a password configured. Please sign in." }, 409);
      }

      const pwHash = await hashPassword(password);
      const token = generateSecureToken();
      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

      const { error: upErr } = await supabase
        .from("msp_accounts")
        .update({
          password_hash: pwHash,
          session_token: token,
          token_expires_at: expiresAt,
          updated_at: new Date().toISOString(),
        })
        .eq("id", account.id);

      if (upErr) {
        console.error("setup_password update error:", upErr);
        return jsonResp({ error: "Unable to complete account setup." }, 500);
      }

      account.password_hash = pwHash;
      return jsonResp(await buildAccountPayload(supabase, account, token, expiresAt));
    }

    // 3. Password login
    if (action === "login") {
      const password = String(body.password || "");
      if (!email || !password) {
        return jsonResp({ error: "Email and password are required." }, 400);
      }
      if (!checkRateLimit(`login:${clientIp}:${email}`, 6, 300_000)) {
        return jsonResp({ error: "Too many sign-in attempts. Please wait 5 minutes." }, 429);
      }

      const { data: account, error } = await supabase
        .from("msp_accounts")
        .select("id, email, company_name, subscription_status, webhook_url, password_hash, last_monitored_at")
        .eq("email", email)
        .maybeSingle();

      if (error) {
        console.error("login DB error:", error);
        return jsonResp({ error: "Authentication service error." }, 500);
      }

      if (!account || account.subscription_status !== "active" || !account.password_hash) {
        return jsonResp({ error: "Invalid email or password." }, 401);
      }

      const valid = await verifyPassword(password, account.password_hash);
      if (!valid) {
        return jsonResp({ error: "Invalid email or password." }, 401);
      }

      const token = generateSecureToken();
      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

      await supabase
        .from("msp_accounts")
        .update({
          session_token: token,
          token_expires_at: expiresAt,
          updated_at: new Date().toISOString(),
        })
        .eq("id", account.id);

      return jsonResp(await buildAccountPayload(supabase, account, token, expiresAt));
    }

    // 4. Verify Checkout Session ID directly after Stripe redirect
    if (action === "verify_checkout") {
      const sessionId = String(body.session_id || "").trim();
      if (!sessionId || !stripe) {
        return jsonResp({ error: "Checkout session verification unavailable." }, 400);
      }
      try {
        const sess = await stripe.checkout.sessions.retrieve(sessionId);
        const paid = sess.payment_status === "paid" || sess.status === "complete";
        const custEmail = (sess.customer_details?.email || sess.customer_email || "").trim().toLowerCase();
        if (!paid || !custEmail) {
          return jsonResp({ error: "Checkout payment not completed." }, 402);
        }

        const customerId = typeof sess.customer === "string" ? sess.customer : (sess.customer as any)?.id;
        const subscriptionId = typeof sess.subscription === "string" ? sess.subscription : (sess.subscription as any)?.id;
        const token = generateSecureToken();
        const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

        const { data: existing } = await supabase
          .from("msp_accounts")
          .select("*")
          .eq("email", custEmail)
          .maybeSingle();

        let account = existing;
        if (!existing) {
          const { data: inserted } = await supabase
            .from("msp_accounts")
            .insert({
              email: custEmail,
              company_name: sess.customer_details?.name || "",
              stripe_customer_id: customerId,
              stripe_subscription_id: subscriptionId,
              subscription_status: "active",
              session_token: token,
              token_expires_at: expiresAt,
            })
            .select("*")
            .single();
          account = inserted;
        } else if (existing.password_hash) {
          await supabase
            .from("msp_accounts")
            .update({
              stripe_customer_id: customerId || existing.stripe_customer_id,
              stripe_subscription_id: subscriptionId || existing.stripe_subscription_id,
              subscription_status: "active",
              updated_at: new Date().toISOString(),
            })
            .eq("id", existing.id);
          return jsonResp({ active: true, needs_login: true, email: custEmail });
        } else {
          const { data: updated } = await supabase
            .from("msp_accounts")
            .update({
              stripe_customer_id: customerId || existing.stripe_customer_id,
              stripe_subscription_id: subscriptionId || existing.stripe_subscription_id,
              subscription_status: "active",
              session_token: token,
              token_expires_at: expiresAt,
              updated_at: new Date().toISOString(),
            })
            .eq("id", existing.id)
            .select("*")
            .single();
          account = updated;
        }

        return jsonResp(await buildAccountPayload(supabase, account, token, expiresAt));
      } catch (err: any) {
        console.error("verify_checkout error:", err.message);
        return jsonResp({ error: "Unable to verify Stripe checkout session." }, 400);
      }
    }

    // 5. Reset password verified via Stripe billing details (Subscription ID or Invoice Number + Last4)
    if (action === "reset_password") {
      if (!checkRateLimit(`reset:${clientIp}`, 5, 900_000)) {
        return jsonResp({ error: "Too many reset attempts. Please try again in 15 minutes." }, 429);
      }
      const verificationRef = String(body.verification_ref || "").trim();
      const newPassword = String(body.new_password || "");
      if (!email || !verificationRef || newPassword.length < 8 || newPassword.length > 128) {
        return jsonResp({ error: "Provide email, Stripe invoice/subscription/card last-4, and 8+ character password." }, 400);
      }

      const { data: account } = await supabase
        .from("msp_accounts")
        .select("*")
        .eq("email", email)
        .maybeSingle();

      if (!account || account.subscription_status !== "active") {
        return jsonResp({ error: "Verification failed." }, 403);
      }

      let verified = false;
      if (account.stripe_subscription_id && verificationRef === account.stripe_subscription_id) {
        verified = true;
      } else if (account.stripe_customer_id && verificationRef === account.stripe_customer_id) {
        verified = true;
      } else if (stripe && account.stripe_customer_id && /^\d{4}$/.test(verificationRef)) {
        try {
          const pms = await stripe.paymentMethods.list({ customer: account.stripe_customer_id, type: "card", limit: 5 });
          verified = pms.data.some((pm) => pm.card?.last4 === verificationRef);
        } catch (err: any) {
          console.error("Stripe PM check error:", err.message);
        }
      }

      if (!verified) {
        return jsonResp({ error: "Billing verification did not match your Stripe subscription ID or card last 4 digits." }, 403);
      }

      const pwHash = await hashPassword(newPassword);
      const token = generateSecureToken();
      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

      await supabase
        .from("msp_accounts")
        .update({
          password_hash: pwHash,
          session_token: token,
          token_expires_at: expiresAt,
          updated_at: new Date().toISOString(),
        })
        .eq("id", account.id);

      account.password_hash = pwHash;
      return jsonResp(await buildAccountPayload(supabase, account, token, expiresAt));
    }

    // 6. All remaining POST actions REQUIRE a valid authenticated session token
    const token = bearerToken || (body.token ? String(body.token).trim() : "");
    if (!token) {
      return jsonResp({ error: "Authentication required. Missing session token." }, 401);
    }

    const { data: account, error: authErr } = await supabase
      .from("msp_accounts")
      .select("id, email, company_name, stripe_customer_id, webhook_url, subscription_status, token_expires_at")
      .eq("session_token", token)
      .maybeSingle();

    if (authErr || !account) {
      return jsonResp({ error: "Invalid session token." }, 401);
    }
    if (account.subscription_status !== "active") {
      return jsonResp({ error: "Active Pro subscription required." }, 403);
    }
    if (account.token_expires_at && new Date(account.token_expires_at).getTime() < Date.now()) {
      return jsonResp({ error: "Session expired. Please sign in again." }, 401);
    }

    // 6a. Start OAuth 1-click connection for Slack / Discord
    if (action === "oauth_start") {
      const provider = String(body.provider || "").trim().toLowerCase();
      if (provider !== "slack" && provider !== "discord") {
        return jsonResp({ error: "Automatic OAuth is supported for Slack and Discord." }, 400);
      }
      const state = await signOAuthState(supabaseKey, {
        msp_id: account.id,
        provider,
        exp: Date.now() + 10 * 60 * 1000,
      });
      const redirectUri = `${PRO_AUTH_SELF_URL}?oauth_callback=${provider}`;
      if (provider === "slack") {
        const cid = Deno.env.get("SLACK_CLIENT_ID") || "";
        const csec = Deno.env.get("SLACK_CLIENT_SECRET") || "";
        if (!cid || !csec) {
          return jsonResp({ error: "Slack OAuth is not configured yet (set SLACK_CLIENT_ID and SLACK_CLIENT_SECRET in Supabase secrets).", unconfigured: true }, 400);
        }
        const authUrl = `https://slack.com/oauth/v2/authorize?client_id=${encodeURIComponent(cid)}&scope=incoming-webhook&redirect_uri=${encodeURIComponent(redirectUri)}&state=${encodeURIComponent(state)}`;
        return jsonResp({ url: authUrl });
      } else {
        const cid = Deno.env.get("DISCORD_CLIENT_ID") || "";
        const csec = Deno.env.get("DISCORD_CLIENT_SECRET") || "";
        if (!cid || !csec) {
          return jsonResp({ error: "Discord OAuth is not configured yet (set DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET in Supabase secrets).", unconfigured: true }, 400);
        }
        const authUrl = `https://discord.com/oauth2/authorize?client_id=${encodeURIComponent(cid)}&response_type=code&scope=webhook.incoming&redirect_uri=${encodeURIComponent(redirectUri)}&state=${encodeURIComponent(state)}`;
        return jsonResp({ url: authUrl });
      }
    }

    // 6b. Open Stripe Billing Portal
    if (action === "billing_portal") {
      if (!stripe || !account.stripe_customer_id) {
        return jsonResp({ error: "Customer billing portal is not available yet. Contact lukepreble@outlook.com to manage or cancel your subscription." }, 400);
      }
      try {
        const portal = await stripe.billingPortal.sessions.create({
          customer: account.stripe_customer_id,
          return_url: "https://sz3lp.github.io/patchproof/",
        });
        return jsonResp({ url: portal.url });
      } catch (err: any) {
        console.error("billing_portal error:", err.message);
        return jsonResp({ error: "Unable to open Stripe billing portal. Contact lukepreble@outlook.com for immediate assistance." }, 502);
      }
    }

    // 6b. GDPR Account / Data Deletion
    if (action === "delete_data") {
      await supabase.from("fleet_assets").delete().eq("msp_id", account.id);
      await supabase.from("audit_history").delete().eq("msp_id", account.id);
      await supabase
        .from("msp_accounts")
        .update({
          company_name: "",
          webhook_url: null,
          last_cve_snapshot: {},
          session_token: null,
          password_hash: null,
          updated_at: new Date().toISOString(),
        })
        .eq("id", account.id);
      return jsonResp({ status: "deleted" });
    }

    // 6c. Default / save_settings: Save MSP Name, Webhook URL & Fleet Assets
    if (typeof body.company_name === "string") {
      const cleanName = body.company_name.trim().slice(0, 120);
      await supabase
        .from("msp_accounts")
        .update({ company_name: cleanName, updated_at: new Date().toISOString() })
        .eq("id", account.id);
    }

    if (typeof body.webhook_url === "string") {
      const cleanUrl = body.webhook_url.trim();
      if (cleanUrl && !isSafeWebhookUrl(cleanUrl)) {
        return jsonResp({ error: "Webhook URL must be a valid public HTTPS endpoint." }, 400);
      }
      await supabase
        .from("msp_accounts")
        .update({ webhook_url: cleanUrl || null, updated_at: new Date().toISOString() })
        .eq("id", account.id);
    }

    if (Array.isArray(body.assets)) {
      if (body.assets.length > 500) {
        return jsonResp({ error: "Fleet size exceeds 500 devices limit per batch." }, 400);
      }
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
          return jsonResp({ error: "Failed to store fleet assets." }, 500);
        }
      }
    }

    let testResult = null;
    if (body.test_alert && body.webhook_url && isSafeWebhookUrl(String(body.webhook_url).trim())) {
      const hookUrl = String(body.webhook_url).trim();
      const label = body.company_name || account.company_name || "PatchProof Pro";
      testResult = await sendWelcomePing(hookUrl, label);
    }

    return jsonResp({
      status: "ok",
      saved_devices: Array.isArray(body.assets) ? body.assets.length : undefined,
      webhook_test: testResult,
    });
  }

  return jsonResp({ error: "Method not allowed" }, 405);
});
