import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "jsr:@supabase/supabase-js@2";
import Stripe from "npm:stripe@^14.0.0";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY") || "", {
  apiVersion: "2023-10-16",
  httpClient: Stripe.createFetchHttpClient(),
});

const webhookSecret = Deno.env.get("STRIPE_WEBHOOK_SECRET") || "";

function generateSecureToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return new Response("Method not allowed", { status: 405 });
  }

  const signature = req.headers.get("stripe-signature");
  if (!signature) {
    return new Response(JSON.stringify({ error: "Missing signature" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  if (!webhookSecret) {
    console.error("Server misconfiguration: STRIPE_WEBHOOK_SECRET is not configured");
    return new Response(JSON.stringify({ error: "Configuration error" }), {
      status: 500,
      headers: { "Content-Type": "application/json" },
    });
  }

  const body = await req.text();
  let event: Stripe.Event;

  try {
    event = await stripe.webhooks.constructEventAsync(body, signature, webhookSecret);
  } catch (err: any) {
    console.error(`Webhook signature verification failed: ${err.message}`);
    return new Response(JSON.stringify({ error: "Invalid webhook signature" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
  const supabaseKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const supabase = createClient(supabaseUrl, supabaseKey);

  // Atomic idempotency claim via primary key insert
  const { error: claimErr } = await supabase.from("processed_webhook_events").insert({
    event_id: event.id,
    event_type: event.type,
    processed_at: new Date().toISOString(),
  });

  if (claimErr) {
    if (claimErr.code === "23505") {
      console.log(`Event ${event.id} already processed. Skipping duplicate execution.`);
      return new Response(JSON.stringify({ received: true, duplicate: true }), {
        headers: { "Content-Type": "application/json" },
        status: 200,
      });
    }
    console.error("Database error inserting event idempotency record:", claimErr);
    return new Response(JSON.stringify({ error: "Idempotency check failed" }), {
      headers: { "Content-Type": "application/json" },
      status: 500,
    });
  }

  console.log(`Processing verified Stripe event: ${event.type} (${event.id})`);

  if (event.type === "checkout.session.completed") {
    const session = event.data.object as any;
    const email = (session.customer_details?.email || session.customer_email || "").trim().toLowerCase();
    const customerId = typeof session.customer === "string" ? session.customer : session.customer?.id;
    const subscriptionId = typeof session.subscription === "string" ? session.subscription : session.subscription?.id;

    let companyName = session.customer_details?.name || "";
    if (session.custom_fields) {
      const mspField = session.custom_fields.find((f: any) => f.key === "msp_name");
      if (mspField?.text?.value) {
        companyName = mspField.text.value;
      }
    }

    if (email) {
      const { data: existing } = await supabase
        .from("msp_accounts")
        .select("id, company_name, session_token, token_expires_at")
        .eq("email", email)
        .maybeSingle();

      const token = existing?.session_token || generateSecureToken();
      const expiresAt = existing?.token_expires_at || new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

      const { error: upsertErr } = await supabase.from("msp_accounts").upsert(
        {
          email,
          company_name: existing?.company_name || companyName,
          stripe_customer_id: customerId,
          stripe_subscription_id: subscriptionId,
          subscription_status: "active",
          session_token: token,
          token_expires_at: expiresAt,
          updated_at: new Date().toISOString(),
        },
        { onConflict: "email" }
      );

      if (upsertErr) {
        console.error("Failed to upsert msp_account:", upsertErr);
      } else {
        console.log(`Successfully activated MSP account for ${email}`);
      }
    }
  } else if (event.type === "customer.subscription.deleted") {
    const sub = event.data.object as any;
    const customerId = typeof sub.customer === "string" ? sub.customer : sub.customer?.id;
    if (customerId) {
      await supabase
        .from("msp_accounts")
        .update({
          subscription_status: "canceled",
          session_token: null,
          updated_at: new Date().toISOString(),
        })
        .eq("stripe_customer_id", customerId);
      console.log(`Canceled subscription and revoked session for customer ${customerId}`);
    }
  } else if (event.type === "customer.subscription.updated") {
    const sub = event.data.object as any;
    const customerId = typeof sub.customer === "string" ? sub.customer : sub.customer?.id;
    const status =
      sub.status === "active" || sub.status === "trialing"
        ? "active"
        : sub.status === "past_due"
        ? "past_due"
        : "canceled";
    if (customerId) {
      const updateData: any = {
        subscription_status: status,
        updated_at: new Date().toISOString(),
      };
      if (status === "canceled") {
        updateData.session_token = null;
      }
      await supabase.from("msp_accounts").update(updateData).eq("stripe_customer_id", customerId);
      console.log(`Updated subscription status to ${status} for customer ${customerId}`);
    }
  } else if (event.type === "invoice.payment_failed") {
    const inv = event.data.object as any;
    const customerId = typeof inv.customer === "string" ? inv.customer : inv.customer?.id;
    if (customerId) {
      await supabase
        .from("msp_accounts")
        .update({ subscription_status: "past_due", updated_at: new Date().toISOString() })
        .eq("stripe_customer_id", customerId);
      console.log(`Marked account past_due for failed invoice on customer ${customerId}`);
    }
  }

  return new Response(JSON.stringify({ received: true }), {
    headers: { "Content-Type": "application/json" },
    status: 200,
  });
});
