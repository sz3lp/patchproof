import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "jsr:@supabase/supabase-js@2";
import Stripe from "npm:stripe@^14.0.0";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY") || "", {
  apiVersion: "2023-10-16",
  httpClient: Stripe.createFetchHttpClient(),
});

const webhookSecret = Deno.env.get("STRIPE_WEBHOOK_SECRET") || "";

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return new Response("Method not allowed", { status: 405 });
  }

  const signature = req.headers.get("stripe-signature");
  const body = await req.text();

  let event: Stripe.Event;

  try {
    if (webhookSecret && signature) {
      event = await stripe.webhooks.constructEventAsync(body, signature, webhookSecret);
    } else {
      event = JSON.parse(body) as Stripe.Event;
    }
  } catch (err: any) {
    console.error(`Webhook signature verification failed: ${err.message}`);
    return new Response(`Webhook Error: ${err.message}`, { status: 400 });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
  const supabaseKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const supabase = createClient(supabaseUrl, supabaseKey);

  console.log(`Processing Stripe event: ${event.type}`);

  if (event.type === "checkout.session.completed") {
    const session = event.data.object as any;
    const email = session.customer_details?.email || session.customer_email || "";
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
      const { error } = await supabase.from("msp_accounts").upsert({
        email: email.toLowerCase(),
        company_name: companyName,
        stripe_customer_id: customerId,
        stripe_subscription_id: subscriptionId,
        subscription_status: "active",
        updated_at: new Date().toISOString(),
      }, { onConflict: "email" });

      if (error) {
        console.error("Failed to upsert msp_account:", error);
      } else {
        console.log(`Upserted MSP account for ${email}`);
      }
    }
  } else if (event.type === "customer.subscription.deleted") {
    const sub = event.data.object as any;
    const customerId = typeof sub.customer === "string" ? sub.customer : sub.customer?.id;
    if (customerId) {
      await supabase
        .from("msp_accounts")
        .update({ subscription_status: "canceled", updated_at: new Date().toISOString() })
        .eq("stripe_customer_id", customerId);
      console.log(`Canceled subscription for customer ${customerId}`);
    }
  } else if (event.type === "customer.subscription.updated") {
    const sub = event.data.object as any;
    const customerId = typeof sub.customer === "string" ? sub.customer : sub.customer?.id;
    const status = sub.status === "active" ? "active" : sub.status === "past_due" ? "past_due" : "canceled";
    if (customerId) {
      await supabase
        .from("msp_accounts")
        .update({ subscription_status: status, updated_at: new Date().toISOString() })
        .eq("stripe_customer_id", customerId);
    }
  }

  return new Response(JSON.stringify({ received: true }), {
    headers: { "Content-Type": "application/json" },
    status: 200,
  });
});
