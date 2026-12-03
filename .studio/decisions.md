# PatchProof Studio Decisions & Deferred Items

- **Email OTP Password Reset & Persistent Rate Limit Table (Deferred — requires DB migration + email provider secret):** Replacing Stripe `sub_` / `last4` verification in `reset_password` with a signed single-use email OTP and migrating the in-memory rate-limit `Map` to a Postgres table requires an outbound email integration (e.g. Resend/Postmark) and a new Supabase schema migration.
- **Dedicated `OAUTH_STATE_SECRET` (Deferred — requires Supabase Edge Function secret provisioning):** Currently `pro-auth` derives OAuth HMAC state signing from `SUPABASE_SERVICE_ROLE_KEY`; provision `OAUTH_STATE_SECRET` via `supabase secrets set` before switching.
- **Open Graph Social Preview Image (`og-image.png`) & Custom Domain (Deferred):** Hosting on `sz3lp.github.io/patchproof/` and adding a 1200x630 `og:image` PNG are deferred until custom domain DNS is configured.
