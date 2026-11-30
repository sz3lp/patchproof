# PatchProof Disaster Recovery Runbook (Plan B)

This runbook defines exact operational steps to recover PatchProof services in the event of an outage, faulty deployment, or data corruption.

---

## 1. Web Frontend (GitHub Pages) Outage or Broken Release

### Symptom
- GitHub Pages returns 404, blank page, or broken UI script errors after a push to `main`.

### Immediate Rollback Procedure
1. Identify the last known good commit:
   ```bash
   git log --oneline -n 5
   ```
2. Revert the problematic commit and push:
   ```bash
   git revert HEAD --no-edit
   git push origin main
   ```
3. GitHub Actions (`.github/workflows/deploy-pages.yml`) will automatically build and redeploy the clean version in ~20 seconds.
4. Verify the live site:
   ```bash
   curl -I https://sz3lp.github.io/patchproof/
   ```

---

## 2. Supabase Edge Functions Failure (`pro-auth`, `stripe-webhook`, or `daily-monitor`)

### Symptom
- Pro authentication returns HTTP 500, Stripe webhook returns HTTP 500 / 400, or daily `06:30 UTC` fleet cron fails.

### Diagnostics
1. Check live Edge Function logs in Supabase Console:
   - Supabase Project: `iwbrjogixccfpnjqicud`
   - URL: `https://supabase.com/dashboard/project/iwbrjogixccfpnjqicud/functions`
2. Test endpoint health directly:
   ```bash
   curl -s -X POST -H "Content-Type: application/json" -d '{"action":"check_email","email":"lukepreble@outlook.com"}' "https://iwbrjogixccfpnjqicud.supabase.co/functions/v1/pro-auth"
   ```

### Redeployment / Rollback
1. Redeploy known working Edge Function code from local repository:
   ```bash
   supabase functions deploy pro-auth --no-verify-jwt
   supabase functions deploy stripe-webhook --no-verify-jwt
   supabase functions deploy daily-monitor --no-verify-jwt
   ```
2. Verify environment secrets:
   - `STRIPE_SECRET_KEY`
   - `STRIPE_WEBHOOK_SECRET`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `SUPABASE_URL`

---

## 3. Database Outage or Data Recovery

### Point-in-Time Recovery (PITR)
- Supabase project `iwbrjogixccfpnjqicud` runs on PostgreSQL 17 GA with automated write-ahead log (WAL) backups.
- To restore the database to an earlier timestamp:
  1. Open [Supabase Dashboard > Database > Backups](https://supabase.com/dashboard/project/iwbrjogixccfpnjqicud/database/backups).
  2. Select Point in Time Restore and choose the target timestamp.

### Local Snapshot Export
- To take an immediate cold backup of active subscriber accounts and fleet assets:
  ```sql
  SELECT json_agg(m) FROM (SELECT * FROM public.msp_accounts) m;
  SELECT json_agg(f) FROM (SELECT * FROM public.fleet_assets) f;
  ```

---

## 4. Emergency Contacts & Escalation

- **Technical Lead / Operations:** Luke Preble (`lukepreble@outlook.com`)
- **Stripe Dashboard:** [dashboard.stripe.com](https://dashboard.stripe.com)
- **Supabase Status:** [status.supabase.com](https://status.supabase.com)
- **GitHub Status:** [githubstatus.com](https://www.githubstatus.com)
