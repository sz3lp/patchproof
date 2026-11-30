-- PatchProof Security Hardening Migration
-- Checklist Items: 6 (Session Expiry), 11/12 (Caller Authorization), 21/22 (Webhook Idempotency & Signature)

-- 1. Webhook Idempotency Table
create table if not exists public.processed_webhook_events (
  event_id text primary key,
  event_type text not null,
  processed_at timestamptz not null default now()
);

alter table public.processed_webhook_events enable row level security;

do $$
begin
  if not exists (
    select 1 from pg_policies 
    where schemaname = 'public' 
      and tablename = 'processed_webhook_events' 
      and policyname = 'Service role manages processed_webhook_events'
  ) then
    create policy "Service role manages processed_webhook_events" 
      on public.processed_webhook_events 
      for all 
      using (auth.role() = 'service_role') 
      with check (auth.role() = 'service_role');
  end if;
end $$;

-- 2. Session Tokens & Expiry for Authenticated MSPs
alter table public.msp_accounts
  add column if not exists session_token text unique,
  add column if not exists token_expires_at timestamptz;

create index if not exists idx_msp_accounts_session_token on public.msp_accounts(session_token);
