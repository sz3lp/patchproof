-- PatchProof Supabase Postgres Schema
-- Applied to project: iwbrjogixccfpnjqicud

-- 1. MSP Accounts (Subscribers)
create table if not exists public.msp_accounts (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  email text not null unique,
  company_name text,
  stripe_customer_id text unique,
  stripe_subscription_id text unique,
  subscription_status text not null default 'active' check (subscription_status in ('active', 'past_due', 'canceled', 'trialing', 'incomplete')),
  webhook_url text,
  monthly_reports_enabled boolean not null default true
);

-- 2. Fleet Assets (Firewalls monitored per MSP)
create table if not exists public.fleet_assets (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  msp_id uuid not null references public.msp_accounts(id) on delete cascade,
  client_name text not null default 'Default Client',
  hostname text not null,
  vendor text not null,
  product text not null,
  model text not null default '',
  version text not null,
  ssl_vpn_enabled boolean default null,
  wan_admin_exposed boolean default null
);

-- 3. Audit History & Compliance Snapshots
create table if not exists public.audit_history (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  msp_id uuid not null references public.msp_accounts(id) on delete cascade,
  total_devices int not null default 0,
  critical_hits int not null default 0,
  high_hits int not null default 0,
  kev_hits int not null default 0,
  exposed_hits int not null default 0,
  summary_json jsonb not null default '{}'::jsonb
);

-- Indexes for performance
create index if not exists idx_fleet_assets_msp_id on public.fleet_assets(msp_id);
create index if not exists idx_audit_history_msp_id on public.audit_history(msp_id);
create index if not exists idx_msp_accounts_stripe_customer on public.msp_accounts(stripe_customer_id);

-- Enable Row Level Security (RLS)
alter table public.msp_accounts enable row level security;
alter table public.fleet_assets enable row level security;
alter table public.audit_history enable row level security;

-- Policies for backend / service role access
create policy "Service role manages msp_accounts" on public.msp_accounts for all using (auth.role() = 'service_role') with check (auth.role() = 'service_role');
create policy "Service role manages fleet_assets" on public.fleet_assets for all using (auth.role() = 'service_role') with check (auth.role() = 'service_role');
create policy "Service role manages audit_history" on public.audit_history for all using (auth.role() = 'service_role') with check (auth.role() = 'service_role');
