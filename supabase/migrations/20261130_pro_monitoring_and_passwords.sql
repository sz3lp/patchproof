-- PatchProof Pro Monitoring, Password Security, and Daily Automated Cron

create extension if not exists pg_cron with schema pg_catalog;
create extension if not exists pg_net with schema extensions;

-- 1. Add password hash and monitoring state columns to msp_accounts
alter table public.msp_accounts
  add column if not exists password_hash text,
  add column if not exists last_cve_snapshot jsonb not null default '{}'::jsonb,
  add column if not exists last_monitored_at timestamptz;

-- 2. Internal cron key table (service_role only via RLS)
create table if not exists public.internal_cron_keys (
  id text primary key,
  secret_token text not null,
  created_at timestamptz not null default now()
);

alter table public.internal_cron_keys enable row level security;

do $$
begin
  if not exists (
    select 1 from pg_policies
    where schemaname = 'public'
      and tablename = 'internal_cron_keys'
      and policyname = 'Service role manages internal_cron_keys'
  ) then
    create policy "Service role manages internal_cron_keys"
      on public.internal_cron_keys
      for all
      using (auth.role() = 'service_role')
      with check (auth.role() = 'service_role');
  end if;
end $$;

insert into public.internal_cron_keys (id, secret_token)
values ('daily_monitor', encode(extensions.gen_random_bytes(32), 'hex'))
on conflict (id) do nothing;

-- 3. Schedule daily automated fleet check at 06:30 UTC (after 06:15 UTC feed sync)
do $$
begin
  if exists (select 1 from cron.job where jobname = 'patchproof-daily-monitor') then
    perform cron.unschedule('patchproof-daily-monitor');
  end if;
end $$;

select cron.schedule(
  'patchproof-daily-monitor',
  '30 6 * * *',
  $cron$
  select net.http_post(
    url := 'https://iwbrjogixccfpnjqicud.supabase.co/functions/v1/daily-monitor',
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'x-cron-secret', (select secret_token from public.internal_cron_keys where id = 'daily_monitor')
    ),
    body := '{"source":"pg_cron"}'::jsonb
  );
  $cron$
);
