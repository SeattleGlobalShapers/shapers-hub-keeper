-- Error alerts: the app, and the google and files functions, report problems here; global admins see
-- them on the Global admin page and get an email (through Brevo) when a new one appears.
--
-- Reports hold what went wrong, the page (never which member or project), the app version, the browser
-- and the hub. Email addresses are blanked out of messages. The same problem is counted, not repeated.

create table public.error_reports (
  id uuid primary key default gen_random_uuid(),
  fingerprint text not null unique,
  source text not null check (source in ('app', 'google', 'files')),
  message text not null,
  detail text not null default '',
  page text not null default '',
  version text not null default '',
  browser text not null default '',
  hub_id uuid references public.hubs(id) on delete set null,
  count integer not null default 1,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  emailed boolean not null default false
);
alter table public.error_reports enable row level security;
create policy "Admins see problems" on public.error_reports for select to authenticated using ((select public.is_admin()));
create policy "Admins mark problems fixed" on public.error_reports for delete to authenticated using ((select public.is_admin()));
grant select, delete on public.error_reports to authenticated;
grant select, insert, update, delete on public.error_reports to service_role;

-- Anyone using the app can report a problem (also before signing in: the sign-in pages can break too).
-- Only the functions can report as 'google' or 'files'. At most 300 new problems a day are kept, so a
-- flood can't fill the table; repeats of a known problem only add to its count.
create function public.report_error(p_source text, p_message text, p_detail text default '', p_page text default '',
                                    p_version text default '', p_browser text default '') returns void
language plpgsql security definer set search_path = '' as $$
declare
  email constant text := '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}';
  v_msg text := left(regexp_replace(trim(coalesce(p_message, '')), email, '<email>', 'g'), 500);
  v_detail text := left(regexp_replace(coalesce(p_detail, ''), email, '<email>', 'g'), 4000);
  v_fp text;
begin
  if p_source not in ('app', 'google', 'files') or v_msg = '' then return; end if;
  if p_source <> 'app' and coalesce(auth.role(), '') <> 'service_role' then return; end if;
  -- The same problem: same place, same message (numbers aside), same line of code (whatever the version)
  v_fp := md5(p_source || '|' || regexp_replace(v_msg, '\d+', '#', 'g') || '|' ||
    regexp_replace(regexp_replace(split_part(v_detail, E'\n', 2), '-[A-Za-z0-9_-]{8}\.js', '.js', 'g'), ':\d+(:\d+)?', '', 'g'));
  update public.error_reports set count = count + 1, last_seen = now(), version = left(coalesce(p_version, ''), 60),
      page = left(coalesce(p_page, ''), 60), hub_id = coalesce(public.current_hub_id(), hub_id)
    where fingerprint = v_fp;
  if found then return; end if;
  if (select count(*) from public.error_reports where first_seen > now() - interval '1 day') >= 300 then return; end if;
  insert into public.error_reports (fingerprint, source, message, detail, page, version, browser, hub_id)
    values (v_fp, p_source, v_msg, v_detail, left(coalesce(p_page, ''), 60), left(coalesce(p_version, ''), 60),
            left(coalesce(p_browser, ''), 200), public.current_hub_id())
    on conflict (fingerprint) do update set count = public.error_reports.count + 1, last_seen = now();
end $$;
revoke execute on function public.report_error(text, text, text, text, text, text) from public;
grant execute on function public.report_error(text, text, text, text, text, text) to anon, authenticated, service_role;

-- Who gets the emails: the global admins
create function public.admin_emails() returns setof text
language sql stable security definer set search_path = '' as $$
  select u.email from public.admins a join auth.users u on u.id = a.user_id where u.email is not null
$$;
revoke execute on function public.admin_emails() from public, anon, authenticated;
grant execute on function public.admin_emails() to service_role;

-- Every hour, if there's a new problem, ask the files function to email the admins about it.
-- Uses the same Vault entries as the task reminders and nightly backups.
create function public.error_alerts() returns void
language plpgsql security definer set search_path = '' as $$
declare v_url text; v_secret text;
begin
  if not exists (select 1 from public.error_reports where not emailed) then return; end if;
  select decrypted_secret into v_url from vault.decrypted_secrets where name = 'hubkeeper_function_url';
  select decrypted_secret into v_secret from vault.decrypted_secrets where name = 'hubkeeper_cron_secret';
  if v_url is null or v_secret is null then return; end if;
  perform net.http_post(
    url := regexp_replace(v_url, '/google/?$', '/files'),
    headers := jsonb_build_object('Content-Type', 'application/json', 'x-hubkeeper-cron', v_secret),
    body := '{"action": "alerts"}'::jsonb,
    timeout_milliseconds := 30000
  );
end $$;
revoke execute on function public.error_alerts() from public, anon, authenticated;

select cron.schedule('hubkeeper-error-alerts', '17 * * * *', $$select public.error_alerts()$$);
