-- GDA Digital Project Dashboard: run this ONCE in Supabase > SQL Editor > New query > Run

create table if not exists gda_roles(user_id uuid primary key references auth.users on delete cascade, role text not null check (role in ('admin','editor','viewer')));
create table if not exists gda_records(seq bigint generated always as identity, module text not null, id text not null, data jsonb not null, created_at timestamptz default now(), updated_at timestamptz default now(), updated_by uuid, deleted_at timestamptz, primary key(module,id));
create index if not exists gda_records_seq on gda_records(seq);
create table if not exists gda_meta(key text primary key, value jsonb not null, updated_at timestamptz default now());
create table if not exists gda_audit(id bigserial primary key, at timestamptz default now(), user_id uuid, action text, module text, record_id text, old_data jsonb, new_data jsonb);
create table if not exists system_heartbeat(id int primary key, last_ping timestamptz default now());
insert into system_heartbeat(id) values (1) on conflict do nothing;

create or replace function gda_role() returns text language sql stable security definer set search_path = public as $$ select role from public.gda_roles where user_id = auth.uid() $$;
grant execute on function gda_role() to authenticated;

create or replace function gda_touch() returns trigger language plpgsql as $$ begin new.updated_at = now(); new.updated_by = auth.uid(); return new; end $$;
drop trigger if exists t_touch on gda_records;
create trigger t_touch before insert or update on gda_records for each row execute function gda_touch();

create or replace function gda_log() returns trigger language plpgsql security definer set search_path = public as $$
declare a text := tg_op; m text; i text;
begin
  if tg_op = 'DELETE' then m := old.module; i := old.id;
  else m := new.module; i := new.id; end if;
  if tg_op = 'UPDATE' and new.deleted_at is not null and old.deleted_at is null then a := 'SOFT_DELETE'; end if;
  insert into gda_audit(user_id, action, module, record_id, old_data, new_data)
  values (auth.uid(), a, m, i, case when tg_op <> 'INSERT' then old.data end, case when tg_op <> 'DELETE' then new.data end);
  return coalesce(new, old);
end $$;
drop trigger if exists t_log on gda_records;
create trigger t_log after insert or update or delete on gda_records for each row execute function gda_log();

create or replace function gda_meta_touch() returns trigger language plpgsql as $$ begin new.updated_at = now(); return new; end $$;
drop trigger if exists t_meta_touch on gda_meta;
create trigger t_meta_touch before insert or update on gda_meta for each row execute function gda_meta_touch();

alter table gda_roles enable row level security;
alter table gda_records enable row level security;
alter table gda_meta enable row level security;
alter table gda_audit enable row level security;
alter table system_heartbeat enable row level security;

drop policy if exists roles_self on gda_roles;   create policy roles_self on gda_roles for select to authenticated using (user_id = auth.uid() or gda_role() = 'admin');
drop policy if exists roles_admin on gda_roles;  create policy roles_admin on gda_roles for all to authenticated using (gda_role() = 'admin') with check (gda_role() = 'admin');
drop policy if exists rec_read on gda_records;   create policy rec_read on gda_records for select to authenticated using (gda_role() is not null and (module not in ('acc','icms') or gda_role() in ('admin','editor')));
drop policy if exists rec_ins on gda_records;    create policy rec_ins on gda_records for insert to authenticated with check (gda_role() in ('admin','editor'));
drop policy if exists rec_upd on gda_records;    create policy rec_upd on gda_records for update to authenticated using (gda_role() in ('admin','editor')) with check (gda_role() in ('admin','editor'));
drop policy if exists rec_del on gda_records;    create policy rec_del on gda_records for delete to authenticated using (gda_role() = 'admin');
drop policy if exists meta_read on gda_meta;     create policy meta_read on gda_meta for select to authenticated using (gda_role() is not null and (key not like 'backup:%' or gda_role() = 'admin'));
drop policy if exists meta_ins on gda_meta;      create policy meta_ins on gda_meta for insert to authenticated with check (gda_role() in ('admin','editor') and (key not like 'backup:%' or gda_role() = 'admin'));
drop policy if exists meta_upd on gda_meta;      create policy meta_upd on gda_meta for update to authenticated using (gda_role() in ('admin','editor') and (key not like 'backup:%' or gda_role() = 'admin')) with check (gda_role() in ('admin','editor') and (key not like 'backup:%' or gda_role() = 'admin'));
drop policy if exists meta_del on gda_meta;      create policy meta_del on gda_meta for delete to authenticated using (gda_role() = 'admin');
drop policy if exists audit_read on gda_audit;   create policy audit_read on gda_audit for select to authenticated using (gda_role() = 'admin');
drop policy if exists hb_read on system_heartbeat; create policy hb_read on system_heartbeat for select to anon, authenticated using (true);
drop policy if exists hb_upd on system_heartbeat;  create policy hb_upd on system_heartbeat for update to authenticated using (gda_role() is not null) with check (gda_role() is not null);

create or replace function gda_claim_admin() returns text language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then return null; end if;
  if not exists (select 1 from gda_roles where role = 'admin') then
    insert into gda_roles(user_id, role) values (auth.uid(), 'admin') on conflict (user_id) do update set role = 'admin';
  end if;
  return (select role from gda_roles where user_id = auth.uid());
end $$;
grant execute on function gda_claim_admin() to authenticated;

-- No extra step needed: the first person who clicks "First time? Create my password" on the login page becomes admin.
-- (Manual alternative, if you created the user in Authentication > Users yourself:)
-- insert into gda_roles(user_id, role) select id, 'admin' from auth.users where email = 'admin@gda.example.com' on conflict (user_id) do update set role = 'admin';

-- OPTIONAL: scheduled keep-alive inside the database (enable pg_cron in Database > Extensions)
-- select cron.schedule('gda-keepalive', '0 */6 * * *', $$ update system_heartbeat set last_ping = now() where id = 1 $$);
