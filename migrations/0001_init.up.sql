-- Phase 1 schema. Run with golang-migrate, goose, or atlas.
create extension if not exists pgcrypto;

create table api_keys (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  key_hash    bytea not null unique,          -- sha256 of the key; show key once at creation
  created_at  timestamptz not null default now(),
  revoked_at  timestamptz
);

create table apps (
  id          uuid primary key default gen_random_uuid(),
  hostname    text not null unique check (hostname = lower(hostname)),
  origin_url  text,                            -- Phase 1: direct origin
  tunnel_id   uuid,                            -- Phase 2: routed through a tunnel instead
  enabled     boolean not null default true,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  check (origin_url is not null or tunnel_id is not null)
);

create table edges (
  id               uuid primary key default gen_random_uuid(),
  name             text not null unique,
  region           text not null,
  token_hash       bytea not null unique,      -- upgraded to mTLS identity later
  last_seen_at     timestamptz,
  applied_version  bigint not null default 0,
  revoked_at       timestamptz
);

-- Single row. Bumped in the SAME transaction as any change to apps (and later policies/tunnels).
create table config_state (
  id       boolean primary key default true check (id),
  version  bigint not null default 0
);
insert into config_state default values;

create table audit_log (
  id           bigserial primary key,
  ts           timestamptz not null default now(),
  actor        text not null,
  action       text not null,                  -- app.create, app.update, edge.enroll ...
  target_type  text not null,
  target_id    text not null,
  detail       jsonb
);
create index audit_log_ts_idx on audit_log (ts desc);

-- Make the audit log append-only at the DB level.
create or replace function audit_log_immutable() returns trigger as $$
begin
  raise exception 'audit_log is append-only';
end;
$$ language plpgsql;

create trigger audit_log_no_update before update or delete on audit_log
  for each row execute function audit_log_immutable();
