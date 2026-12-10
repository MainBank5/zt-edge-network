-- Fails if any non-UUID tunnel id has been stored; that is intentional.
alter table apps drop constraint if exists apps_tunnel_id_format;
alter table apps alter column tunnel_id type uuid using tunnel_id::uuid;
