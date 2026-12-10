-- Tunnel ids are identifiers chosen by the control plane and embedded in agent certificates
-- (URI SAN). They are NOT necessarily UUIDs, so store them as text with the same format
-- check the CA and the API enforce. A tunnels table with a foreign key arrives with enrollment.
alter table apps alter column tunnel_id type text using tunnel_id::text;
alter table apps add constraint apps_tunnel_id_format
  check (tunnel_id is null or tunnel_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$');
