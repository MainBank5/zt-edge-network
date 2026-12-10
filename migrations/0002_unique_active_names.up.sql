-- Revoke-by-name must be unambiguous: at most one ACTIVE API key per name.
create unique index api_keys_active_name_idx on api_keys (name) where revoked_at is null;
