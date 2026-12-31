-- The API signs in as drawbridge_api (internal/store/roles.sql), which may
-- read and write rows but owns nothing: it cannot create, alter, drop or
-- truncate a table, so a compromised API cannot change the schema. Tables
-- and sequences that later migrations make get the same grants, by
-- default privileges of the role that runs the migrations.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO drawbridge_api;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO drawbridge_api;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO drawbridge_api;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO drawbridge_api;

-- The API reads which migrations have run, to wait for them. It may not
-- record one, or forget one so that it runs again.
REVOKE INSERT, UPDATE, DELETE ON schema_migrations FROM drawbridge_api;
