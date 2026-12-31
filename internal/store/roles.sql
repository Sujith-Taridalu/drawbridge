-- The database's two roles. A superuser runs this once, when the database is
-- made: deploy/kind/drawbridge.yaml at initdb, scripts/dev-db.sh for make db,
-- CI before its tests, and the store tests. It is not a migration because
-- the role that runs migrations may change the schema but not make roles.
--
--   drawbridge      owns the database and its schema; "drawbridge-api
--                   migrate" signs in as it, and nothing else does
--   drawbridge_api  the API at run time: reads and writes rows, owns nothing
--                   (migrations/005_runtime_role.sql grants it)
--
-- Neither has a password. Where they sign in over the network, pg_hba.conf
-- accepts only a client certificate. Running this again changes nothing.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'drawbridge') THEN
    CREATE ROLE drawbridge LOGIN;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'drawbridge_api') THEN
    CREATE ROLE drawbridge_api LOGIN;
  END IF;
  EXECUTE format('ALTER DATABASE %I OWNER TO drawbridge', current_database());
END
$$;
