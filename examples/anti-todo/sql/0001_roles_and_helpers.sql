-- Iteration 0a — Migration 0001: Role Topology, Session Pinning, Default Privileges & Core Helpers
-- Requires PostgreSQL 18+. Executed as cluster admin during template bootstrap.

DO $$
BEGIN
  IF current_setting('server_version_num')::int < 180000 THEN
    RAISE EXCEPTION 'pgcanon requires PostgreSQL 18+, found %', current_setting('server_version');
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Distinct Roles (Runtime pools vs NOLOGIN NOBYPASSRLS definers vs migrator)
-- ---------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'migrator') THEN
    CREATE ROLE migrator LOGIN BYPASSRLS PASSWORD 'pgcanon_migrator';
  ELSE
    ALTER ROLE migrator WITH LOGIN BYPASSRLS PASSWORD 'pgcanon_migrator';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_web') THEN
    CREATE ROLE app_web LOGIN NOBYPASSRLS PASSWORD 'pgcanon_app_web';
  ELSE
    ALTER ROLE app_web WITH LOGIN NOBYPASSRLS PASSWORD 'pgcanon_app_web';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_worker') THEN
    CREATE ROLE app_worker LOGIN NOBYPASSRLS PASSWORD 'pgcanon_app_worker';
  ELSE
    ALTER ROLE app_worker WITH LOGIN NOBYPASSRLS PASSWORD 'pgcanon_app_worker';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'invariant_owner') THEN
    CREATE ROLE invariant_owner NOLOGIN NOBYPASSRLS;
  ELSE
    ALTER ROLE invariant_owner WITH NOLOGIN NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'audit_writer') THEN
    CREATE ROLE audit_writer NOLOGIN NOBYPASSRLS;
  ELSE
    ALTER ROLE audit_writer WITH NOLOGIN NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'retention_owner') THEN
    CREATE ROLE retention_owner NOLOGIN NOBYPASSRLS;
  ELSE
    ALTER ROLE retention_owner WITH NOLOGIN NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'purge_owner') THEN
    CREATE ROLE purge_owner NOLOGIN NOBYPASSRLS;
  ELSE
    ALTER ROLE purge_owner WITH NOLOGIN NOBYPASSRLS;
  END IF;

  -- Explicitly allowlisted BYPASSRLS helper for Iteration 0b R4 non-LEAKPROOF GIN search.
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'search_owner') THEN
    CREATE ROLE search_owner NOLOGIN BYPASSRLS;
  ELSE
    ALTER ROLE search_owner WITH NOLOGIN BYPASSRLS;
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 2. Role-Level Session & Timeout Pinning (PG 18+ transaction_timeout included)
-- ---------------------------------------------------------------------------
ALTER ROLE app_web SET TimeZone = 'UTC';
ALTER ROLE app_web SET DateStyle = 'ISO, YMD';
ALTER ROLE app_web SET IntervalStyle = 'iso_8601';
ALTER ROLE app_web SET bytea_output = 'hex';
ALTER ROLE app_web SET extra_float_digits = 1;
ALTER ROLE app_web SET lock_timeout = '3s';
ALTER ROLE app_web SET statement_timeout = '10s';
ALTER ROLE app_web SET transaction_timeout = '30s';
ALTER ROLE app_web SET idle_in_transaction_session_timeout = '10s';

ALTER ROLE app_worker SET TimeZone = 'UTC';
ALTER ROLE app_worker SET DateStyle = 'ISO, YMD';
ALTER ROLE app_worker SET IntervalStyle = 'iso_8601';
ALTER ROLE app_worker SET bytea_output = 'hex';
ALTER ROLE app_worker SET extra_float_digits = 1;
ALTER ROLE app_worker SET lock_timeout = '5s';
ALTER ROLE app_worker SET statement_timeout = '30s';
ALTER ROLE app_worker SET transaction_timeout = '60s';
ALTER ROLE app_worker SET idle_in_transaction_session_timeout = '15s';

ALTER ROLE migrator SET TimeZone = 'UTC';
ALTER ROLE migrator SET DateStyle = 'ISO, YMD';
ALTER ROLE migrator SET IntervalStyle = 'iso_8601';
ALTER ROLE migrator SET bytea_output = 'hex';
ALTER ROLE migrator SET extra_float_digits = 1;

-- ---------------------------------------------------------------------------
-- 3. Schema Hygiene & Function EXECUTE Lockdown
-- ---------------------------------------------------------------------------
ALTER SCHEMA public OWNER TO migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO
  migrator,
  app_web,
  app_worker,
  invariant_owner,
  audit_writer,
  retention_owner,
  purge_owner,
  search_owner;
GRANT CREATE ON SCHEMA public TO migrator;

CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION migrator;
REVOKE ALL ON SCHEMA app FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO
  migrator,
  app_web,
  app_worker,
  invariant_owner,
  audit_writer,
  retention_owner,
  purge_owner,
  search_owner;
GRANT CREATE ON SCHEMA app TO migrator;

-- Never grant default EXECUTE on functions to PUBLIC for any schema-owning role.
ALTER DEFAULT PRIVILEGES FOR ROLE migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE invariant_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE audit_writer REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE retention_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE purge_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE search_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 4. Safe Context Accessors, Canonical Instant, SHA-256 & Append-Only Guard
-- ---------------------------------------------------------------------------
SET ROLE migrator;

CREATE OR REPLACE FUNCTION app.scope_kind()
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.scope_kind', true), '');
$$;

CREATE OR REPLACE FUNCTION app.current_tenant_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.tenant_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION app.current_user_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.user_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION app.actor_role()
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.actor_role', true), '');
$$;

CREATE OR REPLACE FUNCTION app.invite_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.invite_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION app.share_proposal_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.share_proposal_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION app.system_actor()
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.system_actor', true), '');
$$;

CREATE OR REPLACE FUNCTION app.canonical_instant(p_ts timestamptz)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF p_ts IS NULL THEN
    RETURN NULL;
  END IF;
  IF p_ts = 'infinity'::timestamptz OR p_ts = '-infinity'::timestamptz THEN
    RAISE EXCEPTION 'Non-finite timestamptz is rejected by canonical PgInstant codec'
      USING ERRCODE = '22007';
  END IF;
  RETURN pg_catalog.to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
END;
$$;

CREATE OR REPLACE FUNCTION app.sha256_hex(p_input text)
RETURNS text
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_input, 'UTF8')), 'hex');
$$;

CREATE OR REPLACE FUNCTION app.forbid_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF current_user = 'purge_owner' THEN
    IF TG_OP = 'DELETE' THEN
      RETURN OLD;
    ELSIF TG_OP = 'TRUNCATE' THEN
      RETURN NULL;
    ELSE
      RETURN NEW;
    END IF;
  END IF;

  RAISE EXCEPTION 'Table %.% is append-only; % is forbidden for role %',
    TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP, current_user
    USING ERRCODE = '23514',
          CONSTRAINT = TG_TABLE_NAME || '_append_only',
          SCHEMA = TG_TABLE_SCHEMA,
          TABLE = TG_TABLE_NAME;
END;
$$;

-- Explicit minimal EXECUTE grants on helper accessors (zero PUBLIC EXECUTE).
REVOKE ALL ON FUNCTION app.scope_kind() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.current_tenant_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.current_user_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.actor_role() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.invite_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.share_proposal_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.system_actor() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.canonical_instant(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.sha256_hex(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.forbid_mutation() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION app.scope_kind() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.current_tenant_id() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.current_user_id() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.actor_role() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.invite_id() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.share_proposal_id() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.system_actor() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.canonical_instant(timestamptz) TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.sha256_hex(text) TO
  app_web, app_worker, invariant_owner, audit_writer;

RESET ROLE;
