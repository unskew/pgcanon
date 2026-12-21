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

-- Revoke database-level TEMPORARY privilege so pooled connections cannot create
-- session-scoped pg_temp tables that shadow real tables across tenant transactions.
DO $$
BEGIN
  EXECUTE pg_catalog.format(
    'REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC, app_web, app_worker',
    pg_catalog.current_database()
  );
  EXECUTE pg_catalog.format(
    'GRANT TEMPORARY ON DATABASE %I TO migrator',
    pg_catalog.current_database()
  );
END
$$;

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

CREATE OR REPLACE FUNCTION app.share_resource_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.share_resource_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION app.system_actor()
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.system_actor', true), '');
$$;

CREATE OR REPLACE FUNCTION app.system_audit_id()
RETURNS uuid
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT nullif(pg_catalog.current_setting('app.system_audit_id', true), '')::uuid;
$$;

-- Inlinable single-expression SQL function (no SET clause, no STRICT, STABLE body):
-- the planner inlines it into every projection instead of calling plpgsql per value.
-- Every identifier is schema-qualified because inlined bodies resolve names with the
-- caller's search_path. Non-finite input still fails with SQLSTATE 22007
-- (invalid_datetime_format) by routing it through a deliberately invalid timestamptz
-- input coercion that is only evaluated on the non-finite branch.
CREATE OR REPLACE FUNCTION app.canonical_instant(p_ts timestamptz)
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN p_ts IS NULL THEN NULL::pg_catalog.text
    WHEN pg_catalog.isfinite(p_ts)
      AND p_ts >= '0001-01-01 00:00:00+00'::pg_catalog.timestamptz
      AND p_ts < '10000-01-01 00:00:00+00'::pg_catalog.timestamptz
      THEN pg_catalog.to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
    ELSE CAST(
      CAST(
        pg_catalog.concat('pgcanon: out-of-range or non-finite timestamptz rejected by canonical PgInstant codec: ', p_ts)
        AS pg_catalog.timestamptz
      ) AS pg_catalog.text
    )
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
REVOKE ALL ON FUNCTION app.share_resource_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.system_actor() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.system_audit_id() FROM PUBLIC;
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
GRANT EXECUTE ON FUNCTION app.share_resource_id() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.system_actor() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.system_audit_id() TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.canonical_instant(timestamptz) TO
  app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner;
GRANT EXECUTE ON FUNCTION app.sha256_hex(text) TO
  app_web, app_worker, invariant_owner, audit_writer;

-- ---------------------------------------------------------------------------
-- 5. Unforgeable Scope Proofs: Per-Database Secrets & Keyed Digests
-- ---------------------------------------------------------------------------
-- Scope GUCs (`app.scope_kind`, `app.tenant_id`, ...) are plain session settings any
-- runtime role can overwrite with set_config(). Entry functions therefore also write a
-- per-transaction keyed digest over the GUC values they set. Only the definer owner of
-- each secret can read it or compute digests, so a forged GUC combination can never
-- carry a matching proof. Digests are bound to pg_backend_pid() and
-- transaction_timestamp(), so a proof cannot be replayed into another transaction.
--
-- Keyed digest construction (zero extensions): sha256(secret || sha256(secret || msg)).
-- The nested form is immune to SHA-256 length extension, and msg is a json_build_array
-- encoding so field boundaries are unambiguous and NULLs are distinct from ''.
--
-- Secrets: 32 bytes = sha256 over four gen_random_uuid() values (pg_strong_random,
-- 4 x 122 random bits), generated once at migration time.

-- 5.1 Web-tier secret (owned by invariant_owner, which owns every app_web entry function)
CREATE TABLE app._scope_secret (
  id smallint PRIMARY KEY
    CONSTRAINT _scope_secret_singleton CHECK (id = 1),
  secret bytea NOT NULL
    CONSTRAINT _scope_secret_length CHECK (pg_catalog.octet_length(secret) = 32)
);
INSERT INTO app._scope_secret (id, secret)
VALUES (
  1,
  pg_catalog.sha256(pg_catalog.convert_to(
    pg_catalog.concat(
      pg_catalog.gen_random_uuid(), pg_catalog.gen_random_uuid(),
      pg_catalog.gen_random_uuid(), pg_catalog.gen_random_uuid()
    ),
    'UTF8'
  ))
);

-- 5.2 System-audit secret (owned by audit_writer, which owns every system entry function)
CREATE TABLE app._system_audit_secret (
  id smallint PRIMARY KEY
    CONSTRAINT _system_audit_secret_singleton CHECK (id = 1),
  secret bytea NOT NULL
    CONSTRAINT _system_audit_secret_length CHECK (pg_catalog.octet_length(secret) = 32)
);
INSERT INTO app._system_audit_secret (id, secret)
VALUES (
  1,
  pg_catalog.sha256(pg_catalog.convert_to(
    pg_catalog.concat(
      pg_catalog.gen_random_uuid(), pg_catalog.gen_random_uuid(),
      pg_catalog.gen_random_uuid(), pg_catalog.gen_random_uuid()
    ),
    'UTF8'
  ))
);

-- 5.3 Web-scope digest over the CURRENT scope GUCs (SECURITY INVOKER; EXECUTE only for
--     its owner invariant_owner, so only invariant_owner definers can mint/verify proofs).
CREATE OR REPLACE FUNCTION app._web_scope_mac()
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT pg_catalog.encode(
           pg_catalog.sha256(
             s.secret || pg_catalog.sha256(
               s.secret || pg_catalog.convert_to(
                 pg_catalog.json_build_array(
                   'pgcanon:web-scope:v1',
                   pg_catalog.pg_backend_pid(),
                   EXTRACT(epoch FROM pg_catalog.transaction_timestamp()),
                   app.scope_kind(),
                   app.current_tenant_id(),
                   app.current_user_id(),
                   app.actor_role(),
                   app.invite_id(),
                   app.share_resource_id()
                 )::text,
                 'UTF8'
               )
             )
           ),
           'hex'
         )
    FROM app._scope_secret s
   WHERE s.id = 1;
$$;

-- 5.4 System-audit digest (SECURITY INVOKER; EXECUTE only for its owner audit_writer).
--     p_kind = 'issue' -> transaction-independent token returned by app.issue_system_audit;
--     p_kind = 'tx'    -> per-transaction proof bound to backend pid + transaction_timestamp.
CREATE OR REPLACE FUNCTION app._system_audit_mac(
  p_kind text,
  p_audit_id uuid,
  p_tenant_id uuid,
  p_actor text
)
RETURNS text
LANGUAGE sql
STABLE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT pg_catalog.encode(
           pg_catalog.sha256(
             s.secret || pg_catalog.sha256(
               s.secret || pg_catalog.convert_to(
                 CASE p_kind
                   WHEN 'issue' THEN pg_catalog.json_build_array(
                     'pgcanon:system-issue:v1', p_audit_id, p_tenant_id, p_actor
                   )::text
                   WHEN 'tx' THEN pg_catalog.json_build_array(
                     'pgcanon:system-tx:v1',
                     pg_catalog.pg_backend_pid(),
                     EXTRACT(epoch FROM pg_catalog.transaction_timestamp()),
                     p_audit_id, p_tenant_id, p_actor
                   )::text
                 END,
                 'UTF8'
               )
             )
           ),
           'hex'
         )
    FROM app._system_audit_secret s
   WHERE s.id = 1
     AND p_kind IN ('issue', 'tx');
$$;

-- 5.4b Un-releasable transaction-scoped web-entry pin detector (classid 0x70676332 'pgc2').
-- WARNING: Re-entry detector ONLY — NEVER use web_scope_pinned() as an RLS security proof.
CREATE OR REPLACE FUNCTION app.web_scope_pinned()
RETURNS boolean
LANGUAGE sql
VOLATILE
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_locks lk
     WHERE lk.locktype = 'advisory'
       AND lk.pid = pg_catalog.pg_backend_pid()
       AND lk.classid = 1885823794::oid
       AND lk.objid = pg_catalog.pg_backend_pid()::oid
       AND lk.objsubid = 2
       AND lk.granted
  );
$$;

-- 5.5 Web-scope proof verifier used by every app_web AS RESTRICTIVE ceiling
--     (STABLE SECURITY DEFINER; read-only, so it works inside BEGIN ... READ ONLY).
CREATE OR REPLACE FUNCTION app.web_scope_proven()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT coalesce(
    app.web_scope_pinned()
    AND app.scope_kind() IN ('user', 'tenant', 'invite', 'share')
    AND nullif(pg_catalog.current_setting('app.web_scope_proof', true), '') = app._web_scope_mac(),
    false
  );
$$;

RESET ROLE;

ALTER TABLE app._scope_secret OWNER TO invariant_owner;
ALTER TABLE app._system_audit_secret OWNER TO audit_writer;
REVOKE ALL ON TABLE app._scope_secret FROM PUBLIC;
REVOKE ALL ON TABLE app._system_audit_secret FROM PUBLIC;

ALTER FUNCTION app._web_scope_mac() OWNER TO invariant_owner;
ALTER FUNCTION app.web_scope_proven() OWNER TO invariant_owner;
ALTER FUNCTION app._system_audit_mac(text, uuid, uuid, text) OWNER TO audit_writer;

REVOKE ALL ON FUNCTION app._web_scope_mac() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.web_scope_pinned() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.web_scope_proven() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.web_scope_pinned() TO app_worker, audit_writer, invariant_owner;
REVOKE ALL ON FUNCTION app._system_audit_mac(text, uuid, uuid, text) FROM PUBLIC;

-- Digest helpers stay owner-only (zero runtime EXECUTE); only the verifier is exposed.
GRANT EXECUTE ON FUNCTION app.web_scope_proven() TO app_web, search_owner;
