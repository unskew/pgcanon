-- Iteration 0a — Migration 0002: Tenancy, Invitations, System Audit, Outbox Queue & Webhooks
-- Tables/indexes/policies are created under `SET ROLE migrator` so `relowner = migrator`
-- and `ALTER DEFAULT PRIVILEGES FOR ROLE migrator` applies uniformly. Definer functions
-- are transferred strictly to their dedicated NOLOGIN NOBYPASSRLS owners.

SET ROLE migrator;

-- ---------------------------------------------------------------------------
-- 1. Tables (8 Iteration 0a Tables)
-- ---------------------------------------------------------------------------

-- 1.1 currencies (scope=global public=true, lifecycle=mutable)
CREATE TABLE public.currencies (
  code text PRIMARY KEY
    CONSTRAINT currencies_code_iso4217 CHECK (code ~ '^[A-Z]{3}$'),
  minor_units smallint NOT NULL
    CONSTRAINT currencies_minor_units_range CHECK (minor_units >= 0 AND minor_units <= 4)
);
COMMENT ON TABLE public.currencies IS 'pgcanon:scope=global lifecycle=mutable public=true';

INSERT INTO public.currencies (code, minor_units)
VALUES
  ('USD', 2),
  ('EUR', 2),
  ('GBP', 2),
  ('JPY', 0),
  ('CAD', 2)
ON CONFLICT (code) DO NOTHING;

-- 1.2 users (scope=principal, lifecycle=mutable)
CREATE TABLE public.users (
  id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  email text NOT NULL
    CONSTRAINT users_email_normalized CHECK (email = pg_catalog.lower(pg_catalog.btrim(email)) AND email <> ''),
  name text NOT NULL
    CONSTRAINT users_name_nonempty CHECK (pg_catalog.btrim(name) <> ''),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  CONSTRAINT users_email_unique UNIQUE (email)
);
COMMENT ON TABLE public.users IS 'pgcanon:scope=principal lifecycle=mutable';

-- 1.3 tenants (scope=tenant tenantKey=id, lifecycle=mutable)
CREATE TABLE public.tenants (
  id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  name text NOT NULL
    CONSTRAINT tenants_name_nonempty CHECK (pg_catalog.btrim(name) <> ''),
  created_by uuid NOT NULL
    CONSTRAINT tenants_created_by_fk REFERENCES public.users (id) ON DELETE RESTRICT,
  owner_count integer NOT NULL DEFAULT 0
    CONSTRAINT tenants_owner_count_nonneg CHECK (owner_count >= 0),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);
COMMENT ON TABLE public.tenants IS 'pgcanon:scope=tenant lifecycle=mutable tenantKey=id';

-- 1.4 tenant_members (scope=tenant, lifecycle=mutable)
CREATE TABLE public.tenant_members (
  tenant_id uuid NOT NULL
    CONSTRAINT tenant_members_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  user_id uuid NOT NULL
    CONSTRAINT tenant_members_user_fk REFERENCES public.users (id) ON DELETE RESTRICT,
  role text NOT NULL
    CONSTRAINT tenant_members_role_check CHECK (role IN ('owner', 'member', 'viewer')),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, user_id)
);
CREATE INDEX idx_tenant_members_user_tenant ON public.tenant_members (user_id, tenant_id);
COMMENT ON TABLE public.tenant_members IS 'pgcanon:scope=tenant lifecycle=mutable';

-- 1.5 tenant_invitations (scope=tenant, lifecycle=mutable)
CREATE TABLE public.tenant_invitations (
  tenant_id uuid NOT NULL
    CONSTRAINT tenant_invitations_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  token_hash text NOT NULL
    CONSTRAINT tenant_invitations_token_hash_hex CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  email text NOT NULL
    CONSTRAINT tenant_invitations_email_normalized CHECK (email = pg_catalog.lower(pg_catalog.btrim(email)) AND email <> ''),
  role text NOT NULL
    CONSTRAINT tenant_invitations_role_check CHECK (role IN ('owner', 'member', 'viewer')),
  status text NOT NULL DEFAULT 'pending'
    CONSTRAINT tenant_invitations_status_check CHECK (status IN ('pending', 'accepted', 'revoked')),
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  revoked_at timestamptz,
  created_by uuid NOT NULL
    CONSTRAINT tenant_invitations_created_by_fk REFERENCES public.users (id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT tenant_invitations_tenant_token_unique UNIQUE (tenant_id, token_hash),
  CONSTRAINT tenant_invitations_status_timestamps CHECK (
    (status = 'pending' AND accepted_at IS NULL AND revoked_at IS NULL)
    OR (status = 'accepted' AND accepted_at IS NOT NULL AND revoked_at IS NULL)
    OR (status = 'revoked' AND revoked_at IS NOT NULL AND accepted_at IS NULL)
  )
);
CREATE INDEX idx_tenant_invitations_token_hash ON public.tenant_invitations (token_hash);
CREATE INDEX idx_tenant_invitations_email_pending ON public.tenant_invitations (email, expires_at)
  WHERE status = 'pending';
COMMENT ON TABLE public.tenant_invitations IS 'pgcanon:scope=tenant lifecycle=mutable';

-- 1.6 system_access_log (scope=tenant [zero app_web grants], lifecycle=appendOnlyWithRetention 365d)
CREATE TABLE public.system_access_log (
  tenant_id uuid NOT NULL
    CONSTRAINT system_access_log_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  xid xid8 NOT NULL,
  actor text NOT NULL
    CONSTRAINT system_access_log_actor_nonempty CHECK (pg_catalog.btrim(actor) <> ''),
  reason text NOT NULL
    CONSTRAINT system_access_log_reason_nonempty CHECK (pg_catalog.btrim(reason) <> ''),
  entered_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX idx_system_access_log_tenant_xid ON public.system_access_log (tenant_id, xid);
CREATE INDEX idx_system_access_log_entered_at ON public.system_access_log (entered_at, id);
COMMENT ON TABLE public.system_access_log IS
  'pgcanon:scope=tenant lifecycle=appendOnlyWithRetention minAgeDays=365';

-- 1.7 outbox_messages (scope=sink, lifecycle=queue 30d)
CREATE TABLE public.outbox_messages (
  tenant_id uuid NOT NULL
    CONSTRAINT outbox_messages_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  topic text NOT NULL
    CONSTRAINT outbox_messages_topic_nonempty CHECK (pg_catalog.btrim(topic) <> ''),
  payload_json jsonb NOT NULL,
  status text NOT NULL DEFAULT 'pending'
    CONSTRAINT outbox_messages_status_check CHECK (status IN ('pending', 'processing', 'delivered', 'failed')),
  attempts integer NOT NULL DEFAULT 0
    CONSTRAINT outbox_messages_attempts_nonneg CHECK (attempts >= 0),
  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  delivered_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX idx_outbox_messages_claimable
  ON public.outbox_messages (available_at, id)
  WHERE status IN ('pending', 'processing') AND delivered_at IS NULL;
CREATE INDEX idx_outbox_messages_retention
  ON public.outbox_messages (created_at, id)
  WHERE status IN ('delivered', 'failed');
COMMENT ON TABLE public.outbox_messages IS 'pgcanon:scope=sink lifecycle=queue retentionDays=30';

-- 1.8 webhook_events (scope=system, lifecycle=appendOnlyWithRetention 90d)
CREATE TABLE public.webhook_events (
  id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  provider text NOT NULL
    CONSTRAINT webhook_events_provider_nonempty CHECK (pg_catalog.btrim(provider) <> ''),
  event_id text NOT NULL
    CONSTRAINT webhook_events_event_id_nonempty CHECK (pg_catalog.btrim(event_id) <> ''),
  payload_json jsonb NOT NULL,
  received_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  CONSTRAINT webhook_events_provider_event_unique UNIQUE (provider, event_id)
);
CREATE INDEX idx_webhook_events_received_at ON public.webhook_events (received_at, id);
COMMENT ON TABLE public.webhook_events IS
  'pgcanon:scope=system lifecycle=appendOnlyWithRetention minAgeDays=90';

-- ---------------------------------------------------------------------------
-- 2. Per-Table & Column-Level Role Grant Matrix (Zero PUBLIC Grants)
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
  public.currencies,
  public.users,
  public.tenants,
  public.tenant_members,
  public.tenant_invitations,
  public.system_access_log,
  public.outbox_messages,
  public.webhook_events
FROM PUBLIC;

-- currencies: read-only global reference data
GRANT SELECT ON TABLE public.currencies TO app_web, app_worker;

-- users: principal identity
GRANT SELECT ON TABLE public.users TO app_web, app_worker, invariant_owner;

-- tenants: app_web can NEVER update owner_count or insert/delete tenants directly
GRANT SELECT, UPDATE (name) ON TABLE public.tenants TO app_web;
GRANT SELECT ON TABLE public.tenants TO app_worker;
GRANT SELECT, INSERT, UPDATE (owner_count) ON TABLE public.tenants TO invariant_owner;
GRANT SELECT ON TABLE public.tenants TO audit_writer;
GRANT SELECT, DELETE ON TABLE public.tenants TO purge_owner;

-- tenant_members: app_web updates role only; invariant_owner inserts founder / checks membership
GRANT SELECT, INSERT, UPDATE (role), DELETE ON TABLE public.tenant_members TO app_web;
GRANT SELECT ON TABLE public.tenant_members TO app_worker;
GRANT SELECT, INSERT ON TABLE public.tenant_members TO invariant_owner;
GRANT SELECT, DELETE ON TABLE public.tenant_members TO purge_owner;

-- tenant_invitations: app_web updates only state-transition columns
GRANT SELECT, INSERT, UPDATE (status, accepted_at, revoked_at) ON TABLE public.tenant_invitations TO app_web;
GRANT SELECT ON TABLE public.tenant_invitations TO app_worker;
GRANT SELECT ON TABLE public.tenant_invitations TO invariant_owner;
GRANT SELECT, DELETE ON TABLE public.tenant_invitations TO purge_owner;

-- system_access_log: ZERO grants to app_web; ZERO INSERT to app_worker; sole writer is audit_writer
GRANT SELECT ON TABLE public.system_access_log TO app_worker;
GRANT SELECT, INSERT ON TABLE public.system_access_log TO audit_writer;
GRANT SELECT, DELETE ON TABLE public.system_access_log TO retention_owner;
GRANT SELECT, DELETE ON TABLE public.system_access_log TO purge_owner;

-- outbox_messages: sink for app_web (INSERT only, NO SELECT -> RETURNING rejected by PG);
-- app_worker updates delivery columns ONLY (payload columns remain immutable)
GRANT INSERT (tenant_id, id, topic, payload_json, available_at) ON TABLE public.outbox_messages TO app_web;
GRANT SELECT,
      INSERT (tenant_id, id, topic, payload_json, available_at),
      UPDATE (status, attempts, available_at, delivered_at)
  ON TABLE public.outbox_messages TO app_worker;
GRANT SELECT, DELETE ON TABLE public.outbox_messages TO retention_owner;
GRANT SELECT, DELETE ON TABLE public.outbox_messages TO purge_owner;

-- webhook_events: system table (ZERO grants to app_web; append-only for app_worker; pruned by retention_owner)
GRANT SELECT, INSERT ON TABLE public.webhook_events TO app_worker;
GRANT SELECT, DELETE ON TABLE public.webhook_events TO retention_owner;

-- ---------------------------------------------------------------------------
-- 3. DB-Authoritative Invariant, State-Machine & Lifecycle Triggers
-- ---------------------------------------------------------------------------

-- 3.1 tenants_last_owner (DEFERRABLE INITIALLY IMMEDIATE constraint trigger, owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.check_tenants_last_owner()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_owner_count integer;
BEGIN
  SELECT t.owner_count
    INTO v_owner_count
    FROM public.tenants t
   WHERE t.id = NEW.id;

  -- Re-read current state so deferred bootstrap (app.create_tenant) and purge_owner
  -- leaf-to-root deletion observe post-statement owner_count / deletion cleanly.
  IF FOUND AND v_owner_count < 1 THEN
    RAISE EXCEPTION 'Tenant % must retain at least one owner (owner_count = %)', NEW.id, v_owner_count
      USING ERRCODE = '23514',
            CONSTRAINT = 'tenants_last_owner',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;
  RETURN NULL;
END;
$$;

-- 3.2 tenant_members -> tenants.owner_count counter trigger (owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.sync_tenant_owner_count()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_delta integer := 0;
  v_tenant_id uuid;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_tenant_id := NEW.tenant_id;
    IF NEW.role = 'owner' THEN
      v_delta := 1;
    END IF;
  ELSIF TG_OP = 'DELETE' THEN
    v_tenant_id := OLD.tenant_id;
    IF OLD.role = 'owner' THEN
      v_delta := -1;
    END IF;
  ELSIF TG_OP = 'UPDATE' THEN
    IF OLD.tenant_id <> NEW.tenant_id THEN
      RAISE EXCEPTION 'Changing tenant_members.tenant_id is forbidden'
        USING ERRCODE = '23514',
              CONSTRAINT = 'tenant_members_immutable_tenant',
              SCHEMA = TG_TABLE_SCHEMA,
              TABLE = TG_TABLE_NAME;
    END IF;
    v_tenant_id := NEW.tenant_id;
    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      v_delta := -1;
    ELSIF OLD.role <> 'owner' AND NEW.role = 'owner' THEN
      v_delta := 1;
    END IF;
  END IF;

  IF v_delta <> 0 THEN
    UPDATE public.tenants
       SET owner_count = owner_count + v_delta
     WHERE id = v_tenant_id;
  END IF;

  RETURN NULL;
END;
$$;

-- 3.3 tenant_invitations declarative state machine (pending -> accepted | revoked; immutable payload)
CREATE OR REPLACE FUNCTION app.enforce_invitation_state_machine()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'pending' THEN
      RAISE EXCEPTION 'tenant_invitations must be inserted in pending state, got %', NEW.status
        USING ERRCODE = '23514',
              CONSTRAINT = 'tenant_invitations_state_machine',
              SCHEMA = TG_TABLE_SCHEMA,
              TABLE = TG_TABLE_NAME;
    END IF;
    RETURN NEW;
  END IF;

  -- UPDATE: freeze immutable identity/payload columns
  IF NEW.tenant_id <> OLD.tenant_id
     OR NEW.id <> OLD.id
     OR NEW.token_hash <> OLD.token_hash
     OR NEW.email <> OLD.email
     OR NEW.role <> OLD.role
     OR NEW.expires_at <> OLD.expires_at
     OR NEW.created_by <> OLD.created_by
     OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'Immutable columns on tenant_invitations cannot be updated'
      USING ERRCODE = '23514',
            CONSTRAINT = 'tenant_invitations_immutable_fields',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  IF OLD.status = 'pending' AND NEW.status IN ('accepted', 'revoked') THEN
    RETURN NEW;
  END IF;

  RAISE EXCEPTION 'Illegal tenant_invitations transition: % -> %', OLD.status, NEW.status
    USING ERRCODE = '23514',
          CONSTRAINT = 'tenant_invitations_state_machine',
          SCHEMA = TG_TABLE_SCHEMA,
          TABLE = TG_TABLE_NAME;
END;
$$;

-- 3.4 system_access_log retention & anti-backdating triggers (365 days)
CREATE OR REPLACE FUNCTION app.stamp_system_access_log_entered_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  -- Runtime inserts (audit_writer) always stamp server now(); migrator may seed historical rows.
  IF current_user <> 'migrator' OR NEW.entered_at IS NULL THEN
    NEW.entered_at := pg_catalog.now();
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_system_access_log_retention_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF current_user = 'purge_owner' THEN
    RETURN OLD;
  END IF;
  IF current_user = 'retention_owner'
     AND OLD.entered_at < pg_catalog.now() - interval '365 days' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'DELETE on system_access_log rejected (role %, entered_at %)',
    current_user, OLD.entered_at
    USING ERRCODE = '23514',
          CONSTRAINT = 'system_access_log_retention_guard',
          SCHEMA = TG_TABLE_SCHEMA,
          TABLE = TG_TABLE_NAME;
END;
$$;

-- 3.5 outbox_messages queue immutability, anti-backdating & 30d retention triggers
CREATE OR REPLACE FUNCTION app.stamp_outbox_created_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF current_user <> 'migrator' OR NEW.created_at IS NULL THEN
    NEW.created_at := pg_catalog.now();
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_outbox_payload_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF NEW.tenant_id <> OLD.tenant_id
     OR NEW.id <> OLD.id
     OR NEW.topic <> OLD.topic
     OR NEW.payload_json IS DISTINCT FROM OLD.payload_json
     OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'outbox_messages payload columns are immutable'
      USING ERRCODE = '23514',
            CONSTRAINT = 'outbox_messages_immutable_payload',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_outbox_retention_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF current_user = 'purge_owner' THEN
    RETURN OLD;
  END IF;
  IF current_user = 'retention_owner'
     AND OLD.created_at < pg_catalog.now() - interval '30 days'
     AND OLD.status IN ('delivered', 'failed') THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'DELETE on outbox_messages rejected (role %, status %, created_at %)',
    current_user, OLD.status, OLD.created_at
    USING ERRCODE = '23514',
          CONSTRAINT = 'outbox_messages_retention_guard',
          SCHEMA = TG_TABLE_SCHEMA,
          TABLE = TG_TABLE_NAME;
END;
$$;

-- 3.6 webhook_events anti-backdating & 90d retention triggers
CREATE OR REPLACE FUNCTION app.stamp_webhook_received_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF current_user <> 'migrator' OR NEW.received_at IS NULL THEN
    NEW.received_at := pg_catalog.now();
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_webhook_retention_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF current_user = 'retention_owner'
     AND OLD.received_at < pg_catalog.now() - interval '90 days' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'DELETE on webhook_events rejected (role %, received_at %)',
    current_user, OLD.received_at
    USING ERRCODE = '23514',
          CONSTRAINT = 'webhook_events_retention_guard',
          SCHEMA = TG_TABLE_SCHEMA,
          TABLE = TG_TABLE_NAME;
END;
$$;

-- Attach triggers
CREATE CONSTRAINT TRIGGER tenants_last_owner
  AFTER INSERT OR UPDATE OF owner_count ON public.tenants
  DEFERRABLE INITIALLY IMMEDIATE
  FOR EACH ROW
  EXECUTE FUNCTION app.check_tenants_last_owner();

CREATE TRIGGER tenant_members_sync_owner_count
  AFTER INSERT OR UPDATE OF role OR DELETE ON public.tenant_members
  FOR EACH ROW
  EXECUTE FUNCTION app.sync_tenant_owner_count();

CREATE TRIGGER tenant_invitations_state_machine
  BEFORE INSERT OR UPDATE ON public.tenant_invitations
  FOR EACH ROW
  EXECUTE FUNCTION app.enforce_invitation_state_machine();

CREATE TRIGGER system_access_log_stamp_entered_at
  BEFORE INSERT ON public.system_access_log
  FOR EACH ROW
  EXECUTE FUNCTION app.stamp_system_access_log_entered_at();

CREATE TRIGGER system_access_log_forbid_update
  BEFORE UPDATE ON public.system_access_log
  FOR EACH ROW
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER system_access_log_forbid_truncate
  BEFORE TRUNCATE ON public.system_access_log
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER system_access_log_retention_delete
  BEFORE DELETE ON public.system_access_log
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_system_access_log_retention_delete();

CREATE TRIGGER outbox_messages_stamp_created_at
  BEFORE INSERT ON public.outbox_messages
  FOR EACH ROW
  EXECUTE FUNCTION app.stamp_outbox_created_at();

CREATE TRIGGER outbox_messages_immutable_payload
  BEFORE UPDATE ON public.outbox_messages
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_outbox_payload_immutable();

CREATE TRIGGER outbox_messages_forbid_truncate
  BEFORE TRUNCATE ON public.outbox_messages
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER outbox_messages_retention_delete
  BEFORE DELETE ON public.outbox_messages
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_outbox_retention_delete();

CREATE TRIGGER webhook_events_stamp_received_at
  BEFORE INSERT ON public.webhook_events
  FOR EACH ROW
  EXECUTE FUNCTION app.stamp_webhook_received_at();

CREATE TRIGGER webhook_events_forbid_update
  BEFORE UPDATE ON public.webhook_events
  FOR EACH ROW
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER webhook_events_forbid_truncate
  BEFORE TRUNCATE ON public.webhook_events
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER webhook_events_retention_delete
  BEFORE DELETE ON public.webhook_events
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_webhook_retention_delete();

-- ---------------------------------------------------------------------------
-- 4. Entry, Bootstrap, Co-Member & Retention Definer Functions
-- ---------------------------------------------------------------------------

-- 4.1 Co-member lookup helper (STABLE SECURITY DEFINER, owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.is_user_in_current_tenant(p_target_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT app.current_tenant_id() IS NOT NULL
     AND EXISTS (
       SELECT 1
         FROM public.tenant_members tm
        WHERE tm.tenant_id = app.current_tenant_id()
          AND tm.user_id = p_target_user_id
     );
$$;

-- 4.2 System audit proof helper (STABLE SECURITY DEFINER, owned by audit_writer)
-- Proven iff the transaction-bound proof written by app.attach_system_audit (or the
-- legacy app.enter_tenant_system) matches the current GUCs AND the referenced
-- system_access_log row exists. The row must be COMMITTED by an earlier transaction
-- (app.issue_system_audit), so the audit record survives any ROLLBACK of the reading
-- transaction and the check needs no XID (works inside BEGIN ... READ ONLY).
CREATE OR REPLACE FUNCTION app.system_entry_proven()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT coalesce(
    app.scope_kind() = 'system'
    AND nullif(pg_catalog.current_setting('app.system_tx_proof', true), '')
        = app._system_audit_mac('tx', app.system_audit_id(), app.current_tenant_id(), app.system_actor())
    AND EXISTS (
      SELECT 1
        FROM public.system_access_log l
       WHERE l.tenant_id = app.current_tenant_id()
         AND l.id = app.system_audit_id()
         AND l.actor = app.system_actor()
         AND (
           (
             pg_catalog.pg_xact_status(l.xid) = 'committed'
             AND l.entered_at >= pg_catalog.now() - interval '15 minutes'
           )
           -- LEGACY (delete together with app.enter_tenant_system): audit row written
           -- inside the current transaction, which a ROLLBACK erases.
           OR l.xid = pg_catalog.pg_current_xact_id_if_assigned()
         )
    ),
    false
  );
$$;

-- 4.2b Single-tenant system pin: a transaction-level advisory lock keyed on
-- (0x70676331 'pgc1', backend pid) taken by every system entry. Transaction-level
-- advisory locks cannot be released before COMMIT/ROLLBACK, so unlike a GUC the pin
-- cannot be reset with set_config. Works inside BEGIN ... READ ONLY.
CREATE OR REPLACE FUNCTION app.system_scope_pinned()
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
       AND lk.classid = 1885823793::oid
       AND lk.objid = pg_catalog.pg_backend_pid()::oid
       AND lk.objsubid = 2
       AND lk.granted
  );
$$;

-- 4.3 app.enter_user(user_id) (SECURITY DEFINER, owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.enter_user(p_user_id uuid)
RETURNS TABLE (now_utc text, user_id uuid, email text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_user record;
BEGIN
  SELECT u.id, u.email
    INTO v_user
    FROM public.users u
   WHERE u.id = p_user_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'User not found' USING ERRCODE = 'P0002';
  END IF;

  PERFORM pg_catalog.set_config('app.scope_kind', 'user', true);
  PERFORM pg_catalog.set_config('app.user_id', v_user.id::text, true);
  PERFORM pg_catalog.set_config('app.tenant_id', '', true);
  PERFORM pg_catalog.set_config('app.actor_role', '', true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.share_proposal_id', '', true);
  PERFORM pg_catalog.set_config('app.system_actor', '', true);
  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);
  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);
  -- Mint the per-transaction web-scope proof over the GUC values set above.
  PERFORM pg_catalog.set_config('app.web_scope_proof', app._web_scope_mac(), true);

  RETURN QUERY
  SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), v_user.id, v_user.email;
END;
$$;

-- 4.4 app.enter_tenant_user(tenant_id, user_id, required_roles?) (owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.enter_tenant_user(
  p_tenant_id uuid,
  p_user_id uuid,
  p_required_roles text[] DEFAULT NULL
)
RETURNS TABLE (now_utc text, actor_role text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_role text;
BEGIN
  SELECT tm.role
    INTO v_role
    FROM public.tenant_members tm
   WHERE tm.tenant_id = p_tenant_id
     AND tm.user_id = p_user_id;

  -- Identical opaque error for nonexistent tenant or non-member (404 anti-enumeration).
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Tenant not found' USING ERRCODE = 'P0002';
  END IF;

  -- coalesce(..., false): a NULL element in p_required_roles must never turn a role
  -- mismatch into an unknown (NULL) result that skips the rejection.
  IF p_required_roles IS NOT NULL AND NOT coalesce(v_role = ANY(p_required_roles), false) THEN
    RAISE EXCEPTION 'Role % does not satisfy required roles', v_role USING ERRCODE = '42501';
  END IF;

  PERFORM pg_catalog.set_config('app.scope_kind', 'tenant', true);
  PERFORM pg_catalog.set_config('app.tenant_id', p_tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.user_id', p_user_id::text, true);
  PERFORM pg_catalog.set_config('app.actor_role', v_role, true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.share_proposal_id', '', true);
  PERFORM pg_catalog.set_config('app.system_actor', '', true);
  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);
  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);
  -- Mint the per-transaction web-scope proof over the GUC values set above.
  PERFORM pg_catalog.set_config('app.web_scope_proof', app._web_scope_mac(), true);

  RETURN QUERY
  SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), v_role;
END;
$$;

-- 4.5 app.enter_invitation(user_id, token) (owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.enter_invitation(p_user_id uuid, p_token text)
RETURNS TABLE (now_utc text, tenant_id uuid, invitation_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_user_email text;
  v_token_hash text;
  v_inv record;
  v_match_count integer;
BEGIN
  SELECT u.email
    INTO v_user_email
    FROM public.users u
   WHERE u.id = p_user_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'User not found' USING ERRCODE = 'P0002';
  END IF;

  IF p_token IS NULL OR pg_catalog.btrim(p_token) = '' THEN
    RAISE EXCEPTION 'Invitation not found' USING ERRCODE = 'P0002';
  END IF;

  v_token_hash := app.sha256_hex(p_token);

  SELECT count(*)::int
    INTO v_match_count
    FROM public.tenant_invitations ti
   WHERE ti.token_hash = v_token_hash;

  IF v_match_count <> 1 THEN
    RAISE EXCEPTION 'Invitation not found' USING ERRCODE = 'P0002';
  END IF;

  SELECT ti.tenant_id, ti.id, ti.email
    INTO v_inv
    FROM public.tenant_invitations ti
   WHERE ti.token_hash = v_token_hash;

  IF v_inv.email <> v_user_email THEN
    RAISE EXCEPTION 'Invitation belongs to a different email address' USING ERRCODE = '42501';
  END IF;

  PERFORM pg_catalog.set_config('app.scope_kind', 'invite', true);
  PERFORM pg_catalog.set_config('app.user_id', p_user_id::text, true);
  PERFORM pg_catalog.set_config('app.invite_id', v_inv.id::text, true);
  PERFORM pg_catalog.set_config('app.tenant_id', v_inv.tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.actor_role', '', true);
  PERFORM pg_catalog.set_config('app.share_proposal_id', '', true);
  PERFORM pg_catalog.set_config('app.system_actor', '', true);
  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);
  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);
  -- Mint the per-transaction web-scope proof over the GUC values set above.
  PERFORM pg_catalog.set_config('app.web_scope_proof', app._web_scope_mac(), true);

  RETURN QUERY
  SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), v_inv.tenant_id, v_inv.id;
END;
$$;

-- 4.6 app.enter_worker(actor) (for cross-tenant system/queue work; app_worker only)
CREATE OR REPLACE FUNCTION app.enter_worker(p_actor text)
RETURNS TABLE (now_utc text)
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF p_actor IS NULL OR pg_catalog.btrim(p_actor) = '' THEN
    RAISE EXCEPTION 'Worker actor must be non-empty' USING ERRCODE = '22023';
  END IF;

  IF app.scope_kind() = 'system' OR app.system_scope_pinned() THEN
    RAISE EXCEPTION 'Tenant system scope already entered in this transaction'
      USING ERRCODE = 'PGC01';
  END IF;

  PERFORM pg_catalog.set_config('app.scope_kind', 'worker', true);
  PERFORM pg_catalog.set_config('app.system_actor', pg_catalog.btrim(p_actor), true);
  PERFORM pg_catalog.set_config('app.tenant_id', '', true);
  PERFORM pg_catalog.set_config('app.user_id', '', true);
  PERFORM pg_catalog.set_config('app.actor_role', '', true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.share_proposal_id', '', true);
  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);
  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);
  PERFORM pg_catalog.set_config('app.web_scope_proof', '', true);

  RETURN QUERY
  SELECT app.canonical_instant(pg_catalog.transaction_timestamp());
END;
$$;

-- 4.7 app.issue_system_audit(tenant_id, actor, reason) (SECURITY DEFINER, owned by audit_writer)
-- Step 1 of rollback-proof system entry. Runs in its OWN short READ WRITE transaction
-- (autocommit, before the reading transaction's BEGIN) so the audit row is committed
-- independently of whatever the system-scope transaction later does. Returns the
-- audit id plus a keyed token binding (audit_id, tenant_id, actor).
CREATE OR REPLACE FUNCTION app.issue_system_audit(
  p_tenant_id uuid,
  p_actor text,
  p_reason text
)
RETURNS TABLE (audit_id uuid, proof text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
#variable_conflict use_column
DECLARE
  v_actor text := pg_catalog.btrim(p_actor);
  v_reason text := pg_catalog.btrim(p_reason);
  v_audit_id uuid;
BEGIN
  IF v_actor IS NULL OR v_actor = '' THEN
    RAISE EXCEPTION 'System actor must be non-empty' USING ERRCODE = '22023';
  END IF;
  IF v_reason IS NULL OR v_reason = '' THEN
    RAISE EXCEPTION 'System reason must be non-empty' USING ERRCODE = '22023';
  END IF;
  IF p_tenant_id IS NULL OR NOT EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = p_tenant_id) THEN
    RAISE EXCEPTION 'Tenant not found' USING ERRCODE = 'P0002';
  END IF;

  INSERT INTO public.system_access_log (tenant_id, xid, actor, reason)
  VALUES (p_tenant_id, pg_catalog.pg_current_xact_id(), v_actor, v_reason)
  RETURNING id INTO v_audit_id;

  RETURN QUERY
  SELECT v_audit_id, app._system_audit_mac('issue', v_audit_id, p_tenant_id, v_actor);
END;
$$;

-- 4.8 app.attach_system_audit(tenant_id, actor, audit_id, proof) (SECURITY DEFINER, owned by audit_writer)
-- Step 2 of rollback-proof system entry, called as the first statement inside the
-- reading/writing transaction. Performs no writes, so it is safe inside
-- BEGIN ... READ ONLY. Verifies the issue token, requires the referenced audit row to
-- be COMMITTED by another transaction (pg_xact_status), fresh (15 minutes), and
-- matching (tenant_id, actor); then pins the transaction to the tenant and writes a
-- per-transaction proof bound to (backend pid, transaction_timestamp()).
CREATE OR REPLACE FUNCTION app.attach_system_audit(
  p_tenant_id uuid,
  p_actor text,
  p_audit_id uuid,
  p_proof text
)
RETURNS TABLE (tenant_id uuid, actor text, audit_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
#variable_conflict use_column
DECLARE
  v_actor text := pg_catalog.btrim(p_actor);
  v_xid xid8;
BEGIN
  IF app.scope_kind() = 'system' OR app.system_scope_pinned() THEN
    RAISE EXCEPTION 'TENANT_ALREADY_ENTERED: transaction already pinned to a system tenant scope'
      USING ERRCODE = 'PGC01';
  END IF;

  IF p_tenant_id IS NULL OR p_audit_id IS NULL OR v_actor IS NULL OR v_actor = ''
     OR p_proof IS NULL
     OR p_proof IS DISTINCT FROM app._system_audit_mac('issue', p_audit_id, p_tenant_id, v_actor) THEN
    RAISE EXCEPTION 'System audit proof rejected' USING ERRCODE = '42501';
  END IF;

  SELECT l.xid
    INTO v_xid
    FROM public.system_access_log l
   WHERE l.tenant_id = p_tenant_id
     AND l.id = p_audit_id
     AND l.actor = v_actor
     AND l.entered_at >= pg_catalog.now() - interval '15 minutes';

  IF NOT FOUND OR pg_catalog.pg_xact_status(v_xid) IS DISTINCT FROM 'committed' THEN
    RAISE EXCEPTION 'System audit record is missing, expired, or not committed by an earlier transaction'
      USING ERRCODE = '42501';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock_shared(1885823793, pg_catalog.pg_backend_pid());

  PERFORM pg_catalog.set_config('app.scope_kind', 'system', true);
  PERFORM pg_catalog.set_config('app.tenant_id', p_tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.system_actor', v_actor, true);
  PERFORM pg_catalog.set_config('app.system_audit_id', p_audit_id::text, true);
  PERFORM pg_catalog.set_config('app.user_id', '', true);
  PERFORM pg_catalog.set_config('app.actor_role', '', true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.share_proposal_id', '', true);
  PERFORM pg_catalog.set_config('app.web_scope_proof', '', true);
  PERFORM pg_catalog.set_config(
    'app.system_tx_proof',
    app._system_audit_mac('tx', p_audit_id, p_tenant_id, v_actor),
    true
  );

  RETURN QUERY
  SELECT p_tenant_id, v_actor, p_audit_id;
END;
$$;

-- 4.9 LEGACY app.enter_tenant_system(tenant_id, actor, reason) (SECURITY DEFINER, owned by audit_writer)
-- Writes the audit row INSIDE the caller's transaction, so a ROLLBACK erases it.
-- Kept only until every caller has moved to app.issue_system_audit +
-- app.attach_system_audit; delete it together with the LEGACY clause in
-- app.system_entry_proven().
CREATE OR REPLACE FUNCTION app.enter_tenant_system(
  p_tenant_id uuid,
  p_actor text,
  p_reason text
)
RETURNS TABLE (now_utc text, audit_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_actor text := pg_catalog.btrim(p_actor);
  v_reason text := pg_catalog.btrim(p_reason);
  v_audit_id uuid;
BEGIN
  IF v_actor IS NULL OR v_actor = '' THEN
    RAISE EXCEPTION 'System actor must be non-empty' USING ERRCODE = '22023';
  END IF;
  IF v_reason IS NULL OR v_reason = '' THEN
    RAISE EXCEPTION 'System reason must be non-empty' USING ERRCODE = '22023';
  END IF;

  -- Enforce strict single-tenant pin per transaction (PGC01 = TENANT_ALREADY_ENTERED).
  IF app.scope_kind() = 'system' OR app.system_scope_pinned() THEN
    RAISE EXCEPTION 'TENANT_ALREADY_ENTERED: transaction already pinned to tenant %',
      app.current_tenant_id()
      USING ERRCODE = 'PGC01';
  END IF;

  IF p_tenant_id IS NULL OR NOT EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = p_tenant_id) THEN
    RAISE EXCEPTION 'Tenant not found' USING ERRCODE = 'P0002';
  END IF;

  INSERT INTO public.system_access_log (tenant_id, xid, actor, reason)
  VALUES (p_tenant_id, pg_catalog.pg_current_xact_id(), v_actor, v_reason)
  RETURNING id INTO v_audit_id;

  PERFORM pg_catalog.pg_advisory_xact_lock_shared(1885823793, pg_catalog.pg_backend_pid());

  PERFORM pg_catalog.set_config('app.scope_kind', 'system', true);
  PERFORM pg_catalog.set_config('app.tenant_id', p_tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.system_actor', v_actor, true);
  PERFORM pg_catalog.set_config('app.system_audit_id', v_audit_id::text, true);
  PERFORM pg_catalog.set_config('app.user_id', '', true);
  PERFORM pg_catalog.set_config('app.actor_role', '', true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.share_proposal_id', '', true);
  PERFORM pg_catalog.set_config('app.web_scope_proof', '', true);
  PERFORM pg_catalog.set_config(
    'app.system_tx_proof',
    app._system_audit_mac('tx', v_audit_id, p_tenant_id, v_actor),
    true
  );

  RETURN QUERY
  SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), v_audit_id;
END;
$$;

-- 4.10 app.create_tenant(name, tenant_id?) (W0 bootstrap; SECURITY DEFINER owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.create_tenant(
  p_name text,
  p_tenant_id uuid DEFAULT NULL
)
RETURNS TABLE (tenant_id uuid, name text, owner_count integer, created_at text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_user_id uuid;
  v_tenant_id uuid;
  v_row record;
BEGIN
  -- IS DISTINCT FROM: an unset (NULL) scope_kind must reject, never fall through, and
  -- the user scope must carry a valid web-scope proof minted by app.enter_user().
  IF app.scope_kind() IS DISTINCT FROM 'user'
     OR app.current_user_id() IS NULL
     OR NOT app.web_scope_proven() THEN
    RAISE EXCEPTION 'app.create_tenant requires active user scope' USING ERRCODE = '42501';
  END IF;
  IF p_name IS NULL OR pg_catalog.btrim(p_name) = '' THEN
    RAISE EXCEPTION 'Tenant name must be non-empty'
      USING ERRCODE = '23514',
            CONSTRAINT = 'tenants_name_nonempty',
            SCHEMA = 'public',
            TABLE = 'tenants';
  END IF;

  v_user_id := app.current_user_id();
  v_tenant_id := COALESCE(p_tenant_id, pg_catalog.uuidv7());

  -- Defer tenants_last_owner strictly across the 2-statement bootstrap, then verify immediately.
  SET CONSTRAINTS public.tenants_last_owner DEFERRED;

  INSERT INTO public.tenants (id, name, created_by, owner_count)
  VALUES (v_tenant_id, pg_catalog.btrim(p_name), v_user_id, 0);

  INSERT INTO public.tenant_members (tenant_id, user_id, role)
  VALUES (v_tenant_id, v_user_id, 'owner');

  SET CONSTRAINTS public.tenants_last_owner IMMEDIATE;

  SELECT t.id, t.name, t.owner_count, t.created_at
    INTO v_row
    FROM public.tenants t
   WHERE t.id = v_tenant_id;

  RETURN QUERY
  SELECT v_row.id, v_row.name, v_row.owner_count, app.canonical_instant(v_row.created_at);
END;
$$;

-- 4.11 Retention definers (SECURITY DEFINER, owned by retention_owner, app_worker only)
CREATE OR REPLACE FUNCTION app.prune_webhook_events(p_batch_limit integer DEFAULT 1000)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_deleted integer;
BEGIN
  IF p_batch_limit IS NULL OR p_batch_limit < 1 OR p_batch_limit > 10000 THEN
    RAISE EXCEPTION 'p_batch_limit must be between 1 and 10000' USING ERRCODE = '22023';
  END IF;

  WITH doomed AS (
    SELECT id
      FROM public.webhook_events
     WHERE received_at < pg_catalog.now() - interval '90 days'
     ORDER BY received_at ASC, id ASC
     LIMIT p_batch_limit
  )
  DELETE FROM public.webhook_events w
   USING doomed
   WHERE w.id = doomed.id;

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION app.prune_system_access_log(p_batch_limit integer DEFAULT 1000)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_deleted integer;
BEGIN
  IF p_batch_limit IS NULL OR p_batch_limit < 1 OR p_batch_limit > 10000 THEN
    RAISE EXCEPTION 'p_batch_limit must be between 1 and 10000' USING ERRCODE = '22023';
  END IF;

  WITH doomed AS (
    SELECT tenant_id, id
      FROM public.system_access_log
     WHERE entered_at < pg_catalog.now() - interval '365 days'
     ORDER BY entered_at ASC, id ASC
     LIMIT p_batch_limit
  )
  DELETE FROM public.system_access_log l
   USING doomed
   WHERE l.tenant_id = doomed.tenant_id
     AND l.id = doomed.id;

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION app.prune_outbox_messages(p_batch_limit integer DEFAULT 1000)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_deleted integer;
BEGIN
  IF p_batch_limit IS NULL OR p_batch_limit < 1 OR p_batch_limit > 10000 THEN
    RAISE EXCEPTION 'p_batch_limit must be between 1 and 10000' USING ERRCODE = '22023';
  END IF;

  WITH doomed AS (
    SELECT tenant_id, id
      FROM public.outbox_messages
     WHERE created_at < pg_catalog.now() - interval '30 days'
       AND status IN ('delivered', 'failed')
     ORDER BY created_at ASC, id ASC
     LIMIT p_batch_limit
  )
  DELETE FROM public.outbox_messages o
   USING doomed
   WHERE o.tenant_id = doomed.tenant_id
     AND o.id = doomed.id;

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

-- ---------------------------------------------------------------------------
-- 5. Complete Permissive-Paths + AS RESTRICTIVE Scope-Ceiling RLS Matrix
-- ---------------------------------------------------------------------------
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users FORCE ROW LEVEL SECURITY;

ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;

ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;

ALTER TABLE public.tenant_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_invitations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.system_access_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.system_access_log FORCE ROW LEVEL SECURITY;

ALTER TABLE public.outbox_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.outbox_messages FORCE ROW LEVEL SECURITY;

ALTER TABLE public.webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_events FORCE ROW LEVEL SECURITY;

-- ---- 5.1 users (principal) ----
CREATE POLICY users_web_self_select ON public.users
  AS PERMISSIVE FOR SELECT TO app_web
  USING (id = (SELECT app.current_user_id()));

CREATE POLICY users_web_comember_select ON public.users
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND app.is_user_in_current_tenant(id));

CREATE POLICY users_worker_system_select ON public.users
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND (SELECT app.system_entry_proven())
    AND app.is_user_in_current_tenant(id)
  );

CREATE POLICY users_invariant_select ON public.users
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY users_web_scope_ceiling ON public.users
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'user'   THEN id = (SELECT app.current_user_id())
      WHEN 'invite' THEN id = (SELECT app.current_user_id())
      WHEN 'tenant' THEN id = (SELECT app.current_user_id())
                         OR app.is_user_in_current_tenant(id)
      ELSE false
    END
  )
  WITH CHECK (false);

CREATE POLICY users_worker_scope_ceiling ON public.users
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    CASE (SELECT app.scope_kind())
      WHEN 'system' THEN (SELECT app.system_entry_proven())
                         AND app.is_user_in_current_tenant(id)
      ELSE false
    END
  )
  WITH CHECK (false);

-- ---- 5.2 tenants (tenantKey=id + memberUser bridge + invite bridge) ----
CREATE POLICY tenants_web_tenant_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND id = (SELECT app.current_tenant_id()));

CREATE POLICY tenants_web_tenant_update ON public.tenants
  AS PERMISSIVE FOR UPDATE TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND id = (SELECT app.current_tenant_id()))
  WITH CHECK (id = (SELECT app.current_tenant_id()));

CREATE POLICY tenants_web_user_bridge_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'user'
    AND (
      EXISTS (
        SELECT 1
          FROM public.tenant_members tm
         WHERE tm.tenant_id = tenants.id
           AND tm.user_id = (SELECT app.current_user_id())
      )
      OR EXISTS (
        SELECT 1
          FROM public.tenant_invitations ti
         WHERE ti.tenant_id = tenants.id
           AND ti.status = 'pending'
           AND ti.email = (
             SELECT u.email
               FROM public.users u
              WHERE u.id = (SELECT app.current_user_id())
           )
      )
    )
  );

CREATE POLICY tenants_web_invite_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'invite' AND id = (SELECT app.current_tenant_id()));

CREATE POLICY tenants_worker_system_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY tenants_invariant_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY tenants_invariant_insert ON public.tenants
  AS PERMISSIVE FOR INSERT TO invariant_owner
  WITH CHECK (true);

CREATE POLICY tenants_invariant_update ON public.tenants
  AS PERMISSIVE FOR UPDATE TO invariant_owner
  USING (true)
  WITH CHECK (true);

CREATE POLICY tenants_audit_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO audit_writer
  USING (true);

CREATE POLICY tenants_purge_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (id = (SELECT app.current_tenant_id()));

CREATE POLICY tenants_purge_delete ON public.tenants
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (id = (SELECT app.current_tenant_id()));

CREATE POLICY tenants_web_scope_ceiling ON public.tenants
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN id = (SELECT app.current_tenant_id())
      WHEN 'user'   THEN EXISTS (
        SELECT 1
          FROM public.tenant_members tm
         WHERE tm.tenant_id = tenants.id
           AND tm.user_id = (SELECT app.current_user_id())
      ) OR EXISTS (
        SELECT 1
          FROM public.tenant_invitations ti
         WHERE ti.tenant_id = tenants.id
           AND ti.status = 'pending'
           AND ti.email = (
             SELECT u.email
               FROM public.users u
              WHERE u.id = (SELECT app.current_user_id())
           )
      )
      WHEN 'invite' THEN id = (SELECT app.current_tenant_id())
      ELSE false
    END
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN id = (SELECT app.current_tenant_id())
      ELSE false
    END
  );

CREATE POLICY tenants_worker_scope_ceiling ON public.tenants
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    CASE (SELECT app.scope_kind())
      WHEN 'system' THEN id = (SELECT app.current_tenant_id())
                         AND (SELECT app.system_entry_proven())
      ELSE false
    END
  )
  WITH CHECK (false);

-- ---- 5.3 tenant_members (bridge memberUser: own rows only -> zero 42P17 recursion) ----
CREATE POLICY tenant_members_web_tenant_select ON public.tenant_members
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY tenant_members_web_tenant_insert ON public.tenant_members
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) = 'owner'
  );

CREATE POLICY tenant_members_web_tenant_update ON public.tenant_members
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) = 'owner'
  )
  WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY tenant_members_web_tenant_delete ON public.tenant_members
  AS PERMISSIVE FOR DELETE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) = 'owner'
  );

CREATE POLICY tenant_members_web_user_bridge_select ON public.tenant_members
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'user' AND user_id = (SELECT app.current_user_id()));

CREATE POLICY tenant_members_web_invite_select ON public.tenant_members
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'invite'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND user_id = (SELECT app.current_user_id())
  );

-- The inserted role is bound to the verified invitation's role (a 'member' invite can
-- never self-insert as 'owner'), and only while that invitation is live: still pending
-- (sibling-CTE snapshot) or accepted by this very transaction (sequential flow).
CREATE POLICY tenant_members_web_invite_insert ON public.tenant_members
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'invite'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND user_id = (SELECT app.current_user_id())
    AND EXISTS (
      SELECT 1
        FROM public.tenant_invitations ti
       WHERE ti.tenant_id = tenant_members.tenant_id
         AND ti.id = (SELECT app.invite_id())
         AND ti.role = tenant_members.role
         AND ti.expires_at > pg_catalog.now()
         AND (
           ti.status = 'pending'
           OR (ti.status = 'accepted' AND ti.accepted_at = pg_catalog.now())
         )
    )
  );

CREATE POLICY tenant_members_worker_system_select ON public.tenant_members
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY tenant_members_invariant_select ON public.tenant_members
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY tenant_members_invariant_insert ON public.tenant_members
  AS PERMISSIVE FOR INSERT TO invariant_owner
  WITH CHECK (true);

CREATE POLICY tenant_members_purge_select ON public.tenant_members
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY tenant_members_purge_delete ON public.tenant_members
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY tenant_members_web_scope_ceiling ON public.tenant_members
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'user'   THEN user_id = (SELECT app.current_user_id())
      WHEN 'invite' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND user_id = (SELECT app.current_user_id())
      ELSE false
    END
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'invite' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND user_id = (SELECT app.current_user_id())
      ELSE false
    END
  );

CREATE POLICY tenant_members_worker_scope_ceiling ON public.tenant_members
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    CASE (SELECT app.scope_kind())
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND (SELECT app.system_entry_proven())
      ELSE false
    END
  )
  WITH CHECK (false);

-- ---- 5.4 tenant_invitations (tenant + user email bridge + invite token policy) ----
CREATE POLICY tenant_invitations_web_tenant_select ON public.tenant_invitations
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY tenant_invitations_web_tenant_insert ON public.tenant_invitations
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) = 'owner'
  );

CREATE POLICY tenant_invitations_web_tenant_update ON public.tenant_invitations
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) = 'owner'
  )
  WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY tenant_invitations_web_user_bridge_select ON public.tenant_invitations
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'user'
    AND status = 'pending'
    AND EXISTS (
      SELECT 1
        FROM public.users u
       WHERE u.id = (SELECT app.current_user_id())
         AND u.email = tenant_invitations.email
    )
  );

CREATE POLICY tenant_invitations_web_invite_select ON public.tenant_invitations
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'invite'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND id = (SELECT app.invite_id())
  );

CREATE POLICY tenant_invitations_web_invite_update ON public.tenant_invitations
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'invite'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND id = (SELECT app.invite_id())
  )
  WITH CHECK (
    tenant_id = (SELECT app.current_tenant_id())
    AND id = (SELECT app.invite_id())
  );

CREATE POLICY tenant_invitations_worker_system_select ON public.tenant_invitations
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY tenant_invitations_invariant_select ON public.tenant_invitations
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY tenant_invitations_purge_select ON public.tenant_invitations
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY tenant_invitations_purge_delete ON public.tenant_invitations
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY tenant_invitations_web_scope_ceiling ON public.tenant_invitations
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'user'   THEN status = 'pending'
                         AND EXISTS (
                           SELECT 1
                             FROM public.users u
                            WHERE u.id = (SELECT app.current_user_id())
                              AND u.email = tenant_invitations.email
                         )
      WHEN 'invite' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND id = (SELECT app.invite_id())
      ELSE false
    END
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'invite' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND id = (SELECT app.invite_id())
      ELSE false
    END
  );

CREATE POLICY tenant_invitations_worker_scope_ceiling ON public.tenant_invitations
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    CASE (SELECT app.scope_kind())
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND (SELECT app.system_entry_proven())
      ELSE false
    END
  )
  WITH CHECK (false);

-- ---- 5.5 system_access_log (tenant shape, zero app_web grants, appendOnlyWithRetention 365d) ----
CREATE POLICY system_access_log_worker_select ON public.system_access_log
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY system_access_log_audit_select ON public.system_access_log
  AS PERMISSIVE FOR SELECT TO audit_writer
  USING (true);

CREATE POLICY system_access_log_audit_insert ON public.system_access_log
  AS PERMISSIVE FOR INSERT TO audit_writer
  WITH CHECK (true);

CREATE POLICY system_access_log_retention_select ON public.system_access_log
  AS PERMISSIVE FOR SELECT TO retention_owner
  USING (entered_at < pg_catalog.now() - interval '365 days');

CREATE POLICY system_access_log_retention_delete ON public.system_access_log
  AS PERMISSIVE FOR DELETE TO retention_owner
  USING (entered_at < pg_catalog.now() - interval '365 days');

CREATE POLICY system_access_log_purge_select ON public.system_access_log
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY system_access_log_purge_delete ON public.system_access_log
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY system_access_log_web_scope_ceiling ON public.system_access_log
  AS RESTRICTIVE FOR ALL TO app_web
  USING (false)
  WITH CHECK (false);

CREATE POLICY system_access_log_worker_scope_ceiling ON public.system_access_log
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    CASE (SELECT app.scope_kind())
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND (SELECT app.system_entry_proven())
      ELSE false
    END
  )
  WITH CHECK (false);

-- ---- 5.6 outbox_messages (sink + queue 30d) ----
CREATE POLICY outbox_messages_web_insert ON public.outbox_messages
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) IN ('tenant', 'invite')
    AND tenant_id = (SELECT app.current_tenant_id())
  );

CREATE POLICY outbox_messages_worker_select ON public.outbox_messages
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'worker'
    OR (
      (SELECT app.scope_kind()) = 'system'
      AND tenant_id = (SELECT app.current_tenant_id())
      AND (SELECT app.system_entry_proven())
    )
  );

CREATE POLICY outbox_messages_worker_update ON public.outbox_messages
  AS PERMISSIVE FOR UPDATE TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'worker'
    OR (
      (SELECT app.scope_kind()) = 'system'
      AND tenant_id = (SELECT app.current_tenant_id())
      AND (SELECT app.system_entry_proven())
    )
  )
  WITH CHECK (
    (SELECT app.scope_kind()) = 'worker'
    OR (
      (SELECT app.scope_kind()) = 'system'
      AND tenant_id = (SELECT app.current_tenant_id())
      AND (SELECT app.system_entry_proven())
    )
  );

CREATE POLICY outbox_messages_worker_system_insert ON public.outbox_messages
  AS PERMISSIVE FOR INSERT TO app_worker
  WITH CHECK (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY outbox_messages_retention_select ON public.outbox_messages
  AS PERMISSIVE FOR SELECT TO retention_owner
  USING (
    created_at < pg_catalog.now() - interval '30 days'
    AND status IN ('delivered', 'failed')
  );

CREATE POLICY outbox_messages_retention_delete ON public.outbox_messages
  AS PERMISSIVE FOR DELETE TO retention_owner
  USING (
    created_at < pg_catalog.now() - interval '30 days'
    AND status IN ('delivered', 'failed')
  );

CREATE POLICY outbox_messages_purge_select ON public.outbox_messages
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY outbox_messages_purge_delete ON public.outbox_messages
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY outbox_messages_web_scope_ceiling ON public.outbox_messages
  AS RESTRICTIVE FOR ALL TO app_web
  USING (false)
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) IN ('tenant', 'invite')
    AND tenant_id = (SELECT app.current_tenant_id())
  );

CREATE POLICY outbox_messages_worker_scope_ceiling ON public.outbox_messages
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    CASE (SELECT app.scope_kind())
      WHEN 'worker' THEN true
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND (SELECT app.system_entry_proven())
      ELSE false
    END
  )
  WITH CHECK (
    CASE (SELECT app.scope_kind())
      WHEN 'worker' THEN true
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id())
                         AND (SELECT app.system_entry_proven())
      ELSE false
    END
  );

-- ---- 5.7 webhook_events (system, app_worker only, appendOnlyWithRetention 90d) ----
CREATE POLICY webhook_events_worker_select ON public.webhook_events
  AS PERMISSIVE FOR SELECT TO app_worker
  USING ((SELECT app.scope_kind()) IN ('worker', 'system'));

CREATE POLICY webhook_events_worker_insert ON public.webhook_events
  AS PERMISSIVE FOR INSERT TO app_worker
  WITH CHECK ((SELECT app.scope_kind()) IN ('worker', 'system'));

CREATE POLICY webhook_events_retention_select ON public.webhook_events
  AS PERMISSIVE FOR SELECT TO retention_owner
  USING (received_at < pg_catalog.now() - interval '90 days');

CREATE POLICY webhook_events_retention_delete ON public.webhook_events
  AS PERMISSIVE FOR DELETE TO retention_owner
  USING (received_at < pg_catalog.now() - interval '90 days');

CREATE POLICY webhook_events_web_scope_ceiling ON public.webhook_events
  AS RESTRICTIVE FOR ALL TO app_web
  USING (false)
  WITH CHECK (false);

CREATE POLICY webhook_events_worker_scope_ceiling ON public.webhook_events
  AS RESTRICTIVE FOR ALL TO app_worker
  USING ((SELECT app.scope_kind()) IN ('worker', 'system'))
  WITH CHECK ((SELECT app.scope_kind()) IN ('worker', 'system'));

-- ---------------------------------------------------------------------------
-- 6. Transfer SECURITY DEFINER Ownership & Strict EXECUTE Grants
-- ---------------------------------------------------------------------------
RESET ROLE;

ALTER FUNCTION app.check_tenants_last_owner() OWNER TO invariant_owner;
ALTER FUNCTION app.sync_tenant_owner_count() OWNER TO invariant_owner;
ALTER FUNCTION app.is_user_in_current_tenant(uuid) OWNER TO invariant_owner;
ALTER FUNCTION app.enter_user(uuid) OWNER TO invariant_owner;
ALTER FUNCTION app.enter_tenant_user(uuid, uuid, text[]) OWNER TO invariant_owner;
ALTER FUNCTION app.enter_invitation(uuid, text) OWNER TO invariant_owner;
ALTER FUNCTION app.create_tenant(text, uuid) OWNER TO invariant_owner;

ALTER FUNCTION app.system_entry_proven() OWNER TO audit_writer;
ALTER FUNCTION app.issue_system_audit(uuid, text, text) OWNER TO audit_writer;
ALTER FUNCTION app.attach_system_audit(uuid, text, uuid, text) OWNER TO audit_writer;
ALTER FUNCTION app.enter_tenant_system(uuid, text, text) OWNER TO audit_writer;

ALTER FUNCTION app.prune_webhook_events(integer) OWNER TO retention_owner;
ALTER FUNCTION app.prune_system_access_log(integer) OWNER TO retention_owner;
ALTER FUNCTION app.prune_outbox_messages(integer) OWNER TO retention_owner;

-- Explicit REVOKE FROM PUBLIC on every function created in 0002 (defense in depth)
REVOKE ALL ON FUNCTION app.check_tenants_last_owner() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.sync_tenant_owner_count() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.enforce_invitation_state_machine() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.stamp_system_access_log_entered_at() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_system_access_log_retention_delete() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.stamp_outbox_created_at() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_outbox_payload_immutable() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_outbox_retention_delete() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.stamp_webhook_received_at() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_webhook_retention_delete() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.is_user_in_current_tenant(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.system_entry_proven() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.system_scope_pinned() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.issue_system_audit(uuid, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.attach_system_audit(uuid, text, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.enter_user(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.enter_tenant_user(uuid, uuid, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.enter_invitation(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.enter_worker(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.enter_tenant_system(uuid, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.create_tenant(text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.prune_webhook_events(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.prune_system_access_log(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.prune_outbox_messages(integer) FROM PUBLIC;

-- Strict role-scoped EXECUTE grants
GRANT EXECUTE ON FUNCTION app.is_user_in_current_tenant(uuid) TO app_web, app_worker;
GRANT EXECUTE ON FUNCTION app.enter_user(uuid) TO app_web;
GRANT EXECUTE ON FUNCTION app.enter_tenant_user(uuid, uuid, text[]) TO app_web;
GRANT EXECUTE ON FUNCTION app.enter_invitation(uuid, text) TO app_web;
GRANT EXECUTE ON FUNCTION app.create_tenant(text, uuid) TO app_web;

GRANT EXECUTE ON FUNCTION app.system_entry_proven() TO app_worker, audit_writer;
GRANT EXECUTE ON FUNCTION app.enter_worker(text) TO app_worker;
GRANT EXECUTE ON FUNCTION app.system_scope_pinned() TO app_worker, audit_writer;
GRANT EXECUTE ON FUNCTION app.issue_system_audit(uuid, text, text) TO app_worker;
GRANT EXECUTE ON FUNCTION app.attach_system_audit(uuid, text, uuid, text) TO app_worker;
GRANT EXECUTE ON FUNCTION app.enter_tenant_system(uuid, text, text) TO app_worker;
GRANT EXECUTE ON FUNCTION app.prune_webhook_events(integer) TO app_worker;
GRANT EXECUTE ON FUNCTION app.prune_system_access_log(integer) TO app_worker;
GRANT EXECUTE ON FUNCTION app.prune_outbox_messages(integer) TO app_worker;
