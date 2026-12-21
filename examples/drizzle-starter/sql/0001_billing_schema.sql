-- PostgreSQL 18+ billing starter schema (plain SQL migrations; zero Graph required).
-- Executed after emitKernelBootstrapSql({ includeSystemTables: false }) and before
-- emitKernelBootstrapSql({ tenantsTable: "public.tenants", includeSystemTables: true,
--                          createRoles: false, pinRoleSettings: false }).

SET ROLE migrator;

-- ---------------------------------------------------------------------------
-- 1. Domain Tables (tenant-prefixed PKs & tenant-composite FKs)
-- ---------------------------------------------------------------------------

CREATE TABLE public.tenants (
  id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  name text NOT NULL
    CONSTRAINT tenants_name_nonempty CHECK (pg_catalog.btrim(name) <> ''),
  owner_count integer NOT NULL DEFAULT 1
    CONSTRAINT tenants_owner_count_positive CHECK (owner_count >= 1),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

CREATE TABLE public.tenant_members (
  tenant_id uuid NOT NULL
    CONSTRAINT tenant_members_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  user_id uuid NOT NULL,
  role text NOT NULL
    CONSTRAINT tenant_members_role_check CHECK (role IN ('owner', 'admin', 'viewer')),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE public.wallets (
  tenant_id uuid NOT NULL
    CONSTRAINT wallets_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  code text NOT NULL
    CONSTRAINT wallets_code_nonempty CHECK (pg_catalog.btrim(code) <> ''),
  balance_minor bigint NOT NULL
    CONSTRAINT wallets_balance_nonnegative CHECK (balance_minor >= 0),
  version integer NOT NULL DEFAULT 1
    CONSTRAINT wallets_version_positive CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT wallets_tenant_code_unique UNIQUE (tenant_id, code)
);

CREATE TABLE public.wallet_events (
  tenant_id uuid NOT NULL
    CONSTRAINT wallet_events_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  wallet_id uuid NOT NULL,
  delta_minor bigint NOT NULL,
  reason text NOT NULL
    CONSTRAINT wallet_events_reason_nonempty CHECK (pg_catalog.btrim(reason) <> ''),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT wallet_events_wallet_fk
    FOREIGN KEY (tenant_id, wallet_id) REFERENCES public.wallets (tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_wallet_events_wallet_created
  ON public.wallet_events (tenant_id, wallet_id, created_at, id);

CREATE TABLE public.webhook_outbox (
  tenant_id uuid NOT NULL
    CONSTRAINT webhook_outbox_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  topic text NOT NULL
    CONSTRAINT webhook_outbox_topic_nonempty CHECK (pg_catalog.btrim(topic) <> ''),
  payload_json jsonb NOT NULL,
  status text NOT NULL DEFAULT 'pending'
    CONSTRAINT webhook_outbox_status_check CHECK (status IN ('pending', 'processing', 'delivered', 'failed')),
  attempts integer NOT NULL DEFAULT 0
    CONSTRAINT webhook_outbox_attempts_nonnegative CHECK (attempts >= 0),
  lease_epoch uuid,
  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  delivered_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX idx_webhook_outbox_claimable
  ON public.webhook_outbox (available_at, tenant_id, id)
  WHERE status IN ('pending', 'processing') AND delivered_at IS NULL;

-- ---------------------------------------------------------------------------
-- 2. Strict Role Grants (zero PUBLIC grants; column-level protections)
-- ---------------------------------------------------------------------------

REVOKE ALL ON TABLE
  public.tenants,
  public.tenant_members,
  public.wallets,
  public.wallet_events,
  public.webhook_outbox
FROM PUBLIC;

-- tenants: owner_count is strictly definer-maintained (no UPDATE for app_web/app_worker).
GRANT SELECT ON TABLE public.tenants TO app_web, invariant_owner, audit_writer;
GRANT UPDATE (owner_count) ON TABLE public.tenants TO invariant_owner;

-- tenant_members: app_web updates role only; invariant_owner reads for entry & counter sync.
GRANT SELECT, INSERT, UPDATE (role), DELETE ON TABLE public.tenant_members TO app_web;
GRANT SELECT ON TABLE public.tenant_members TO invariant_owner;

-- wallets: app_web updates business columns; app_worker reads under audited system scope.
GRANT SELECT, INSERT, UPDATE (code, balance_minor, version, updated_at) ON TABLE public.wallets TO app_web;
GRANT SELECT ON TABLE public.wallets TO app_worker;

-- wallet_events: append-only ledger (no UPDATE/DELETE/TRUNCATE grants).
GRANT SELECT, INSERT ON TABLE public.wallet_events TO app_web;
GRANT SELECT ON TABLE public.wallet_events TO app_worker;

-- webhook_outbox: sink for app_web (3-column INSERT only; no SELECT/UPDATE/DELETE/TRUNCATE).
-- app_worker claims and updates delivery columns only (payload columns stay immutable).
GRANT INSERT (tenant_id, topic, payload_json) ON TABLE public.webhook_outbox TO app_web;
GRANT SELECT,
      INSERT,
      UPDATE (status, attempts, lease_epoch, available_at, delivered_at, updated_at)
  ON TABLE public.webhook_outbox TO app_worker;

-- ---------------------------------------------------------------------------
-- 3. FORCE RLS: Permissive Access Paths + AS RESTRICTIVE Scope Ceilings
-- ---------------------------------------------------------------------------

ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;
ALTER TABLE public.wallets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wallets FORCE ROW LEVEL SECURITY;
ALTER TABLE public.wallet_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wallet_events FORCE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.webhook_outbox FORCE ROW LEVEL SECURITY;

-- tenants
CREATE POLICY tenants_web_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND id = (SELECT app.current_tenant_id())
  );
CREATE POLICY tenants_web_scope_ceiling ON public.tenants
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND id = (SELECT app.current_tenant_id())
  )
  WITH CHECK (false);
CREATE POLICY tenants_invariant_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);
CREATE POLICY tenants_invariant_update ON public.tenants
  AS PERMISSIVE FOR UPDATE TO invariant_owner
  USING (true)
  WITH CHECK (true);
CREATE POLICY tenants_audit_select ON public.tenants
  AS PERMISSIVE FOR SELECT TO audit_writer
  USING (true);

-- tenant_members
CREATE POLICY tenant_members_web_select ON public.tenant_members
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY tenant_members_web_insert ON public.tenant_members
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY tenant_members_web_update ON public.tenant_members
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  )
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY tenant_members_web_delete ON public.tenant_members
  AS PERMISSIVE FOR DELETE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY tenant_members_web_scope_ceiling ON public.tenant_members
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY tenant_members_invariant_select ON public.tenant_members
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

-- wallets
CREATE POLICY wallets_web_select ON public.wallets
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY wallets_web_insert ON public.wallets
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY wallets_web_update ON public.wallets
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  )
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY wallets_web_scope_ceiling ON public.wallets
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY wallets_worker_select ON public.wallets
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );
CREATE POLICY wallets_worker_scope_ceiling ON public.wallets
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

-- wallet_events
CREATE POLICY wallet_events_web_select ON public.wallet_events
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY wallet_events_web_insert ON public.wallet_events
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY wallet_events_web_scope_ceiling ON public.wallet_events
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY wallet_events_worker_select ON public.wallet_events
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );
CREATE POLICY wallet_events_worker_scope_ceiling ON public.wallet_events
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

-- webhook_outbox (sink for app_web; worker/system queue for app_worker)
CREATE POLICY webhook_outbox_web_insert ON public.webhook_outbox
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY webhook_outbox_web_scope_ceiling ON public.webhook_outbox
  AS RESTRICTIVE FOR ALL TO app_web
  USING (false)
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
  );
CREATE POLICY webhook_outbox_worker_select ON public.webhook_outbox
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'worker'
    OR (
      (SELECT app.scope_kind()) = 'system'
      AND tenant_id = (SELECT app.current_tenant_id())
      AND (SELECT app.system_entry_proven())
    )
  );
CREATE POLICY webhook_outbox_worker_insert ON public.webhook_outbox
  AS PERMISSIVE FOR INSERT TO app_worker
  WITH CHECK (
    (SELECT app.scope_kind()) = 'worker'
    OR (
      (SELECT app.scope_kind()) = 'system'
      AND tenant_id = (SELECT app.current_tenant_id())
      AND (SELECT app.system_entry_proven())
    )
  );
CREATE POLICY webhook_outbox_worker_update ON public.webhook_outbox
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
CREATE POLICY webhook_outbox_worker_scope_ceiling ON public.webhook_outbox
  AS RESTRICTIVE FOR ALL TO app_worker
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

-- ---------------------------------------------------------------------------
-- 4. Tenant Entry Function & Definer-Owned Invariant Triggers
-- ---------------------------------------------------------------------------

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
  IF app.web_scope_pinned() OR app.system_scope_pinned() OR app.web_scope_proven() OR app.scope_kind() = 'system' THEN
    RAISE EXCEPTION 'SCOPE_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';
  END IF;

  SELECT tm.role
    INTO v_role
    FROM public.tenant_members tm
   WHERE tm.tenant_id = p_tenant_id
     AND tm.user_id = p_user_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Tenant not found' USING ERRCODE = 'P0002';
  END IF;

  IF p_required_roles IS NOT NULL AND NOT coalesce(v_role = ANY(p_required_roles), false) THEN
    RAISE EXCEPTION 'Role % does not satisfy required roles', v_role USING ERRCODE = '42501';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock_shared(1885823794, pg_catalog.pg_backend_pid());
  PERFORM pg_catalog.set_config('app.scope_kind', 'tenant', true);
  PERFORM pg_catalog.set_config('app.tenant_id', p_tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.user_id', p_user_id::text, true);
  PERFORM pg_catalog.set_config('app.actor_role', v_role, true);
  PERFORM pg_catalog.set_config('app.actor_id', '', true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.share_resource_id', '', true);
  PERFORM pg_catalog.set_config('app.system_actor', '', true);
  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);
  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);
  PERFORM pg_catalog.set_config('app.web_scope_proof', app._web_scope_mac(), true);

  RETURN QUERY
  SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), v_role;
END;
$$;

CREATE OR REPLACE FUNCTION app.sync_tenant_owner_count()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_tenant_id uuid;
BEGIN
  FOR v_tenant_id IN
    SELECT t.id
      FROM public.tenants t
     WHERE (TG_OP IN ('INSERT', 'UPDATE') AND t.id = NEW.tenant_id)
        OR (TG_OP IN ('UPDATE', 'DELETE') AND t.id = OLD.tenant_id)
     ORDER BY t.id ASC
       FOR NO KEY UPDATE
  LOOP
    UPDATE public.tenants t
       SET owner_count = (
             SELECT count(*)::integer
               FROM public.tenant_members tm
              WHERE tm.tenant_id = v_tenant_id
                AND tm.role = 'owner'
           )
     WHERE t.id = v_tenant_id;
  END LOOP;

  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.forbid_wallet_event_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION 'Table %.% is append-only; % is forbidden for role %',
    TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP, current_user
    USING ERRCODE = '23514',
          CONSTRAINT = 'wallet_events_append_only',
          SCHEMA = TG_TABLE_SCHEMA,
          TABLE = TG_TABLE_NAME;
END;
$$;

CREATE OR REPLACE TRIGGER tenant_members_sync_owner_count
  AFTER INSERT OR UPDATE OR DELETE ON public.tenant_members
  FOR EACH ROW
  EXECUTE FUNCTION app.sync_tenant_owner_count();

CREATE OR REPLACE TRIGGER wallet_events_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.wallet_events
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_wallet_event_mutation();

RESET ROLE;

ALTER FUNCTION app.enter_tenant_user(uuid, uuid, text[]) OWNER TO invariant_owner;
ALTER FUNCTION app.sync_tenant_owner_count() OWNER TO invariant_owner;
ALTER FUNCTION app.forbid_wallet_event_mutation() OWNER TO invariant_owner;

REVOKE ALL ON FUNCTION app.enter_tenant_user(uuid, uuid, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.sync_tenant_owner_count() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.forbid_wallet_event_mutation() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION app.enter_tenant_user(uuid, uuid, text[]) TO app_web;
