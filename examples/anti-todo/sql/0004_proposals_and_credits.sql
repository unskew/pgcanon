-- Iteration 0b — Migration 0004: Proposals, Proposal Lines, Sealed Credit Adjustments,
-- Export Batches, Share Token Entry & security_invoker Summary View

SET ROLE migrator;

-- ---------------------------------------------------------------------------
-- 1. Tables (Module C — Proposals & Sealed Credit Adjustments)
-- ---------------------------------------------------------------------------

-- 1.1 proposals (scope=tenant + share token, lifecycle=mutable)
CREATE TABLE public.proposals (
  tenant_id uuid NOT NULL
    CONSTRAINT proposals_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  customer_code text NOT NULL
    CONSTRAINT proposals_customer_code_nonempty CHECK (pg_catalog.btrim(customer_code) <> ''),
  title text NOT NULL
    CONSTRAINT proposals_title_nonempty CHECK (pg_catalog.btrim(title) <> ''),
  notes text,
  status text NOT NULL DEFAULT 'draft'
    CONSTRAINT proposals_status_check CHECK (status IN ('draft', 'sent', 'approved')),
  version integer NOT NULL DEFAULT 1
    CONSTRAINT proposals_version_pos CHECK (version >= 1),
  total_minor bigint NOT NULL DEFAULT 0
    CONSTRAINT proposals_total_minor_nonneg CHECK (total_minor >= 0),
  credited_minor bigint NOT NULL DEFAULT 0
    CONSTRAINT proposals_credited_minor_nonneg CHECK (credited_minor >= 0),
  share_token_hash text
    CONSTRAINT proposals_share_token_hex CHECK (share_token_hash IS NULL OR share_token_hash ~ '^[0-9a-f]{64}$'),
  created_by uuid NOT NULL
    CONSTRAINT proposals_created_by_fk REFERENCES public.users (id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT proposals_credited_le_total CHECK (credited_minor <= total_minor),
  CONSTRAINT proposals_tenant_share_token_unique UNIQUE (tenant_id, share_token_hash)
);
CREATE INDEX idx_proposals_share_token_hash
  ON public.proposals (share_token_hash)
  WHERE share_token_hash IS NOT NULL;
COMMENT ON TABLE public.proposals IS 'pgcanon:scope=tenant lifecycle=mutable';

-- 1.2 proposal_lines (scope=tenant + share token, lifecycle=mutable)
CREATE TABLE public.proposal_lines (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  proposal_id uuid NOT NULL,
  position integer NOT NULL
    CONSTRAINT proposal_lines_position_pos CHECK (position >= 1),
  description text NOT NULL
    CONSTRAINT proposal_lines_description_nonempty CHECK (pg_catalog.btrim(description) <> ''),
  qty_fixed4 bigint NOT NULL
    CONSTRAINT proposal_lines_qty_pos CHECK (qty_fixed4 > 0),
  unit_price_minor bigint NOT NULL
    CONSTRAINT proposal_lines_price_nonneg CHECK (unit_price_minor >= 0),
  line_total_minor bigint NOT NULL
    CONSTRAINT proposal_lines_total_nonneg CHECK (line_total_minor >= 0),
  internal_cost_minor bigint
    CONSTRAINT proposal_lines_internal_cost_nonneg CHECK (internal_cost_minor IS NULL OR internal_cost_minor >= 0),
  margin_notes text,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT proposal_lines_proposal_fk FOREIGN KEY (tenant_id, proposal_id)
    REFERENCES public.proposals (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT proposal_lines_position_unique UNIQUE (tenant_id, proposal_id, position)
    DEFERRABLE INITIALLY IMMEDIATE
);
CREATE INDEX idx_proposal_lines_tenant_proposal_pos
  ON public.proposal_lines (tenant_id, proposal_id, position);
COMMENT ON TABLE public.proposal_lines IS 'pgcanon:scope=tenant lifecycle=mutable';

-- 1.3 export_batches (scope=tenant, lifecycle=mutable)
CREATE TABLE public.export_batches (
  tenant_id uuid NOT NULL
    CONSTRAINT export_batches_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  batch_code text NOT NULL
    CONSTRAINT export_batches_code_nonempty CHECK (pg_catalog.btrim(batch_code) <> ''),
  sealed_at timestamptz,
  created_by uuid NOT NULL
    CONSTRAINT export_batches_created_by_fk REFERENCES public.users (id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT export_batches_tenant_code_unique UNIQUE (tenant_id, batch_code)
);
COMMENT ON TABLE public.export_batches IS 'pgcanon:scope=tenant lifecycle=mutable';

-- 1.4 credit_adjustments (scope=tenant, lifecycle=appendOnly)
CREATE TABLE public.credit_adjustments (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  proposal_id uuid NOT NULL,
  amount_minor bigint NOT NULL
    CONSTRAINT credit_adjustments_amount_pos CHECK (amount_minor > 0),
  reason text NOT NULL
    CONSTRAINT credit_adjustments_reason_nonempty CHECK (pg_catalog.btrim(reason) <> ''),
  supersedes_id uuid,
  created_by uuid NOT NULL
    CONSTRAINT credit_adjustments_created_by_fk REFERENCES public.users (id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT credit_adjustments_tenant_proposal_id_unique UNIQUE (tenant_id, proposal_id, id),
  CONSTRAINT credit_adjustments_proposal_fk FOREIGN KEY (tenant_id, proposal_id)
    REFERENCES public.proposals (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT credit_adjustments_supersedes_fk FOREIGN KEY (tenant_id, proposal_id, supersedes_id)
    REFERENCES public.credit_adjustments (tenant_id, proposal_id, id) ON DELETE RESTRICT,
  CONSTRAINT credit_adjustments_tenant_supersedes_unique UNIQUE (tenant_id, supersedes_id),
  CONSTRAINT credit_adjustments_not_self_supersede CHECK (supersedes_id IS NULL OR supersedes_id <> id)
);
CREATE INDEX idx_credit_adjustments_tenant_proposal
  ON public.credit_adjustments (tenant_id, proposal_id, created_at ASC, id ASC);
COMMENT ON TABLE public.credit_adjustments IS 'pgcanon:scope=tenant lifecycle=appendOnly';

-- 1.5 export_batch_items (scope=tenant, lifecycle=appendOnly)
CREATE TABLE public.export_batch_items (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  export_batch_id uuid NOT NULL,
  credit_adjustment_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT export_batch_items_batch_fk FOREIGN KEY (tenant_id, export_batch_id)
    REFERENCES public.export_batches (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT export_batch_items_adjustment_fk FOREIGN KEY (tenant_id, credit_adjustment_id)
    REFERENCES public.credit_adjustments (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT export_batch_items_tenant_adjustment_unique UNIQUE (tenant_id, credit_adjustment_id)
);
CREATE INDEX idx_export_batch_items_tenant_batch
  ON public.export_batch_items (tenant_id, export_batch_id);
COMMENT ON TABLE public.export_batch_items IS 'pgcanon:scope=tenant lifecycle=appendOnly';

-- 1.6 Canonical security_invoker summary view (built from active-credit recompute SQL)
CREATE OR REPLACE VIEW public.proposal_credit_summary
WITH (security_invoker = true)
AS
SELECT
  p.tenant_id,
  p.id AS proposal_id,
  p.status,
  p.total_minor,
  p.credited_minor,
  coalesce(
    (
      SELECT pg_catalog.sum(ca.amount_minor)::bigint
        FROM public.credit_adjustments ca
       WHERE ca.tenant_id = p.tenant_id
         AND ca.proposal_id = p.id
         AND NOT EXISTS (
           SELECT 1
             FROM public.credit_adjustments newer
            WHERE newer.tenant_id = ca.tenant_id
              AND newer.proposal_id = ca.proposal_id
              AND newer.supersedes_id = ca.id
         )
    ),
    0::bigint
  ) AS recomputed_credited_minor
FROM public.proposals p;

-- ---------------------------------------------------------------------------
-- 2. Role Grant Matrix
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
  public.proposals,
  public.proposal_lines,
  public.export_batches,
  public.credit_adjustments,
  public.export_batch_items,
  public.proposal_credit_summary
FROM PUBLIC;

-- proposals: app_web CANNOT insert or update credited_minor (sole owner: invariant_owner)
GRANT SELECT,
      INSERT (tenant_id, id, customer_code, title, notes, status, version, total_minor, share_token_hash, created_by),
      UPDATE (customer_code, title, notes, status, version, total_minor, share_token_hash, updated_at)
  ON TABLE public.proposals TO app_web;
GRANT SELECT ON TABLE public.proposals TO app_worker;
GRANT SELECT, UPDATE (credited_minor) ON TABLE public.proposals TO invariant_owner;
GRANT SELECT, DELETE ON TABLE public.proposals TO purge_owner;

-- proposal_lines
GRANT SELECT,
      INSERT,
      UPDATE (position, description, qty_fixed4, unit_price_minor, line_total_minor, internal_cost_minor, margin_notes),
      DELETE
  ON TABLE public.proposal_lines TO app_web;
GRANT SELECT ON TABLE public.proposal_lines TO app_worker;
GRANT SELECT, DELETE ON TABLE public.proposal_lines TO purge_owner;

-- export_batches (invariant_owner holds lock-only UPDATE (id) + WITH CHECK false for FOR SHARE)
GRANT SELECT, INSERT, UPDATE (sealed_at) ON TABLE public.export_batches TO app_web;
GRANT SELECT ON TABLE public.export_batches TO app_worker;
GRANT SELECT, UPDATE (id) ON TABLE public.export_batches TO invariant_owner;
GRANT SELECT, DELETE ON TABLE public.export_batches TO purge_owner;

-- credit_adjustments (appendOnly)
GRANT SELECT, INSERT ON TABLE public.credit_adjustments TO app_web;
GRANT SELECT ON TABLE public.credit_adjustments TO app_worker, invariant_owner;
GRANT SELECT, DELETE ON TABLE public.credit_adjustments TO purge_owner;

-- export_batch_items (appendOnly)
GRANT SELECT, INSERT ON TABLE public.export_batch_items TO app_web;
GRANT SELECT ON TABLE public.export_batch_items TO app_worker;
GRANT SELECT, DELETE ON TABLE public.export_batch_items TO purge_owner;

-- summary view (security_invoker=true -> caller's RLS applies)
GRANT SELECT ON TABLE public.proposal_credit_summary TO app_web, app_worker;

-- ---------------------------------------------------------------------------
-- 3. DB-Authoritative State Machines, Counter & Sealing Triggers
-- ---------------------------------------------------------------------------

-- 3.1 proposals declarative state machine (draft -> sent -> approved; freeze edits after draft)
CREATE OR REPLACE FUNCTION app.enforce_proposal_state_machine()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'draft' THEN
      RAISE EXCEPTION 'proposals must start in draft state, got %', NEW.status
        USING ERRCODE = '23514',
              CONSTRAINT = 'proposals_state_machine',
              SCHEMA = TG_TABLE_SCHEMA,
              TABLE = TG_TABLE_NAME;
    END IF;
    IF NEW.credited_minor <> 0 THEN
      RAISE EXCEPTION 'proposals must start with credited_minor = 0'
        USING ERRCODE = '23514',
              CONSTRAINT = 'proposals_state_machine',
              SCHEMA = TG_TABLE_SCHEMA,
              TABLE = TG_TABLE_NAME;
    END IF;
    RETURN NEW;
  END IF;

  -- Immutable identity columns
  IF NEW.tenant_id <> OLD.tenant_id
     OR NEW.id <> OLD.id
     OR NEW.created_by <> OLD.created_by
     OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'Immutable columns on proposals cannot be updated'
      USING ERRCODE = '23514',
            CONSTRAINT = 'proposals_state_machine',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  -- Legal transitions: draft -> draft | sent; sent -> sent (credited_minor only) | approved; approved -> frozen
  IF OLD.status = 'draft' THEN
    IF NEW.status NOT IN ('draft', 'sent') THEN
      RAISE EXCEPTION 'Illegal proposals transition: % -> %', OLD.status, NEW.status
        USING ERRCODE = '23514',
              CONSTRAINT = 'proposals_state_machine',
              SCHEMA = TG_TABLE_SCHEMA,
              TABLE = TG_TABLE_NAME;
    END IF;
    RETURN NEW;
  END IF;

  IF OLD.status = 'sent' THEN
    IF NEW.status NOT IN ('sent', 'approved') THEN
      RAISE EXCEPTION 'Illegal proposals transition: % -> %', OLD.status, NEW.status
        USING ERRCODE = '23514',
              CONSTRAINT = 'proposals_state_machine',
              SCHEMA = TG_TABLE_SCHEMA,
              TABLE = TG_TABLE_NAME;
    END IF;
    -- Freeze draft content columns once sent (invariant_owner may still update credited_minor).
    IF NEW.customer_code <> OLD.customer_code
       OR NEW.title <> OLD.title
       OR NEW.notes IS DISTINCT FROM OLD.notes
       OR NEW.total_minor <> OLD.total_minor
       OR NEW.version <> OLD.version THEN
      RAISE EXCEPTION 'Proposal % is frozen in status % and cannot be edited', OLD.id, OLD.status
        USING ERRCODE = '23514',
              CONSTRAINT = 'proposals_frozen_after_draft',
              SCHEMA = TG_TABLE_SCHEMA,
              TABLE = TG_TABLE_NAME;
    END IF;
    RETURN NEW;
  END IF;

  -- approved is terminal and completely frozen
  RAISE EXCEPTION 'Proposal % is approved and immutable', OLD.id
    USING ERRCODE = '23514',
          CONSTRAINT = 'proposals_state_machine',
          SCHEMA = TG_TABLE_SCHEMA,
          TABLE = TG_TABLE_NAME;
END;
$$;

-- 3.2 proposal_lines draft-only child trigger (takes FOR SHARE on parent proposal)
CREATE OR REPLACE FUNCTION app.guard_proposal_line_parent_draft()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_tenant_id uuid;
  v_proposal_id uuid;
  v_status text;
BEGIN
  IF TG_OP = 'DELETE' AND current_user = 'purge_owner' THEN
    RETURN OLD;
  END IF;

  v_tenant_id := COALESCE(NEW.tenant_id, OLD.tenant_id);
  v_proposal_id := COALESCE(NEW.proposal_id, OLD.proposal_id);

  IF TG_OP = 'UPDATE' AND (NEW.tenant_id <> OLD.tenant_id OR NEW.proposal_id <> OLD.proposal_id) THEN
    RAISE EXCEPTION 'Cannot move proposal_lines across proposals or tenants'
      USING ERRCODE = '23514',
            CONSTRAINT = 'proposal_lines_parent_not_draft',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  SELECT p.status
    INTO v_status
    FROM public.proposals p
   WHERE p.tenant_id = v_tenant_id
     AND p.id = v_proposal_id
     FOR SHARE;

  IF NOT FOUND OR v_status <> 'draft' THEN
    RAISE EXCEPTION 'proposal_lines can only be mutated while proposal % is in draft (got %)',
      v_proposal_id, coalesce(v_status, '<missing>')
      USING ERRCODE = '23514',
            CONSTRAINT = 'proposal_lines_parent_not_draft',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;

-- 3.3 credit_adjustments -> proposals.credited_minor counter trigger (owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.sync_proposal_credited_minor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_status text;
  v_superseded_minor bigint := 0;
  v_delta bigint;
BEGIN
  SELECT p.status
    INTO v_status
    FROM public.proposals p
   WHERE p.tenant_id = NEW.tenant_id
     AND p.id = NEW.proposal_id
     FOR NO KEY UPDATE;

  IF NOT FOUND OR v_status NOT IN ('draft', 'sent') THEN
    RAISE EXCEPTION 'Credits are permitted only on draft or sent proposals (proposal % status = %)',
      NEW.proposal_id, coalesce(v_status, '<missing>')
      USING ERRCODE = '23514',
            CONSTRAINT = 'credit_adjustments_proposal_status',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  IF NEW.supersedes_id IS NOT NULL THEN
    SELECT ca.amount_minor
      INTO v_superseded_minor
      FROM public.credit_adjustments ca
     WHERE ca.tenant_id = NEW.tenant_id
       AND ca.proposal_id = NEW.proposal_id
       AND ca.id = NEW.supersedes_id;
  END IF;

  v_delta := NEW.amount_minor - v_superseded_minor;

  UPDATE public.proposals
     SET credited_minor = credited_minor + v_delta
   WHERE tenant_id = NEW.tenant_id
     AND id = NEW.proposal_id;

  RETURN NULL;
END;
$$;

-- 3.4 export_batches seal-once trigger & export_batch_items unsealed-batch guard
CREATE OR REPLACE FUNCTION app.guard_export_batch_seal_once()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF OLD.sealed_at IS NOT NULL THEN
    RAISE EXCEPTION 'Export batch % is already sealed and immutable', OLD.id
      USING ERRCODE = '23514',
            CONSTRAINT = 'export_batches_already_sealed',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;
  IF NEW.tenant_id <> OLD.tenant_id
     OR NEW.id <> OLD.id
     OR NEW.batch_code <> OLD.batch_code
     OR NEW.created_by <> OLD.created_by
     OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'Immutable columns on export_batches cannot be updated'
      USING ERRCODE = '23514',
            CONSTRAINT = 'export_batches_already_sealed',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.guard_export_batch_item_unsealed()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_sealed_at timestamptz;
BEGIN
  SELECT b.sealed_at
    INTO v_sealed_at
    FROM public.export_batches b
   WHERE b.tenant_id = NEW.tenant_id
     AND b.id = NEW.export_batch_id
     FOR SHARE;

  IF NOT FOUND OR v_sealed_at IS NOT NULL THEN
    RAISE EXCEPTION 'Cannot append items to sealed or missing export batch %', NEW.export_batch_id
      USING ERRCODE = '23514',
            CONSTRAINT = 'export_batch_items_batch_sealed',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  RETURN NEW;
END;
$$;

-- Attach triggers
CREATE TRIGGER proposals_state_machine
  BEFORE INSERT OR UPDATE ON public.proposals
  FOR EACH ROW
  EXECUTE FUNCTION app.enforce_proposal_state_machine();

CREATE TRIGGER proposal_lines_draft_parent_guard
  BEFORE INSERT OR UPDATE OR DELETE ON public.proposal_lines
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_proposal_line_parent_draft();

CREATE TRIGGER export_batches_seal_once
  BEFORE UPDATE ON public.export_batches
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_export_batch_seal_once();

CREATE TRIGGER credit_adjustments_sync_credited_minor
  AFTER INSERT ON public.credit_adjustments
  FOR EACH ROW
  EXECUTE FUNCTION app.sync_proposal_credited_minor();

CREATE TRIGGER credit_adjustments_forbid_mutation
  BEFORE UPDATE OR DELETE ON public.credit_adjustments
  FOR EACH ROW
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER credit_adjustments_forbid_truncate
  BEFORE TRUNCATE ON public.credit_adjustments
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER export_batch_items_unsealed_batch_guard
  BEFORE INSERT ON public.export_batch_items
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_export_batch_item_unsealed();

CREATE TRIGGER export_batch_items_forbid_mutation
  BEFORE UPDATE OR DELETE ON public.export_batch_items
  FOR EACH ROW
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER export_batch_items_forbid_truncate
  BEFORE TRUNCATE ON public.export_batch_items
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_mutation();

-- ---------------------------------------------------------------------------
-- 4. Share Token Entry Definer (R2 — zero attacker-supplied tenant prefix)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app.enter_share_token(p_token text)
RETURNS TABLE (now_utc text, tenant_id uuid, resource_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_token_hash text;
  v_match_count integer;
  v_prop record;
BEGIN
  IF app.web_scope_pinned() OR app.system_scope_pinned() OR app.web_scope_proven() OR app.scope_kind() = 'system' THEN
    RAISE EXCEPTION 'SCOPE_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';
  END IF;

  IF p_token IS NULL OR pg_catalog.btrim(p_token) = '' THEN
    RAISE EXCEPTION 'Proposal share link not found' USING ERRCODE = 'P0002';
  END IF;

  v_token_hash := app.sha256_hex(p_token);

  SELECT pg_catalog.count(*)::int
    INTO v_match_count
    FROM public.proposals p
   WHERE p.share_token_hash = v_token_hash;

  IF v_match_count <> 1 THEN
    RAISE EXCEPTION 'Proposal share link not found' USING ERRCODE = 'P0002';
  END IF;

  SELECT p.tenant_id, p.id
    INTO v_prop
    FROM public.proposals p
   WHERE p.share_token_hash = v_token_hash;

  PERFORM pg_catalog.pg_advisory_xact_lock_shared(1885823794, pg_catalog.pg_backend_pid());
  PERFORM pg_catalog.set_config('app.scope_kind', 'share', true);
  PERFORM pg_catalog.set_config('app.tenant_id', v_prop.tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.share_resource_id', v_prop.id::text, true);
  PERFORM pg_catalog.set_config('app.user_id', '', true);
  PERFORM pg_catalog.set_config('app.actor_role', '', true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.system_actor', '', true);
  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);
  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);
  -- Mint the per-transaction web-scope proof over the GUC values set above.
  PERFORM pg_catalog.set_config('app.web_scope_proof', app._web_scope_mac(), true);

  RETURN QUERY
  SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), v_prop.tenant_id, v_prop.id;
END;
$$;

-- ---------------------------------------------------------------------------
-- 5. Complete Permissive + AS RESTRICTIVE RLS Matrix
-- ---------------------------------------------------------------------------
ALTER TABLE public.proposals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.proposals FORCE ROW LEVEL SECURITY;

ALTER TABLE public.proposal_lines ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.proposal_lines FORCE ROW LEVEL SECURITY;

ALTER TABLE public.export_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.export_batches FORCE ROW LEVEL SECURITY;

ALTER TABLE public.credit_adjustments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.credit_adjustments FORCE ROW LEVEL SECURITY;

ALTER TABLE public.export_batch_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.export_batch_items FORCE ROW LEVEL SECURITY;

-- ---- 5.1 proposals ----
CREATE POLICY proposals_web_tenant_select ON public.proposals
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY proposals_web_tenant_insert ON public.proposals
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  );

CREATE POLICY proposals_web_tenant_update ON public.proposals
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  )
  WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY proposals_web_share_select ON public.proposals
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'share'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND id = (SELECT app.share_resource_id())
  );

CREATE POLICY proposals_worker_system_select ON public.proposals
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY proposals_invariant_select ON public.proposals
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY proposals_invariant_update ON public.proposals
  AS PERMISSIVE FOR UPDATE TO invariant_owner
  USING (true)
  WITH CHECK (true);

CREATE POLICY proposals_purge_select ON public.proposals
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY proposals_purge_delete ON public.proposals
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY proposals_web_scope_ceiling ON public.proposals
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'share'  THEN tenant_id = (SELECT app.current_tenant_id())
                         AND id = (SELECT app.share_resource_id())
      ELSE false
    END
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      ELSE false
    END
  );

CREATE POLICY proposals_worker_scope_ceiling ON public.proposals
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

-- ---- 5.2 proposal_lines ----
CREATE POLICY proposal_lines_web_tenant_select ON public.proposal_lines
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY proposal_lines_web_tenant_insert ON public.proposal_lines
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  );

CREATE POLICY proposal_lines_web_tenant_update ON public.proposal_lines
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  )
  WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY proposal_lines_web_tenant_delete ON public.proposal_lines
  AS PERMISSIVE FOR DELETE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  );

CREATE POLICY proposal_lines_web_share_select ON public.proposal_lines
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'share'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND proposal_id = (SELECT app.share_resource_id())
  );

CREATE POLICY proposal_lines_worker_system_select ON public.proposal_lines
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY proposal_lines_purge_select ON public.proposal_lines
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY proposal_lines_purge_delete ON public.proposal_lines
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY proposal_lines_web_scope_ceiling ON public.proposal_lines
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'share'  THEN tenant_id = (SELECT app.current_tenant_id())
                         AND proposal_id = (SELECT app.share_resource_id())
      ELSE false
    END
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      ELSE false
    END
  );

CREATE POLICY proposal_lines_worker_scope_ceiling ON public.proposal_lines
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

-- ---- 5.3 export_batches ----
CREATE POLICY export_batches_web_tenant_select ON public.export_batches
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batches_web_tenant_insert ON public.export_batches
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  );

CREATE POLICY export_batches_web_tenant_update ON public.export_batches
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  )
  WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batches_worker_system_select ON public.export_batches
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY export_batches_invariant_select ON public.export_batches
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY export_batches_invariant_lock ON public.export_batches
  AS PERMISSIVE FOR UPDATE TO invariant_owner
  USING (true)
  WITH CHECK (false);

CREATE POLICY export_batches_purge_select ON public.export_batches
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batches_purge_delete ON public.export_batches
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batches_web_scope_ceiling ON public.export_batches
  AS RESTRICTIVE FOR ALL TO app_web
  USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
  WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batches_worker_scope_ceiling ON public.export_batches
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

-- ---- 5.4 credit_adjustments ----
CREATE POLICY credit_adjustments_web_tenant_select ON public.credit_adjustments
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY credit_adjustments_web_tenant_insert ON public.credit_adjustments
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  );

CREATE POLICY credit_adjustments_worker_system_select ON public.credit_adjustments
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY credit_adjustments_invariant_select ON public.credit_adjustments
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY credit_adjustments_purge_select ON public.credit_adjustments
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY credit_adjustments_purge_delete ON public.credit_adjustments
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY credit_adjustments_web_scope_ceiling ON public.credit_adjustments
  AS RESTRICTIVE FOR ALL TO app_web
  USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
  WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY credit_adjustments_worker_scope_ceiling ON public.credit_adjustments
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

-- ---- 5.5 export_batch_items ----
CREATE POLICY export_batch_items_web_tenant_select ON public.export_batch_items
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batch_items_web_tenant_insert ON public.export_batch_items
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  );

CREATE POLICY export_batch_items_worker_system_select ON public.export_batch_items
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY export_batch_items_purge_select ON public.export_batch_items
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batch_items_purge_delete ON public.export_batch_items
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batch_items_web_scope_ceiling ON public.export_batch_items
  AS RESTRICTIVE FOR ALL TO app_web
  USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
  WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY export_batch_items_worker_scope_ceiling ON public.export_batch_items
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

-- ---------------------------------------------------------------------------
-- 6. Transfer SECURITY DEFINER Ownership & Strict EXECUTE Grants
-- ---------------------------------------------------------------------------
RESET ROLE;

ALTER FUNCTION app.guard_proposal_line_parent_draft() OWNER TO invariant_owner;
ALTER FUNCTION app.sync_proposal_credited_minor() OWNER TO invariant_owner;
ALTER FUNCTION app.guard_export_batch_item_unsealed() OWNER TO invariant_owner;
ALTER FUNCTION app.enter_share_token(text) OWNER TO invariant_owner;

REVOKE ALL ON FUNCTION app.enforce_proposal_state_machine() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_proposal_line_parent_draft() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.sync_proposal_credited_minor() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_export_batch_seal_once() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_export_batch_item_unsealed() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.enter_share_token(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION app.enter_share_token(text) TO app_web;
