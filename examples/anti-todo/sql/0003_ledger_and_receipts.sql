-- Iteration 0b — Migration 0003: Double-Entry Ledger, Command Receipts & Search Owner Helper
-- Tables/indexes/policies are created under `SET ROLE migrator`; definer functions
-- are transferred strictly to their dedicated NOLOGIN owners.

SET ROLE migrator;

-- ---------------------------------------------------------------------------
-- 1. Tables (Module B — Ledger & Idempotent Command Receipts)
-- ---------------------------------------------------------------------------

-- 1.1 ledger_accounts (scope=tenant, lifecycle=softArchivable)
CREATE TABLE public.ledger_accounts (
  tenant_id uuid NOT NULL
    CONSTRAINT ledger_accounts_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  code text NOT NULL
    CONSTRAINT ledger_accounts_code_nonempty CHECK (pg_catalog.btrim(code) <> ''),
  name text NOT NULL
    CONSTRAINT ledger_accounts_name_nonempty CHECK (pg_catalog.btrim(name) <> ''),
  type text NOT NULL
    CONSTRAINT ledger_accounts_type_check CHECK (type IN ('asset', 'liability', 'equity', 'revenue', 'expense')),
  currency text NOT NULL
    CONSTRAINT ledger_accounts_currency_fk REFERENCES public.currencies (code) ON DELETE RESTRICT,
  archived_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT ledger_accounts_tenant_id_currency_unique UNIQUE (tenant_id, id, currency)
);
CREATE UNIQUE INDEX ledger_accounts_active_code_unique
  ON public.ledger_accounts (tenant_id, code)
  WHERE archived_at IS NULL;
CREATE INDEX idx_ledger_accounts_tenant_active
  ON public.ledger_accounts (tenant_id, code)
  WHERE archived_at IS NULL;
COMMENT ON TABLE public.ledger_accounts IS
  'pgcanon:scope=tenant lifecycle=softArchivable archivedAtColumn=archived_at';

-- 1.2 ledger_transactions (scope=tenant, lifecycle=appendOnly)
CREATE TABLE public.ledger_transactions (
  tenant_id uuid NOT NULL
    CONSTRAINT ledger_transactions_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  description text NOT NULL
    CONSTRAINT ledger_transactions_description_nonempty CHECK (pg_catalog.btrim(description) <> ''),
  external_ref text
    CONSTRAINT ledger_transactions_external_ref_nonempty CHECK (external_ref IS NULL OR pg_catalog.btrim(external_ref) <> ''),
  description_tsv tsvector GENERATED ALWAYS AS (
    pg_catalog.to_tsvector('simple', description || ' ' || coalesce(external_ref, ''))
  ) STORED,
  entry_count integer NOT NULL
    CONSTRAINT ledger_transactions_entry_count_min CHECK (entry_count >= 2),
  reverses_tx_id uuid,
  recorded_by_user_id uuid
    CONSTRAINT ledger_transactions_user_fk REFERENCES public.users (id) ON DELETE RESTRICT,
  recorded_by_actor text
    CONSTRAINT ledger_transactions_actor_nonempty CHECK (recorded_by_actor IS NULL OR pg_catalog.btrim(recorded_by_actor) <> ''),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT ledger_transactions_actor_xor CHECK (num_nonnulls(recorded_by_user_id, recorded_by_actor) = 1),
  CONSTRAINT ledger_transactions_reverses_fk FOREIGN KEY (tenant_id, reverses_tx_id)
    REFERENCES public.ledger_transactions (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ledger_transactions_tenant_external_ref_unique UNIQUE (tenant_id, external_ref),
  CONSTRAINT ledger_transactions_tenant_reverses_unique UNIQUE (tenant_id, reverses_tx_id)
);
CREATE INDEX idx_ledger_transactions_tenant_created_id
  ON public.ledger_transactions (tenant_id, created_at DESC, id DESC);
CREATE INDEX idx_ledger_transactions_description_gin
  ON public.ledger_transactions USING gin (description_tsv);
COMMENT ON TABLE public.ledger_transactions IS 'pgcanon:scope=tenant lifecycle=appendOnly';

-- 1.3 ledger_entries (scope=tenant, lifecycle=appendOnly)
CREATE TABLE public.ledger_entries (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  transaction_id uuid NOT NULL,
  account_id uuid NOT NULL,
  amount_minor bigint NOT NULL
    CONSTRAINT ledger_entries_nonzero CHECK (amount_minor <> 0),
  currency text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT ledger_entries_tx_fk FOREIGN KEY (tenant_id, transaction_id)
    REFERENCES public.ledger_transactions (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT ledger_entries_account_currency_fk FOREIGN KEY (tenant_id, account_id, currency)
    REFERENCES public.ledger_accounts (tenant_id, id, currency) ON DELETE RESTRICT
);
CREATE INDEX idx_ledger_entries_tenant_tx
  ON public.ledger_entries (tenant_id, transaction_id, id);
CREATE INDEX idx_ledger_entries_tenant_account_created
  ON public.ledger_entries (tenant_id, account_id, created_at DESC, id DESC);
COMMENT ON TABLE public.ledger_entries IS 'pgcanon:scope=tenant lifecycle=appendOnly';

-- 1.4 command_receipts (scope=tenant [polymorphic scope_kind], lifecycle=appendOnlyWithRetention 30d)
CREATE TABLE public.command_receipts (
  tenant_id uuid NOT NULL
    CONSTRAINT command_receipts_tenant_fk REFERENCES public.tenants (id) ON DELETE RESTRICT,
  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
  scope_kind text NOT NULL
    CONSTRAINT command_receipts_scope_kind_check CHECK (scope_kind IN ('tenant', 'system')),
  principal_key text
    CONSTRAINT command_receipts_principal_nonempty CHECK (principal_key IS NULL OR pg_catalog.btrim(principal_key) <> ''),
  transition_name text NOT NULL
    CONSTRAINT command_receipts_transition_nonempty CHECK (pg_catalog.btrim(transition_name) <> ''),
  idempotency_key text NOT NULL
    CONSTRAINT command_receipts_key_nonempty CHECK (pg_catalog.btrim(idempotency_key) <> ''),
  command_fingerprint text NOT NULL
    CONSTRAINT command_receipts_fingerprint_hex CHECK (command_fingerprint ~ '^[0-9a-f]{64}$'),
  fingerprint_version integer NOT NULL DEFAULT 1
    CONSTRAINT command_receipts_fp_version_pos CHECK (fingerprint_version >= 1),
  outcome_schema_version integer NOT NULL DEFAULT 1
    CONSTRAINT command_receipts_schema_version_pos CHECK (outcome_schema_version >= 1),
  outcome_json jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT command_receipts_idempotency_unique UNIQUE NULLS NOT DISTINCT (
    tenant_id,
    scope_kind,
    principal_key,
    transition_name,
    idempotency_key
  )
);
CREATE INDEX idx_command_receipts_created_at ON public.command_receipts (created_at, id);
COMMENT ON TABLE public.command_receipts IS
  'pgcanon:scope=tenant lifecycle=appendOnlyWithRetention minAgeDays=30';

-- ---------------------------------------------------------------------------
-- 2. Role Grant Matrix
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
  public.ledger_accounts,
  public.ledger_transactions,
  public.ledger_entries,
  public.command_receipts
FROM PUBLIC;

-- ledger_accounts: app_web updates non-key/non-currency fields only;
-- app_worker & invariant_owner hold lock-only UPDATE (id) paired with WITH CHECK (false) so FOR SHARE works
GRANT SELECT, INSERT, UPDATE (code, name, archived_at) ON TABLE public.ledger_accounts TO app_web;
GRANT SELECT, UPDATE (id) ON TABLE public.ledger_accounts TO app_worker, invariant_owner;
GRANT SELECT, DELETE ON TABLE public.ledger_accounts TO purge_owner;

-- ledger_transactions: append-only for app_web & app_worker; invariant_owner holds lock-only UPDATE (id) for FOR SHARE;
-- minimal search columns for search_owner
GRANT SELECT, INSERT ON TABLE public.ledger_transactions TO app_web, app_worker;
GRANT SELECT, UPDATE (id) ON TABLE public.ledger_transactions TO invariant_owner;
GRANT SELECT (tenant_id, id, description_tsv, created_at) ON TABLE public.ledger_transactions TO search_owner;
GRANT SELECT, DELETE ON TABLE public.ledger_transactions TO purge_owner;

-- ledger_entries: append-only for app_web & app_worker
GRANT SELECT, INSERT ON TABLE public.ledger_entries TO app_web, app_worker;
GRANT SELECT ON TABLE public.ledger_entries TO invariant_owner;
GRANT SELECT, DELETE ON TABLE public.ledger_entries TO purge_owner;

-- command_receipts: append-only with 30d retention
GRANT SELECT, INSERT ON TABLE public.command_receipts TO app_web, app_worker;
GRANT SELECT, DELETE ON TABLE public.command_receipts TO retention_owner, purge_owner;

-- ---------------------------------------------------------------------------
-- 3. DB-Authoritative Ledger & Receipt Triggers
-- ---------------------------------------------------------------------------

-- 3.1 Archived-parent child trigger (BEFORE INSERT on ledger_entries, owned by invariant_owner)
CREATE OR REPLACE FUNCTION app.guard_ledger_entry_active_account()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  PERFORM 1
     FROM public.ledger_accounts a
    WHERE a.tenant_id = NEW.tenant_id
      AND a.id = NEW.account_id
      AND a.archived_at IS NULL
      FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Cannot post ledger entry to archived or missing account %', NEW.account_id
      USING ERRCODE = '23514',
            CONSTRAINT = 'ledger_entries_archived_account',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  RETURN NEW;
END;
$$;

-- 3.2 Statement-level zero-sum + min-legs + sealed-header trigger (REFERENCING NEW TABLE)
CREATE OR REPLACE FUNCTION app.verify_ledger_entries_batch()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_bad_tx record;
BEGIN
  -- 1. Every transaction receiving legs in this statement must have >= 2 legs in the batch.
  SELECT n.tenant_id, n.transaction_id, pg_catalog.count(*)::int AS leg_count
    INTO v_bad_tx
    FROM inserted_legs n
   GROUP BY n.tenant_id, n.transaction_id
  HAVING pg_catalog.count(*) < 2
   LIMIT 1;

  IF FOUND THEN
    RAISE EXCEPTION 'Ledger transaction % inserted % leg(s); minimum is 2',
      v_bad_tx.transaction_id, v_bad_tx.leg_count
      USING ERRCODE = '23514',
            CONSTRAINT = 'ledger_entries_min_legs',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  -- 2. Sum of amount_minor per (tenant_id, transaction_id, currency) in this statement must equal 0.
  SELECT n.tenant_id, n.transaction_id, n.currency, pg_catalog.sum(n.amount_minor) AS net_minor
    INTO v_bad_tx
    FROM inserted_legs n
   GROUP BY n.tenant_id, n.transaction_id, n.currency
  HAVING pg_catalog.sum(n.amount_minor) <> 0
   LIMIT 1;

  IF FOUND THEN
    RAISE EXCEPTION 'Ledger transaction % currency % is unbalanced (net = %)',
      v_bad_tx.transaction_id, v_bad_tx.currency, v_bad_tx.net_minor
      USING ERRCODE = '23514',
            CONSTRAINT = 'ledger_entries_zero_sum',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  -- 3. Lock header FOR SHARE and assert total persisted legs == declared entry_count
  --    (immediately blocks post-hoc appends to already-posted transactions!).
  FOR v_bad_tx IN
    SELECT DISTINCT n.tenant_id, n.transaction_id
      FROM inserted_legs n
     ORDER BY n.tenant_id, n.transaction_id
  LOOP
    DECLARE
      v_declared integer;
      v_total integer;
    BEGIN
      SELECT lt.entry_count
        INTO v_declared
        FROM public.ledger_transactions lt
       WHERE lt.tenant_id = v_bad_tx.tenant_id
         AND lt.id = v_bad_tx.transaction_id
         FOR SHARE;

      SELECT pg_catalog.count(*)::int
        INTO v_total
        FROM public.ledger_entries e
       WHERE e.tenant_id = v_bad_tx.tenant_id
         AND e.transaction_id = v_bad_tx.transaction_id;

      -- IS DISTINCT FROM: a missing header (NULL v_declared) must fail closed.
      IF v_total IS DISTINCT FROM v_declared THEN
        RAISE EXCEPTION 'Ledger transaction % sealed at % entries, got % total',
          v_bad_tx.transaction_id, v_declared, v_total
          USING ERRCODE = '23514',
                CONSTRAINT = 'ledger_entries_tx_sealed',
                SCHEMA = TG_TABLE_SCHEMA,
                TABLE = TG_TABLE_NAME;
      END IF;
    END;
  END LOOP;

  RETURN NULL;
END;
$$;

-- 3.3 Deferred header constraint trigger closing the zero-leg transaction loophole
CREATE OR REPLACE FUNCTION app.verify_ledger_tx_entry_count_deferred()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_actual integer;
BEGIN
  -- Re-check header existence so leaf-to-root purge_owner deletion passes cleanly.
  IF NOT EXISTS (
    SELECT 1
      FROM public.ledger_transactions lt
     WHERE lt.tenant_id = NEW.tenant_id
       AND lt.id = NEW.id
  ) THEN
    RETURN NULL;
  END IF;

  SELECT pg_catalog.count(*)::int
    INTO v_actual
    FROM public.ledger_entries e
   WHERE e.tenant_id = NEW.tenant_id
     AND e.transaction_id = NEW.id;

  IF v_actual <> NEW.entry_count THEN
    RAISE EXCEPTION 'Ledger transaction % expected % entries, found %',
      NEW.id, NEW.entry_count, v_actual
      USING ERRCODE = '23514',
            CONSTRAINT = 'ledger_transactions_entry_count_seal',
            SCHEMA = TG_TABLE_SCHEMA,
            TABLE = TG_TABLE_NAME;
  END IF;

  RETURN NULL;
END;
$$;

-- 3.4 command_receipts anti-backdating & 30d retention triggers
CREATE OR REPLACE FUNCTION app.stamp_command_receipt_created_at()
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

CREATE OR REPLACE FUNCTION app.guard_command_receipts_retention_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF current_user = 'purge_owner' THEN
    RETURN OLD;
  END IF;
  IF current_user = 'retention_owner'
     AND OLD.created_at < pg_catalog.now() - interval '30 days' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'DELETE on command_receipts rejected (role %, created_at %)',
    current_user, OLD.created_at
    USING ERRCODE = '23514',
          CONSTRAINT = 'command_receipts_retention_guard',
          SCHEMA = TG_TABLE_SCHEMA,
          TABLE = TG_TABLE_NAME;
END;
$$;

-- Attach triggers
CREATE TRIGGER ledger_transactions_forbid_mutation
  BEFORE UPDATE OR DELETE ON public.ledger_transactions
  FOR EACH ROW
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER ledger_transactions_forbid_truncate
  BEFORE TRUNCATE ON public.ledger_transactions
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_mutation();

CREATE CONSTRAINT TRIGGER ledger_transactions_entry_count_seal
  AFTER INSERT ON public.ledger_transactions
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION app.verify_ledger_tx_entry_count_deferred();

CREATE TRIGGER ledger_entries_archived_account_guard
  BEFORE INSERT ON public.ledger_entries
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_ledger_entry_active_account();

CREATE TRIGGER ledger_entries_zero_sum_and_seal
  AFTER INSERT ON public.ledger_entries
  REFERENCING NEW TABLE AS inserted_legs
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.verify_ledger_entries_batch();

CREATE TRIGGER ledger_entries_forbid_mutation
  BEFORE UPDATE OR DELETE ON public.ledger_entries
  FOR EACH ROW
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER ledger_entries_forbid_truncate
  BEFORE TRUNCATE ON public.ledger_entries
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER command_receipts_stamp_created_at
  BEFORE INSERT ON public.command_receipts
  FOR EACH ROW
  EXECUTE FUNCTION app.stamp_command_receipt_created_at();

CREATE TRIGGER command_receipts_forbid_update
  BEFORE UPDATE ON public.command_receipts
  FOR EACH ROW
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER command_receipts_forbid_truncate
  BEFORE TRUNCATE ON public.command_receipts
  FOR EACH STATEMENT
  EXECUTE FUNCTION app.forbid_mutation();

CREATE TRIGGER command_receipts_retention_delete
  BEFORE DELETE ON public.command_receipts
  FOR EACH ROW
  EXECUTE FUNCTION app.guard_command_receipts_retention_delete();

-- ---------------------------------------------------------------------------
-- 4. Allowlisted search_owner Helper (R4) & Receipt Retention Definer
-- ---------------------------------------------------------------------------

-- Returns bounded matching transaction IDs ONLY via GIN index; outer query re-applies RLS.
CREATE OR REPLACE FUNCTION app.search_ledger_transaction_ids(
  p_query text,
  p_limit integer DEFAULT 200
)
RETURNS TABLE (id uuid)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_scope text;
  v_tenant_id uuid;
  v_limit integer;
BEGIN
  v_scope := app.scope_kind();
  v_tenant_id := app.current_tenant_id();

  -- Explicit allowlist: an unset (NULL) or unknown scope_kind returns zero rows. Plain
  -- `v_scope = 'system' ... ELSIF v_scope <> 'tenant'` would let NULL skip both branches.
  -- Each allowed scope must also carry its unforgeable entry proof.
  IF v_tenant_id IS NULL OR v_scope IS NULL THEN
    RETURN;
  END IF;
  CASE v_scope
    WHEN 'system' THEN
      IF NOT coalesce(app.system_entry_proven(), false) THEN
        RETURN;
      END IF;
    WHEN 'tenant' THEN
      IF NOT coalesce(app.web_scope_proven(), false) THEN
        RETURN;
      END IF;
    ELSE
      RETURN;
  END CASE;

  IF p_query IS NULL OR pg_catalog.btrim(p_query) = '' THEN
    RETURN;
  END IF;

  v_limit := least(greatest(coalesce(p_limit, 200), 1), 1000);

  RETURN QUERY
  WITH matched AS MATERIALIZED (
    SELECT lt.id, lt.created_at
      FROM public.ledger_transactions lt
     WHERE lt.tenant_id = v_tenant_id
       AND lt.description_tsv @@ pg_catalog.websearch_to_tsquery('simple', p_query)
  )
  SELECT m.id
    FROM matched m
   ORDER BY m.created_at DESC, m.id DESC
   LIMIT v_limit;
END;
$$;

CREATE OR REPLACE FUNCTION app.prune_command_receipts(p_batch_limit integer DEFAULT 1000)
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
      FROM public.command_receipts
     WHERE created_at < pg_catalog.now() - interval '30 days'
     ORDER BY created_at ASC, id ASC
     LIMIT p_batch_limit
  )
  DELETE FROM public.command_receipts r
   USING doomed
   WHERE r.tenant_id = doomed.tenant_id
     AND r.id = doomed.id;

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

-- ---------------------------------------------------------------------------
-- 5. Complete Permissive + AS RESTRICTIVE RLS Matrix
-- ---------------------------------------------------------------------------
ALTER TABLE public.ledger_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ledger_accounts FORCE ROW LEVEL SECURITY;

ALTER TABLE public.ledger_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ledger_transactions FORCE ROW LEVEL SECURITY;

ALTER TABLE public.ledger_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ledger_entries FORCE ROW LEVEL SECURITY;

ALTER TABLE public.command_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.command_receipts FORCE ROW LEVEL SECURITY;

-- ---- 5.1 ledger_accounts ----
CREATE POLICY ledger_accounts_web_tenant_select ON public.ledger_accounts
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_accounts_web_tenant_insert ON public.ledger_accounts
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  );

CREATE POLICY ledger_accounts_web_tenant_update ON public.ledger_accounts
  AS PERMISSIVE FOR UPDATE TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  )
  WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_accounts_worker_system_select ON public.ledger_accounts
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

-- Lock-only policy allowing FOR SHARE without permitting actual UPDATE writes (WITH CHECK false).
CREATE POLICY ledger_accounts_worker_system_lock ON public.ledger_accounts
  AS PERMISSIVE FOR UPDATE TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

CREATE POLICY ledger_accounts_invariant_select ON public.ledger_accounts
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY ledger_accounts_invariant_lock ON public.ledger_accounts
  AS PERMISSIVE FOR UPDATE TO invariant_owner
  USING (true)
  WITH CHECK (false);

CREATE POLICY ledger_accounts_purge_select ON public.ledger_accounts
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_accounts_purge_delete ON public.ledger_accounts
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_accounts_web_scope_ceiling ON public.ledger_accounts
  AS RESTRICTIVE FOR ALL TO app_web
  USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
  WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_accounts_worker_scope_ceiling ON public.ledger_accounts
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (false);

-- ---- 5.2 ledger_transactions ----
CREATE POLICY ledger_transactions_web_tenant_select ON public.ledger_transactions
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_transactions_web_tenant_insert ON public.ledger_transactions
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
    AND recorded_by_user_id = (SELECT app.current_user_id())
    AND recorded_by_actor IS NULL
  );

CREATE POLICY ledger_transactions_worker_system_select ON public.ledger_transactions
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY ledger_transactions_worker_system_insert ON public.ledger_transactions
  AS PERMISSIVE FOR INSERT TO app_worker
  WITH CHECK (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
    AND recorded_by_actor = (SELECT app.system_actor())
    AND recorded_by_user_id IS NULL
  );

CREATE POLICY ledger_transactions_invariant_select ON public.ledger_transactions
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY ledger_transactions_invariant_lock ON public.ledger_transactions
  AS PERMISSIVE FOR UPDATE TO invariant_owner
  USING (true)
  WITH CHECK (false);

CREATE POLICY ledger_transactions_purge_select ON public.ledger_transactions
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_transactions_purge_delete ON public.ledger_transactions
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_transactions_web_scope_ceiling ON public.ledger_transactions
  AS RESTRICTIVE FOR ALL TO app_web
  USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
  WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_transactions_worker_scope_ceiling ON public.ledger_transactions
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

-- ---- 5.3 ledger_entries ----
CREATE POLICY ledger_entries_web_tenant_select ON public.ledger_entries
  AS PERMISSIVE FOR SELECT TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_entries_web_tenant_insert ON public.ledger_entries
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.actor_role()) IN ('owner', 'member')
  );

CREATE POLICY ledger_entries_worker_system_select ON public.ledger_entries
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY ledger_entries_worker_system_insert ON public.ledger_entries
  AS PERMISSIVE FOR INSERT TO app_worker
  WITH CHECK (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

CREATE POLICY ledger_entries_invariant_select ON public.ledger_entries
  AS PERMISSIVE FOR SELECT TO invariant_owner
  USING (true);

CREATE POLICY ledger_entries_purge_select ON public.ledger_entries
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_entries_purge_delete ON public.ledger_entries
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_entries_web_scope_ceiling ON public.ledger_entries
  AS RESTRICTIVE FOR ALL TO app_web
  USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
  WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY ledger_entries_worker_scope_ceiling ON public.ledger_entries
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  )
  WITH CHECK (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
  );

-- ---- 5.4 command_receipts (scope-polymorphic tenant + system policy) ----
CREATE POLICY command_receipts_web_tenant_select ON public.command_receipts
  AS PERMISSIVE FOR SELECT TO app_web
  USING (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND scope_kind = 'tenant'
    AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)
  );

CREATE POLICY command_receipts_web_tenant_insert ON public.command_receipts
  AS PERMISSIVE FOR INSERT TO app_web
  WITH CHECK (
    (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND scope_kind = 'tenant'
    AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)
  );

CREATE POLICY command_receipts_worker_system_select ON public.command_receipts
  AS PERMISSIVE FOR SELECT TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
    AND scope_kind = 'system'
    AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))
  );

CREATE POLICY command_receipts_worker_system_insert ON public.command_receipts
  AS PERMISSIVE FOR INSERT TO app_worker
  WITH CHECK (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
    AND scope_kind = 'system'
    AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))
  );

CREATE POLICY command_receipts_retention_select ON public.command_receipts
  AS PERMISSIVE FOR SELECT TO retention_owner
  USING (created_at < pg_catalog.now() - interval '30 days');

CREATE POLICY command_receipts_retention_delete ON public.command_receipts
  AS PERMISSIVE FOR DELETE TO retention_owner
  USING (created_at < pg_catalog.now() - interval '30 days');

CREATE POLICY command_receipts_purge_select ON public.command_receipts
  AS PERMISSIVE FOR SELECT TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY command_receipts_purge_delete ON public.command_receipts
  AS PERMISSIVE FOR DELETE TO purge_owner
  USING (tenant_id = (SELECT app.current_tenant_id()));

CREATE POLICY command_receipts_web_scope_ceiling ON public.command_receipts
  AS RESTRICTIVE FOR ALL TO app_web
  USING (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND scope_kind = 'tenant'
    AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)
  )
  WITH CHECK (
    (SELECT app.web_scope_proven())
    AND (SELECT app.scope_kind()) = 'tenant'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND scope_kind = 'tenant'
    AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)
  );

CREATE POLICY command_receipts_worker_scope_ceiling ON public.command_receipts
  AS RESTRICTIVE FOR ALL TO app_worker
  USING (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
    AND scope_kind = 'system'
    AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))
  )
  WITH CHECK (
    (SELECT app.scope_kind()) = 'system'
    AND tenant_id = (SELECT app.current_tenant_id())
    AND (SELECT app.system_entry_proven())
    AND scope_kind = 'system'
    AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))
  );

-- ---------------------------------------------------------------------------
-- 6. Transfer SECURITY DEFINER Ownership & Strict EXECUTE Grants
-- ---------------------------------------------------------------------------
RESET ROLE;

ALTER FUNCTION app.guard_ledger_entry_active_account() OWNER TO invariant_owner;
ALTER FUNCTION app.verify_ledger_entries_batch() OWNER TO invariant_owner;
ALTER FUNCTION app.verify_ledger_tx_entry_count_deferred() OWNER TO invariant_owner;
ALTER FUNCTION app.search_ledger_transaction_ids(text, integer) OWNER TO search_owner;
ALTER FUNCTION app.prune_command_receipts(integer) OWNER TO retention_owner;

REVOKE ALL ON FUNCTION app.guard_ledger_entry_active_account() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.verify_ledger_entries_batch() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.verify_ledger_tx_entry_count_deferred() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.stamp_command_receipt_created_at() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.guard_command_receipts_retention_delete() FROM PUBLIC;
REVOKE ALL ON FUNCTION app.search_ledger_transaction_ids(text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.prune_command_receipts(integer) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION app.search_ledger_transaction_ids(text, integer) TO app_web, app_worker;
GRANT EXECUTE ON FUNCTION app.prune_command_receipts(integer) TO app_worker;
GRANT EXECUTE ON FUNCTION app.system_entry_proven() TO search_owner;
