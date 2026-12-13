-- The crash suite's ground truth: one row per committed write, in the write's transaction, so a
-- killed writer's aborted transactions leave neither a ledger row nor an outbox row.
CREATE TABLE crash_ledger (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE crash_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY crash_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON crash_ledger FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                     NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));
