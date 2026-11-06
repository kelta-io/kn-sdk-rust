-- A source's pending-delivery evidence (spec p2/11 → Storage). `audit_pending` is the source's
-- durable handoff authority: a row is deleted only after core answers STORED for its digest.
-- kn-core's and kn-identity's migrations write this file out once, in their own schema; this copy
-- is the tests'. `@` stands for the schema prefix.
CREATE TABLE @audit_pending (
    event_id uuid NOT NULL,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    lane text NOT NULL,
    producer text NOT NULL,
    schema_version text NOT NULL,
    digest bytea NOT NULL,
    payload bytea NOT NULL,
    platform_actor text,
    charged_bytes bigint NOT NULL,
    next_attempt_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id)
);
CREATE INDEX audit_pending_tenant_lane ON @audit_pending (tenant_id, lane);
CREATE INDEX audit_pending_tenant_due ON @audit_pending (tenant_id, next_attempt_at);
ALTER TABLE @audit_pending ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY @audit_pending FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON @audit_pending FOR ALL
    USING (tenant_id = COALESCE((SELECT kn_pinned_tenant()),
                                NULLIF(current_setting('app.current_tenant_id', true), '')::uuid))
    WITH CHECK (tenant_id = COALESCE((SELECT kn_pinned_tenant()),
                                     NULLIF(current_setting('app.current_tenant_id', true), '')::uuid));
