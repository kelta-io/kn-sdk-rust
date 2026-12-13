-- The durable job queue (kn-dev spec p3/01 C1; README design call 1): one table of tenant jobs
-- and one of the jobs the queue gave up on. A service's migration is this file, written out once
-- in its own schema (kn-core's in `public`); `kn_jobs::testing::check_queue_tables` checks a
-- migrated database against it.
--
-- A row is claimed in one labelled PlatformTx (`job-claim`) that sets `lease` and `leased_until`
-- and adds one to `attempts`; it then runs in its tenant's TenantTx. A row whose lease ran out
-- is claimable again. A finished job is deleted; one the queue could not hand to a handler moves
-- to `job_queue_dead`. A row holds ids in `payload`, never a record value or a secret.
--
-- No grant here: the app role gets DML through kn_platform's default privileges, so a TenantTx
-- reads and writes its own tenant's rows (tenant_isolation) and only a PlatformTx sees them all.

CREATE TABLE job_queue (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    kind text NOT NULL,
    payload jsonb NOT NULL,
    run_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL,
    backoff_seconds integer NOT NULL,
    timeout_seconds integer NOT NULL,
    lease uuid,
    leased_until timestamptz,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Kn-dev spec p9/06 R1, R6: the node context the job runs at (never a set of node ids). A job
    -- with no assignment acts for no user and sits at the tenant's root (its id is the tenant's).
    org_node_id uuid NOT NULL,
    org_assignment_id uuid,
    bound_at timestamptz NOT NULL,
    UNIQUE (tenant_id, id),
    CONSTRAINT job_queue_context_check CHECK (org_assignment_id IS NOT NULL OR org_node_id = tenant_id),
    CHECK (attempts >= 0),
    CHECK (max_attempts >= 1),
    CHECK (backoff_seconds >= 0),
    CHECK (timeout_seconds >= 1),
    CHECK ((lease IS NULL) = (leased_until IS NULL))
);
-- The claim's two paths: due rows nobody holds, and leases that ran out.
CREATE INDEX job_queue_due ON job_queue (run_at, id) WHERE lease IS NULL;
CREATE INDEX job_queue_leased ON job_queue (leased_until, tenant_id) WHERE lease IS NOT NULL;
ALTER TABLE job_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY job_queue FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON job_queue FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                     NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));

CREATE TABLE job_queue_dead (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    kind text NOT NULL,
    payload jsonb NOT NULL,
    attempts integer NOT NULL,
    max_attempts integer NOT NULL,
    backoff_seconds integer NOT NULL,
    timeout_seconds integer NOT NULL,
    last_error text,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    dead_at timestamptz NOT NULL DEFAULT now(),
    org_node_id uuid NOT NULL,
    org_assignment_id uuid,
    bound_at timestamptz NOT NULL,
    UNIQUE (tenant_id, id),
    CONSTRAINT job_queue_dead_context_check CHECK (org_assignment_id IS NOT NULL OR org_node_id = tenant_id)
);
ALTER TABLE job_queue_dead ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY job_queue_dead FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON job_queue_dead FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                     NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));
