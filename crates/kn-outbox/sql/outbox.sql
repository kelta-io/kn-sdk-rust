-- The transactional outbox (spec p1/05 → Outbox contract): two queues on shared partitions.
-- `outbox` holds tenant events (a tenant table), `platform_outbox` platform events (a platform
-- table); each has a `_dead` table for the rows the relay could not publish. kn-core's outbox
-- migration is this file, written out once; `kn_outbox::testing::check_queue_tables` checks a
-- migrated database against it. Rows are inserted and deleted, never updated.
--
-- Deliberate exceptions to the schema conventions (spec p1/05 Q29; kn_outbox::testing::
-- catalog_exceptions): the queue tables are keyed by (partition, seq), the dead tables by seq and
-- outbox_partition by partition. The key is the only index: an insert and a delete touch one
-- B-tree, and seq gives commit order within a partition. Every message still has a uuid id.
--
-- A tenant row stores the org node its event is about (kn-dev spec p9/06 R37: the envelope's
-- orgNodeId, the tenant's root for a message without an envelope); the relay publishes it as
-- X-Org-Node-Id. It is not a reference: an event may outlive its node (R39), so there is no
-- foreign key, and the queue tables keep no tree policy (an outbox row is not work, R1). The
-- column is last because each service's migration adds it to tables that already exist.
--
-- No grant here: the app role gets DML through kn_platform's default privileges, so a TenantTx
-- inserts its own tenant's rows (tenant_isolation WITH CHECK) and only a PlatformTx sees the
-- platform tables. Nothing grants a pinned login any privilege on these tables: a row names its
-- own subject, so only Kelta code may write one.

CREATE TABLE outbox (
    partition smallint NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    id uuid NOT NULL,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    kind text NOT NULL,
    headers jsonb NOT NULL,
    payload bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    org_node_id uuid NOT NULL,
    PRIMARY KEY (partition, seq)
) WITH (autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 5000,
        autovacuum_vacuum_cost_delay = 0);
ALTER TABLE outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON outbox FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                     NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));

CREATE TABLE outbox_dead (
    partition smallint NOT NULL,
    seq bigint PRIMARY KEY,
    id uuid NOT NULL,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    kind text NOT NULL,
    headers jsonb NOT NULL,
    payload bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    dead_at timestamptz NOT NULL DEFAULT now(),
    reason text NOT NULL,
    org_node_id uuid NOT NULL
);
ALTER TABLE outbox_dead ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY outbox_dead FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON outbox_dead FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),
                                     NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));

CREATE TABLE platform_outbox (
    partition smallint NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    id uuid NOT NULL,
    kind text NOT NULL,
    headers jsonb NOT NULL,
    payload bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (partition, seq)
) WITH (autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 5000,
        autovacuum_vacuum_cost_delay = 0);
ALTER TABLE platform_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY platform_outbox FORCE ROW LEVEL SECURITY;

CREATE TABLE platform_outbox_dead (
    partition smallint NOT NULL,
    seq bigint PRIMARY KEY,
    id uuid NOT NULL,
    kind text NOT NULL,
    headers jsonb NOT NULL,
    payload bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    dead_at timestamptz NOT NULL DEFAULT now(),
    reason text NOT NULL
);
ALTER TABLE platform_outbox_dead ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY platform_outbox_dead FORCE ROW LEVEL SECURITY;

-- One row per partition, shared by both queues. The row count is the partition count every
-- process reads at startup (Q3); the rows must be exactly 0 to P - 1. Changing it is a migration
-- that runs only with both queues empty and every writer stopped.
CREATE TABLE outbox_partition (
    partition smallint PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE outbox_partition ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY outbox_partition FORCE ROW LEVEL SECURITY;
INSERT INTO outbox_partition (partition) SELECT generate_series(0, 15);
