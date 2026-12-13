-- The part of kn-core's 0001 the outbox tables reference, for kn-sdk-rust's own test databases
-- only (kn_outbox::testing::TestOutbox): the app role's default privileges, `tenant`,
-- `tenant_db_role` and `kn_pinned_tenant()`. kn-core's tests run its real migrations instead.
DO $$
BEGIN
    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I',
        session_user);
    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform GRANT USAGE, SELECT ON SEQUENCES TO %I',
        session_user);
END
$$;

CREATE TABLE tenant (
    id uuid PRIMARY KEY,
    slug text NOT NULL UNIQUE,
    data_schema text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL
);
ALTER TABLE tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY tenant FORCE ROW LEVEL SECURITY;

CREATE TABLE tenant_db_role (
    id uuid PRIMARY KEY,
    role_name text NOT NULL UNIQUE,
    pinned_tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE tenant_db_role ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY tenant_db_role FORCE ROW LEVEL SECURITY;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON tenant_db_role FROM %I', session_user);
END
$$;

CREATE FUNCTION kn_pinned_tenant() RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public
AS $$
    SELECT pinned_tenant_id FROM public.tenant_db_role WHERE role_name = session_user
$$;
REVOKE ALL ON FUNCTION kn_pinned_tenant() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kn_pinned_tenant() TO PUBLIC;

CREATE POLICY tenant_isolation ON tenant FOR ALL
    USING (id = (SELECT COALESCE(kn_pinned_tenant(),
                         NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (id = (SELECT COALESCE(kn_pinned_tenant(),
                              NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));
