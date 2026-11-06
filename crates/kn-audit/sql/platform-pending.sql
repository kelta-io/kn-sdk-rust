-- kn-core only: pending platform audit events. Forced RLS and no policy: a platform table.
CREATE TABLE platform_audit_pending (
    event_id uuid PRIMARY KEY,
    producer text NOT NULL,
    schema_version text NOT NULL,
    digest bytea NOT NULL,
    payload bytea NOT NULL,
    charged_bytes bigint NOT NULL,
    next_attempt_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE platform_audit_pending ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY platform_audit_pending FORCE ROW LEVEL SECURITY;
