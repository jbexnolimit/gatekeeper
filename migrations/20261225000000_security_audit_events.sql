CREATE TABLE security_audit_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_type VARCHAR(100) NOT NULL,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    target_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    target_role_id UUID REFERENCES roles(id) ON DELETE SET NULL,
    request_id UUID,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE INDEX idx_security_audit_events_occurred_at
    ON security_audit_events (occurred_at DESC);

CREATE INDEX idx_security_audit_events_event_type_occurred_at
    ON security_audit_events (event_type, occurred_at DESC);

CREATE INDEX idx_security_audit_events_actor_occurred_at
    ON security_audit_events (actor_user_id, occurred_at DESC)
    WHERE actor_user_id IS NOT NULL;
