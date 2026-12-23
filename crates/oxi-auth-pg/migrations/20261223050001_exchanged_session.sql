-- Sessions opened from tokens of an older system during a move. Each fingerprint opens at most
-- one session, stays until the older token expires, and goes away in background cleanup or when
-- `finish-import` closes the move.
SET LOCAL lock_timeout = '2s';

CREATE TABLE exchanged_session (
    fingerprint TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    person_id UUID NOT NULL REFERENCES person (id),
    -- Nullable with ON DELETE SET NULL so cleaning an expired `session` row before
    -- `old_expires_at` never allows the older token to be exchanged a second time.
    session_id UUID UNIQUE REFERENCES session (id) ON DELETE SET NULL,
    exchanged_at TIMESTAMPTZ NOT NULL,
    old_expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT exchanged_session_fingerprint CHECK (
        length(fingerprint) > 0 AND length(fingerprint) <= 256
    )
);
CREATE INDEX exchanged_session_of_person ON exchanged_session (person_id);
CREATE INDEX exchanged_session_expiry ON exchanged_session (old_expires_at);
