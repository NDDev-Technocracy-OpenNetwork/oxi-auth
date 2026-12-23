-- Signing keys: public halves and state only, the private halves never reach the database.
SET LOCAL lock_timeout = '2s';

CREATE TABLE signing_keys (
    kid TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    public_x_b64 TEXT NOT NULL,
    state TEXT NOT NULL,
    set_generation BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    promoted_at TIMESTAMPTZ,
    retired_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

-- Two servers that promote different keys at the same moment must not both succeed.
CREATE UNIQUE INDEX signing_keys_one_active
    ON signing_keys (domain) WHERE state = 'active';
