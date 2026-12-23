-- Sessions. A refresh token is not stored: the row and a key of the server together make it.
SET LOCAL lock_timeout = '2s';

CREATE TABLE session (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    place_id UUID NOT NULL,
    membership_id UUID NOT NULL,
    person_id UUID NOT NULL,
    -- Address of the site it was opened on. It works on no other one.
    origin TEXT NOT NULL,
    platform TEXT NOT NULL,
    client_id TEXT NOT NULL,
    -- It lives while both are the ones of the person and of the membership.
    person_epoch BIGINT NOT NULL,
    membership_epoch BIGINT NOT NULL,
    -- What exactly the person proved: pwd, totp, passkey, oauth:apple.
    methods TEXT[] NOT NULL,
    authenticated_at TIMESTAMPTZ NOT NULL,
    second_factor_at TIMESTAMPTZ,
    -- The last fresh confirmation before an important action.
    confirmed_at TIMESTAMPTZ NOT NULL,
    -- Web server of a project that signs in for its pages.
    sender_binding_hash TEXT,
    refresh_salt BYTEA NOT NULL,
    refresh_counter BIGINT NOT NULL DEFAULT 1,
    -- squawk-ignore prefer-bigint-over-smallint
    refresh_retries SMALLINT NOT NULL DEFAULT 0,
    rotated_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    locked_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT,
    CONSTRAINT session_platform CHECK (platform IN ('browser', 'app')),
    CONSTRAINT session_salt CHECK (octet_length(refresh_salt) = 32),
    CONSTRAINT session_revoked CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL)),
    CONSTRAINT session_place FOREIGN KEY (tenant_id, place_id) REFERENCES place (tenant_id, id),
    -- The person of a session is the person of its membership, also after a merge.
    CONSTRAINT session_membership FOREIGN KEY (tenant_id, membership_id, person_id)
        REFERENCES membership (tenant_id, id, person_id) ON UPDATE CASCADE
);
CREATE INDEX session_of_person ON session (person_id);
CREATE INDEX session_of_membership ON session (tenant_id, membership_id, person_id);
CREATE INDEX session_expiry ON session (expires_at);
