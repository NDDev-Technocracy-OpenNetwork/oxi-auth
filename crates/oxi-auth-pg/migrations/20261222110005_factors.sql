-- Second factors. They belong to a person and are the same at every organization.
SET LOCAL lock_timeout = '2s';

CREATE TABLE passkey (
    id UUID PRIMARY KEY,
    person_id UUID NOT NULL REFERENCES person (id),
    rp_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    credential JSONB NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    label TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT passkey_once UNIQUE (rp_id, credential_id)
);
CREATE INDEX passkey_of_person ON passkey (person_id);

CREATE TABLE totp_active (
    person_id UUID PRIMARY KEY REFERENCES person (id),
    credential_version BIGINT NOT NULL,
    algorithm TEXT NOT NULL,
    encrypted_seed JSONB NOT NULL,
    recovery_code_hashes JSONB NOT NULL,
    last_accepted_step BIGINT,
    activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- One started replacement per person; a new one takes the place of the old one.
CREATE TABLE totp_pending (
    person_id UUID PRIMARY KEY REFERENCES person (id),
    enrollment_id UUID NOT NULL UNIQUE,
    next_credential_version BIGINT NOT NULL,
    algorithm TEXT NOT NULL,
    encrypted_seed JSONB NOT NULL,
    recovery_code_hashes JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);
