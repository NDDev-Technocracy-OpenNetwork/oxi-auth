-- Passwords, and accounts at external identity providers.
SET LOCAL lock_timeout = '2s';

CREATE TABLE password_credential (
    person_id UUID PRIMARY KEY REFERENCES person (id),
    hash TEXT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1,
    must_change BOOLEAN NOT NULL DEFAULT FALSE,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE external_identity (
    id UUID PRIMARY KEY,
    person_id UUID NOT NULL REFERENCES person (id),
    provider_kind TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    -- `former`: the account of a merged record. It stays taken and does not sign in.
    use TEXT NOT NULL DEFAULT 'sign_in',
    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- When this account will be unlinked automatically if a newer entrance could not unlink it at once.
    leaves_at TIMESTAMPTZ,
    CONSTRAINT external_identity_use CHECK (use IN ('sign_in', 'former')),
    CONSTRAINT external_identity_leaving CHECK (leaves_at IS NULL OR use = 'sign_in'),
    -- One person in the whole schema, whatever organization they come to.
    CONSTRAINT external_identity_once UNIQUE (issuer, subject)
);
CREATE INDEX external_identity_of_person ON external_identity (person_id);
CREATE INDEX external_identity_leaving ON external_identity (leaves_at) WHERE leaves_at IS NOT NULL;
