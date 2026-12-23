-- People and their contacts. A person belongs to no organization.
SET LOCAL lock_timeout = '2s';

-- A row stays for good: the number of an erased person is never given out again.
CREATE TABLE person (
    id UUID PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'active',
    -- Of the last command about the status, also when it stayed the same: undoing a merge must not
    -- lift a block somebody has put again since.
    status_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    display_name TEXT,
    -- NULL while the name is only what an external provider reported.
    name_confirmed_at TIMESTAMPTZ,
    locale TEXT,
    security_epoch BIGINT NOT NULL DEFAULT 1,
    merged_into UUID REFERENCES person (id),
    -- The first sign-in of all is no news to the person. Later ones from a new device are.
    first_signed_in_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT person_status CHECK (status IN ('active', 'blocked', 'leaving', 'merged', 'erased')),
    CONSTRAINT person_merged CHECK (
        CASE status WHEN 'merged' THEN merged_into IS NOT NULL
                    WHEN 'erased' THEN TRUE
                    ELSE merged_into IS NULL END
        AND merged_into IS DISTINCT FROM id
    ),
    CONSTRAINT person_erased CHECK (
        status <> 'erased' OR (display_name IS NULL AND name_confirmed_at IS NULL AND locale IS NULL)
    )
);
CREATE INDEX person_merged_into ON person (merged_into) WHERE merged_into IS NOT NULL;

-- The value of a row never changes: another address is another row.
CREATE TABLE contact (
    id UUID PRIMARY KEY,
    person_id UUID NOT NULL REFERENCES person (id),
    kind TEXT NOT NULL,
    entered TEXT NOT NULL,
    value_key TEXT NOT NULL,
    verified_at TIMESTAMPTZ,
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    -- `former`: the address of a merged record. It stays taken, and by default only gives a hint.
    use TEXT NOT NULL DEFAULT 'sign_in',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- When this address will be removed automatically if a newer entrance could not remove it at once.
    leaves_at TIMESTAMPTZ,
    CONSTRAINT contact_kind CHECK (kind IN ('email', 'phone')),
    CONSTRAINT contact_use CHECK (use IN ('sign_in', 'former')),
    CONSTRAINT contact_former CHECK (use = 'sign_in' OR verified_at IS NOT NULL),
    CONSTRAINT contact_primary CHECK (NOT is_primary OR (verified_at IS NOT NULL AND use = 'sign_in')),
    CONSTRAINT contact_leaving CHECK (leaves_at IS NULL OR (verified_at IS NOT NULL AND use = 'sign_in'))
);
-- Only a verified contact is taken. Anybody may type somebody else's address.
CREATE UNIQUE INDEX contact_verified ON contact (kind, value_key) WHERE verified_at IS NOT NULL;
-- The same address may stand once more as a former one that came with a merged record.
CREATE UNIQUE INDEX contact_unverified ON contact (person_id, kind, value_key) WHERE verified_at IS NULL;
CREATE INDEX contact_of_person ON contact (person_id);
CREATE UNIQUE INDEX contact_one_primary ON contact (person_id, kind) WHERE is_primary;
CREATE INDEX contact_leaving ON contact (leaves_at) WHERE leaves_at IS NOT NULL;
