-- Invitations to a place of an organization.
SET LOCAL lock_timeout = '2s';

CREATE TABLE invitation (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    place_id UUID NOT NULL,
    -- As the author typed it, with the language of the letter. Both are erased as soon as nobody
    -- can answer the letter any more.
    email TEXT,
    locale TEXT,
    -- Given at `place_id` when the invitation is accepted.
    role_id UUID NOT NULL,
    requires_second_factor BOOLEAN NOT NULL DEFAULT FALSE,
    token_hash TEXT NOT NULL,
    invited_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    -- The organization took it back.
    revoked_at TIMESTAMPTZ,
    accepted_at TIMESTAMPTZ,
    accepted_by UUID REFERENCES person (id),
    -- The person came in without the role: the author could no longer give it. A code.
    role_refused TEXT,
    CONSTRAINT invitation_token UNIQUE (token_hash),
    CONSTRAINT invitation_place FOREIGN KEY (tenant_id, place_id) REFERENCES place (tenant_id, id),
    CONSTRAINT invitation_author FOREIGN KEY (tenant_id, invited_by)
        REFERENCES membership (tenant_id, id),
    CONSTRAINT invitation_role FOREIGN KEY (tenant_id, role_id) REFERENCES role (tenant_id, id),
    CONSTRAINT invitation_accepted CHECK ((accepted_at IS NULL) = (accepted_by IS NULL)),
    CONSTRAINT invitation_refused CHECK (role_refused IS NULL OR accepted_at IS NOT NULL),
    CONSTRAINT invitation_closed_once CHECK (accepted_at IS NULL OR revoked_at IS NULL),
    CONSTRAINT invitation_forgotten CHECK (
        (accepted_at IS NULL AND revoked_at IS NULL) OR (email IS NULL AND locale IS NULL)
    )
);
CREATE INDEX invitation_of_tenant ON invitation (tenant_id, place_id);
CREATE INDEX invitation_of_author ON invitation (tenant_id, invited_by);
CREATE INDEX invitation_to_forget ON invitation (expires_at) WHERE email IS NOT NULL;
-- An open invitation wears its role: whoever edits the role asks who that is.
CREATE INDEX invitation_with_role ON invitation (tenant_id, role_id) WHERE email IS NOT NULL;
-- Erasure clears open invitations addressed to any email of the leaving person.
CREATE INDEX invitation_open_email
    ON invitation (lower(btrim(email)))
    WHERE email IS NOT NULL AND accepted_at IS NULL;
