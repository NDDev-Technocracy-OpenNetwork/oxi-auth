-- Roles, who holds them and where, and what the permissions of earlier releases mean.
SET LOCAL lock_timeout = '2s';

-- Every permission a release of the project has ever had, with its meaning. It never changes: a
-- neighbouring release reads the same roles. The migrator writes here, the server compares.
CREATE TABLE permission_catalog (
    code TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    -- Everything that comes with it, however many steps away.
    implies TEXT[] NOT NULL,
    released_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT permission_scope CHECK (scope IN ('place', 'organization'))
);

-- Catalogs that were here. Going back to an earlier release is told from a forgotten permission
-- by it.
CREATE TABLE permission_release (
    fingerprint TEXT PRIMARY KEY,
    released_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The newest version of every role template a release has had. A new organization gets its roles from
-- here, whichever release creates it.
CREATE TABLE role_template (
    code TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    permissions TEXT[] NOT NULL,
    version BIGINT NOT NULL,
    released_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE role (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    -- Set for a role that came from a template of the project.
    code TEXT,
    name TEXT NOT NULL,
    is_owner BOOLEAN NOT NULL DEFAULT FALSE,
    permissions TEXT[] NOT NULL DEFAULT '{}',
    template_version BIGINT,
    -- Changed by hand: a new version of the template no longer touches it.
    customized_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at TIMESTAMPTZ,
    CONSTRAINT role_of_tenant UNIQUE (tenant_id, id),
    -- What an assignment points at, so that it cannot lie about being an owner.
    CONSTRAINT role_kind UNIQUE (tenant_id, id, is_owner),
    CONSTRAINT role_code UNIQUE (tenant_id, code),
    CONSTRAINT role_name CHECK (length(name) BETWEEN 1 AND 100),
    -- An owner has everything, also what the next release adds. A list would lie.
    CONSTRAINT role_owner_list CHECK (
        NOT is_owner OR (permissions = '{}' AND retired_at IS NULL)
    ),
    CONSTRAINT role_permissions CHECK (
        cardinality(permissions) <= 512 AND array_position(permissions, NULL) IS NULL
    )
);
CREATE UNIQUE INDEX role_one_owner ON role (tenant_id) WHERE is_owner;
CREATE UNIQUE INDEX role_name_once ON role (tenant_id, lower(name)) WHERE retired_at IS NULL;

-- A role given at a place to a member or to a service.
CREATE TABLE role_assignment (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    membership_id UUID,
    service_client_id UUID,
    role_id UUID NOT NULL,
    is_owner BOOLEAN NOT NULL DEFAULT FALSE,
    place_id UUID NOT NULL,
    -- NULL when a command of the server gave it.
    granted_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT assignment_holder CHECK (num_nonnulls(membership_id, service_client_id) = 1),
    -- An owner is a person and owns the whole organization.
    CONSTRAINT assignment_owner CHECK (
        NOT is_owner OR (place_id = tenant_id AND membership_id IS NOT NULL)
    ),
    CONSTRAINT assignment_role FOREIGN KEY (tenant_id, role_id, is_owner)
        REFERENCES role (tenant_id, id, is_owner),
    CONSTRAINT assignment_place FOREIGN KEY (tenant_id, place_id)
        REFERENCES place (tenant_id, id),
    CONSTRAINT assignment_member FOREIGN KEY (tenant_id, membership_id)
        REFERENCES membership (tenant_id, id),
    CONSTRAINT assignment_service FOREIGN KEY (tenant_id, service_client_id)
        REFERENCES service_client (tenant_id, id),
    CONSTRAINT assignment_author FOREIGN KEY (tenant_id, granted_by)
        REFERENCES membership (tenant_id, id)
);
CREATE INDEX assignment_of_member ON role_assignment (tenant_id, membership_id)
    WHERE revoked_at IS NULL;
CREATE INDEX assignment_of_service ON role_assignment (tenant_id, service_client_id)
    WHERE revoked_at IS NULL AND service_client_id IS NOT NULL;
CREATE INDEX assignment_of_role ON role_assignment (tenant_id, role_id, membership_id)
    WHERE revoked_at IS NULL;
CREATE INDEX assignment_at_place ON role_assignment (tenant_id, place_id)
    WHERE revoked_at IS NULL;
CREATE INDEX assignment_of_owner ON role_assignment (tenant_id, membership_id)
    WHERE is_owner AND revoked_at IS NULL;

-- One permission added to a member or denied to them, on top of their roles.
CREATE TABLE personal_permission (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    membership_id UUID NOT NULL,
    permission TEXT NOT NULL,
    effect TEXT NOT NULL,
    place_id UUID NOT NULL,
    -- For those who assign roles at the place. Never copied to the journal.
    reason TEXT,
    granted_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT personal_effect CHECK (effect IN ('add', 'deny')),
    CONSTRAINT personal_reason CHECK (length(reason) <= 300),
    CONSTRAINT personal_member FOREIGN KEY (tenant_id, membership_id)
        REFERENCES membership (tenant_id, id),
    CONSTRAINT personal_place FOREIGN KEY (tenant_id, place_id)
        REFERENCES place (tenant_id, id),
    CONSTRAINT personal_author FOREIGN KEY (tenant_id, granted_by)
        REFERENCES membership (tenant_id, id)
);
CREATE INDEX personal_of_member ON personal_permission (tenant_id, membership_id)
    WHERE revoked_at IS NULL;
-- Erasure clears free-text reasons even on rows that were already revoked.
CREATE INDEX personal_with_reason ON personal_permission (tenant_id, membership_id)
    WHERE reason IS NOT NULL;
CREATE INDEX personal_at_place ON personal_permission (tenant_id, place_id)
    WHERE revoked_at IS NULL;
