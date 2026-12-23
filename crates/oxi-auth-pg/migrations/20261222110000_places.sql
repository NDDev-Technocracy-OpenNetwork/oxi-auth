-- Organizations and the places inside them.
SET LOCAL lock_timeout = '2s';

-- One row per organization: the root every other row points at.
CREATE TABLE tenant_access (
    tenant_id UUID PRIMARY KEY,
    version BIGINT NOT NULL DEFAULT 1,
    allow_self_signup BOOLEAN NOT NULL DEFAULT FALSE,
    -- Somebody of the organization confirms every new password after a recovery.
    recovery_needs_confirmation BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Ids come from the project. The database builds `path` itself: root first, the place last.
CREATE TABLE place (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    parent_id UUID,
    parent_path UUID[] NOT NULL,
    path UUID[] NOT NULL GENERATED ALWAYS AS (parent_path || id) STORED,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT place_of_tenant UNIQUE (tenant_id, id),
    CONSTRAINT place_path UNIQUE (tenant_id, id, path),
    CONSTRAINT place_status CHECK (status IN ('active', 'suspended')),
    CONSTRAINT place_root CHECK (
        CASE WHEN parent_id IS NULL THEN id = tenant_id AND parent_path = '{}'
             ELSE id <> tenant_id AND parent_path[1] = tenant_id END
    ),
    -- A longer path would not fit into an index row.
    CONSTRAINT place_depth CHECK (cardinality(parent_path) < 32),
    CONSTRAINT place_no_circle CHECK (NOT id = ANY (parent_path)),
    -- Moving a branch is one UPDATE of its top: the paths below follow by themselves.
    CONSTRAINT place_parent FOREIGN KEY (tenant_id, parent_id, parent_path)
        REFERENCES place (tenant_id, id, path) ON UPDATE CASCADE
);
CREATE INDEX place_children ON place (tenant_id, parent_id, parent_path);
