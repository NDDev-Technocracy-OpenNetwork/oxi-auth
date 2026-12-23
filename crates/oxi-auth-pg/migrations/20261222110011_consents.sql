-- Consents. Everything belongs to the identity mode, see `oxi_auth_core::consent`.
SET LOCAL lock_timeout = '2s';

CREATE TABLE consent_document (
    id UUID PRIMARY KEY,
    -- NULL is a document of the project, common to all organizations.
    tenant_id UUID REFERENCES tenant_access (tenant_id),
    code TEXT NOT NULL,
    UNIQUE NULLS NOT DISTINCT (tenant_id, code)
);

CREATE TABLE consent_version (
    document_id UUID NOT NULL REFERENCES consent_document(id) ON DELETE RESTRICT,
    number BIGINT NOT NULL CHECK (number > 0),
    label TEXT NOT NULL,
    in_force_from TIMESTAMPTZ NOT NULL,
    accept_again BOOLEAN NOT NULL,
    lasts_days BIGINT CHECK (lasts_days > 0),
    PRIMARY KEY (document_id, number),
    UNIQUE (document_id, label)
);

CREATE TABLE consent_text (
    document_id UUID NOT NULL,
    version BIGINT NOT NULL,
    language TEXT NOT NULL,
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32),
    link TEXT NOT NULL,
    PRIMARY KEY (document_id, version, language),
    -- Target of the consents: an accepted text is always a published one.
    UNIQUE (document_id, version, language, digest),
    FOREIGN KEY (document_id, version) REFERENCES consent_version(document_id, number) ON DELETE RESTRICT
);

-- The only place where a person and consents meet. An erasure deletes the row.
CREATE TABLE consent_dossier (
    -- Random and never derived from the person.
    id UUID PRIMARY KEY,
    person_id UUID NOT NULL UNIQUE REFERENCES person (id)
);

CREATE TABLE consent_entry (
    -- No foreign key: the dossier goes away with the person, the consent stays.
    dossier_id UUID NOT NULL,
    number BIGINT NOT NULL CHECK (number > 0),
    request_id UUID NOT NULL,
    document_id UUID NOT NULL REFERENCES consent_document(id) ON DELETE RESTRICT,
    said_at TIMESTAMPTZ NOT NULL,
    linked_at TIMESTAMPTZ,
    method TEXT NOT NULL,
    representative_id UUID CHECK (representative_id <> dossier_id),
    basis TEXT,
    represents_until TIMESTAMPTZ,
    -- All three are empty in a withdrawal.
    version BIGINT,
    language TEXT,
    digest BYTEA,
    lasts_until TIMESTAMPTZ,
    PRIMARY KEY (dossier_id, number),
    UNIQUE (dossier_id, request_id),
    FOREIGN KEY (document_id, version, language, digest)
        REFERENCES consent_text(document_id, version, language, digest) ON DELETE RESTRICT,
    CHECK (num_nulls(version, language, digest) IN (0, 3)),
    CHECK (version IS NOT NULL OR lasts_until IS NULL),
    CHECK (num_nulls(representative_id, basis, represents_until) IN (0, 3))
);

CREATE TABLE consent_pending (
    -- Digest of the secret, never the secret.
    key TEXT NOT NULL,
    request_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    document_id UUID NOT NULL,
    said_at TIMESTAMPTZ NOT NULL,
    method TEXT NOT NULL,
    version BIGINT NOT NULL,
    language TEXT NOT NULL,
    digest BYTEA NOT NULL,
    lasts_until TIMESTAMPTZ,
    PRIMARY KEY (key, request_id),
    FOREIGN KEY (document_id, version, language, digest)
        REFERENCES consent_text(document_id, version, language, digest) ON DELETE RESTRICT
);

CREATE INDEX consent_pending_expires_at ON consent_pending (expires_at);

-- What was accepted is a proof, so it is closed to whoever owns the tables as well.
CREATE FUNCTION oxi_auth_forbid_append_only_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path FROM CURRENT
AS $$
BEGIN
    RAISE EXCEPTION 'append-only table % forbids UPDATE or DELETE', TG_TABLE_NAME;
END;
$$;
REVOKE EXECUTE ON FUNCTION oxi_auth_forbid_append_only_mutation() FROM PUBLIC;

CREATE TRIGGER consent_version_immutable
    BEFORE UPDATE OR DELETE ON consent_version
    FOR EACH ROW EXECUTE FUNCTION oxi_auth_forbid_append_only_mutation();
CREATE TRIGGER consent_text_immutable
    BEFORE UPDATE OR DELETE ON consent_text
    FOR EACH ROW EXECUTE FUNCTION oxi_auth_forbid_append_only_mutation();
CREATE TRIGGER consent_entry_immutable
    BEFORE UPDATE OR DELETE ON consent_entry
    FOR EACH ROW EXECUTE FUNCTION oxi_auth_forbid_append_only_mutation();
