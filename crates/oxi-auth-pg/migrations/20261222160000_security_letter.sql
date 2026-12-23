-- Letters that warn a person about a change of their account. They wait here from the transaction of
-- the change until a mail server takes them, and then the row goes away.
SET LOCAL lock_timeout = '2s';

CREATE TABLE security_letter (
    id UUID PRIMARY KEY,
    person_id UUID NOT NULL REFERENCES person (id),
    -- As it was at the moment of the change: whoever takes over an account replaces the address.
    address TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT,
    at TIMESTAMPTZ NOT NULL,
    -- When a scheduled removal will take effect, for `*_leaving` warnings.
    until TIMESTAMPTZ,
    site TEXT,
    device TEXT,
    tenant_id UUID,
    place_id UUID,
    next_try_at TIMESTAMPTZ NOT NULL,
    failures BIGINT NOT NULL DEFAULT 0,
    FOREIGN KEY (tenant_id, place_id) REFERENCES place (tenant_id, id)
);
CREATE INDEX letter_due ON security_letter (next_try_at);
CREATE INDEX letter_age ON security_letter (at);
CREATE INDEX letter_person ON security_letter (person_id);
CREATE INDEX letter_place ON security_letter (tenant_id, place_id) WHERE place_id IS NOT NULL;
