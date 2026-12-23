-- Validate the widened `contact` check constraints in a separate transaction (`SHARE UPDATE
-- EXCLUSIVE` only, never blocking reads or writes on `contact`).
SET LOCAL lock_timeout = '2s';

ALTER TABLE contact VALIDATE CONSTRAINT contact_use;
ALTER TABLE contact VALIDATE CONSTRAINT contact_former;
ALTER TABLE contact VALIDATE CONSTRAINT contact_awaits;
