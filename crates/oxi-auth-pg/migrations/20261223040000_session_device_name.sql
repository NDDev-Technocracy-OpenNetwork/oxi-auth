-- What the person recognises the device by in the list of their sessions.
-- New nullable column: NULL stays valid for v0.2.1 writers, so bounding non-null values is safe.
-- oxi-auth:expand-contract session.session_device_name_length
SET LOCAL lock_timeout = '2s';

ALTER TABLE session
    ADD COLUMN device_name TEXT;

ALTER TABLE session
    ADD CONSTRAINT session_device_name_length
    CHECK (device_name IS NULL OR (char_length(device_name) BETWEEN 1 AND 64)) NOT VALID;
