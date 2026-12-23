-- Bind DPoP sessions to the RFC 7638 JWK thumbprint (jkt) presented at sign-in so refresh
-- cannot downgrade to Bearer or rebind to another key. NULL preserves v0.2.1 compatibility.
-- oxi-auth:expand-contract session.session_dpop_jkt_len
SET LOCAL lock_timeout = '2s';

ALTER TABLE session
    ADD COLUMN dpop_jkt TEXT;

ALTER TABLE session
    ADD CONSTRAINT session_dpop_jkt_len CHECK (dpop_jkt IS NULL OR char_length(dpop_jkt) = 43) NOT VALID;
