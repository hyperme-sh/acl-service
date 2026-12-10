-- Enforce P-384 principal encoding on every new or updated keyring row.
-- Historical rows are left inert and remain inaccessible through ES384 admission.
ALTER TABLE acl_service.sociacl_keyring_state
    DROP CONSTRAINT ck_sociacl_keyring_principal,
    ALTER COLUMN principal TYPE varchar(129),
    ADD CONSTRAINT ck_sociacl_keyring_principal
        CHECK (principal ~ '^[A-Za-z0-9_-]{64}[.][A-Za-z0-9_-]{64}$') NOT VALID;
