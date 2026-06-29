-- User roles for authorization. 'user' is the default; 'admin' may manage the
-- runtime allow-lists (allowed emails / redirect URLs). The admin set is
-- bootstrapped from the ADMIN_EMAILS env on each login (see the auth service),
-- so it is config-as-code and cannot be locked out by an empty table.
ALTER TABLE users
    ADD COLUMN role TEXT NOT NULL DEFAULT 'user'
    CHECK (role IN ('user', 'admin'));
