-- Runtime-managed allow-lists, editable by admins via /admin (previously only
-- the ALLOWED_EMAILS / ALLOWED_REDIRECT_URLS env vars). The env vars remain as a
-- floor: the effective allow-list is the union of env and these tables, so a
-- misedit here cannot lock out the env-configured entries.
CREATE TABLE allowed_emails (
    id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email      VARCHAR(255) NOT NULL UNIQUE,
    created_by VARCHAR(255) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE allowed_redirect_urls (
    id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    url        TEXT NOT NULL UNIQUE,
    created_by VARCHAR(255) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
