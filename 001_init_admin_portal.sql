-- 001_init_admin_portal.sql
-- PostgreSQL schema for authenticated campaign admin portal

BEGIN;

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Keep updated_at current automatically on row updates
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- 1. Admin & Reviewer Accounts
CREATE TABLE IF NOT EXISTS admin_users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           VARCHAR(255) NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            VARCHAR(20) NOT NULL CHECK (role IN ('ADMIN', 'REVIEWER')),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_users_role_active
    ON admin_users (role, is_active);

DROP TRIGGER IF EXISTS trg_admin_users_updated_at ON admin_users;
CREATE TRIGGER trg_admin_users_updated_at
BEFORE UPDATE ON admin_users
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

-- 2. Campaign Settings (Singleton row id = 1)
CREATE TABLE IF NOT EXISTS campaign_settings (
    id                      SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    campaign_title          VARCHAR(160) NOT NULL,
    ends_at                 TIMESTAMPTZ NOT NULL,
    bonus_amount            NUMERIC(12, 2) NOT NULL CHECK (bonus_amount >= 0),
    deposit_amount          NUMERIC(12, 2) NOT NULL CHECK (deposit_amount >= 0),
    verification_required   BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by              UUID REFERENCES admin_users(id) ON DELETE SET NULL,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS trg_campaign_settings_updated_at ON campaign_settings;
CREATE TRIGGER trg_campaign_settings_updated_at
BEFORE UPDATE ON campaign_settings
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

INSERT INTO campaign_settings (
    id,
    campaign_title,
    ends_at,
    bonus_amount,
    deposit_amount,
    verification_required
)
VALUES (
    1,
    'NEW CAMPAIGN MOVEMENT R5,000.00 BONUS - SOUTH AFRICA',
    '2026-12-30 23:59:59+02:00',
    5000.00,
    1200.00,
    TRUE
)
ON CONFLICT (id) DO NOTHING;

-- 3. Applicant Submissions
CREATE TABLE IF NOT EXISTS submissions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    application_code        VARCHAR(16) NOT NULL UNIQUE,
    payment_reference       VARCHAR(32) NOT NULL,
    applicant_name          VARCHAR(160) NOT NULL,
    bank_name               VARCHAR(120) NOT NULL,
    account_type            VARCHAR(40) NOT NULL,
    account_last4           VARCHAR(4) NOT NULL CHECK (account_last4 ~ '^[0-9]{4}$'),
    account_encrypted       BYTEA NOT NULL,
    id_last4                VARCHAR(4) NOT NULL CHECK (id_last4 ~ '^[0-9]{4}$'),
    id_encrypted            BYTEA NOT NULL,
    consent_accepted        BOOLEAN NOT NULL CHECK (consent_accepted = TRUE),
    status                  VARCHAR(20) NOT NULL DEFAULT 'PENDING'
                            CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    reviewer_notes          TEXT,
    reviewed_by             UUID REFERENCES admin_users(id) ON DELETE SET NULL,
    reviewed_at             TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_submissions_status_created_at
    ON submissions (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_submissions_applicant_name_lower
    ON submissions (LOWER(applicant_name));

CREATE INDEX IF NOT EXISTS idx_submissions_reviewed_by
    ON submissions (reviewed_by);

DROP TRIGGER IF EXISTS trg_submissions_updated_at ON submissions;
CREATE TRIGGER trg_submissions_updated_at
BEFORE UPDATE ON submissions
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

-- 4. Immutable Audit Logs
CREATE TABLE IF NOT EXISTS audit_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id        UUID REFERENCES admin_users(id) ON DELETE SET NULL,
    actor_email     VARCHAR(255) NOT NULL,
    actor_role      VARCHAR(20) NOT NULL CHECK (actor_role IN ('ADMIN', 'REVIEWER', 'SYSTEM')),
    action          VARCHAR(64) NOT NULL,
    target_type     VARCHAR(64) NOT NULL,
    target_id       VARCHAR(128) NOT NULL,
    details_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address      INET,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action_created_at
    ON audit_logs (action, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_id
    ON audit_logs (actor_id);

-- Prevent accidental modification or deletion of audit history
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs rows are append-only and cannot be modified or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_audit_log_mutation();

COMMIT;
