-- ============================================================================
-- Migration: schema cleanup.
-- Run once in the Supabase SQL editor, after 2026-10-10_drop_legacy_recovery_columns.sql.
-- Safe to re-run. Runs in one transaction: if any step fails, nothing changes.
--
-- 1. Emails are unique regardless of case, and stored lowercase.
-- 2. Drop refresh_tokens: never written. Refresh tokens are stored hashed in
--    user_devices.refresh_token.
-- 3. Drop sync_queue and conflicts: never read or written (sync and conflict
--    handling happen on the device).
-- 4. Drop user_devices.last_country: never read or written.
-- 5. Indexes: add one for the audit log query, drop one nothing uses.
-- ============================================================================

BEGIN;

-- 1. Case-insensitive unique emails ------------------------------------------

-- Stop if two accounts differ only by case; those need merging or deleting by hand first.
DO $$
DECLARE
    dupes TEXT;
BEGIN
    SELECT string_agg(e, ', ') INTO dupes
    FROM (SELECT lower(email) AS e FROM public.users GROUP BY lower(email) HAVING count(*) > 1) d;
    IF dupes IS NOT NULL THEN
        RAISE EXCEPTION 'Accounts that differ only by email case: %. Resolve them, then re-run.', dupes;
    END IF;
END $$;

UPDATE public.users SET email = lower(email) WHERE email <> lower(email);

-- Replace the case-sensitive UNIQUE (email) constraint, whatever it is named
DO $$
DECLARE
    con TEXT;
BEGIN
    FOR con IN
        SELECT c.conname
        FROM pg_constraint c
        WHERE c.conrelid = 'public.users'::regclass
          AND c.contype = 'u'
          AND c.conkey = ARRAY[(SELECT attnum FROM pg_attribute
                                WHERE attrelid = 'public.users'::regclass AND attname = 'email')]
    LOOP
        EXECUTE format('ALTER TABLE public.users DROP CONSTRAINT %I', con);
    END LOOP;
END $$;

-- The old non-unique lower(email) index is replaced by this unique one
DROP INDEX IF EXISTS public.idx_users_email;
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower ON public.users (lower(email));

-- Lowercase is enforced from now on, so exact-match lookups by email stay correct
ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_email_lowercase;
ALTER TABLE public.users ADD CONSTRAINT users_email_lowercase CHECK (email = lower(email));

-- 2 and 3. Unused tables ------------------------------------------------------

DROP TABLE IF EXISTS public.refresh_tokens;
DROP TABLE IF EXISTS public.sync_queue;
DROP TABLE IF EXISTS public.conflicts;

-- 4. Unused column ------------------------------------------------------------

ALTER TABLE public.user_devices DROP COLUMN IF EXISTS last_country;

-- 5. Indexes ------------------------------------------------------------------

-- Audit log: login_attempts filtered by user_id, newest first
CREATE INDEX IF NOT EXISTS idx_login_attempts_user
    ON public.login_attempts (user_id, attempt_time DESC);

-- Nothing filters vault_records by record_type
DROP INDEX IF EXISTS public.idx_vault_records_record_type;

COMMIT;

-- ----------------------------------------------------------------------------
-- Check afterwards:
--
--   -- no rows: no unused tables left
--   SELECT tablename FROM pg_tables
--   WHERE schemaname = 'public' AND tablename IN ('refresh_tokens', 'sync_queue', 'conflicts');
--
--   -- one row: uq_users_email_lower
--   SELECT indexname FROM pg_indexes
--   WHERE schemaname = 'public' AND tablename = 'users' AND indexname = 'uq_users_email_lower';
-- ----------------------------------------------------------------------------
