-- ============================================================================
-- Migration: remove device blocking.
-- Run once in the Supabase SQL editor, AFTER deploying the code that no longer
-- reads is_blocked (the old code selects it on every authenticated request).
-- Safe to re-run. Runs in one transaction: if any step fails, nothing changes.
--
-- Blocking only refused one installation's device ID; a reinstall got a new ID
-- and could sign in with the master password. Signing out (is_revoked) is kept.
-- device_events rows with action 'block' / 'unblock' and login_attempts rows
-- with failure_reason 'device_blocked' are history and stay valid.
-- ============================================================================

BEGIN;

-- A device still blocked when this runs stays signed out
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = 'user_devices' AND column_name = 'is_blocked') THEN
        EXECUTE 'UPDATE public.user_devices
                 SET is_revoked = TRUE,
                     revoked_at = COALESCE(revoked_at, blocked_at, NOW()),
                     trusted_until = NULL
                 WHERE is_blocked AND NOT is_revoked';
    END IF;
END $$;

-- The session-check covering index includes is_blocked; rebuild it without
DROP INDEX IF EXISTS public.idx_user_devices_session;

ALTER TABLE public.user_devices
    DROP COLUMN IF EXISTS is_blocked,
    DROP COLUMN IF EXISTS blocked_at;

CREATE INDEX IF NOT EXISTS idx_user_devices_session
    ON public.user_devices (id, user_id) INCLUDE (is_revoked);

COMMIT;

-- ----------------------------------------------------------------------------
-- Check afterwards (should return no rows):
--
--   SELECT column_name FROM information_schema.columns
--   WHERE table_schema = 'public' AND table_name = 'user_devices'
--     AND column_name IN ('is_blocked', 'blocked_at');
-- ----------------------------------------------------------------------------
