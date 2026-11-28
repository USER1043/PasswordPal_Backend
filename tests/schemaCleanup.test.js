import { describe, it, expect, vi } from "vitest";
import { readFileSync } from "fs";

vi.mock("../config/db.js", () => ({ supabase: {} }));
const { normalizeEmail } = await import("../models/userModel.js");

// Static checks on the SQL the owner runs by hand (the cloud tests have no database)
const statements = (sql) =>
  sql.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").split(";").map((s) => s.replace(/\s+/g, " ").trim());

const initDb = statements(readFileSync("scripts/init_db.sql", "utf8"));
const migration = statements(readFileSync("scripts/migrations/2026-11-28_schema_cleanup.sql", "utf8"));

const DROPPED_TABLES = ["refresh_tokens", "sync_queue", "conflicts"];

describe("schema cleanup migration", () => {
  it("runs as one transaction", () => {
    expect(migration[0]).toBe("BEGIN");
    expect(migration).toContain("COMMIT");
  });

  it.each(DROPPED_TABLES)("drops the unused %s table", (table) => {
    expect(migration).toContain(`DROP TABLE IF EXISTS public.${table}`);
  });

  it("drops user_devices.last_country", () => {
    expect(migration).toContain("ALTER TABLE public.user_devices DROP COLUMN IF EXISTS last_country");
  });

  it("lowercases emails before making them unique regardless of case", () => {
    const update = migration.findIndex((s) => s.startsWith("UPDATE public.users SET email = lower(email)"));
    const index = migration.indexOf("CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower ON public.users (lower(email))");
    expect(update).toBeGreaterThan(-1);
    expect(index).toBeGreaterThan(update);
  });

  it("adds the audit-log index and drops the unused record_type index", () => {
    expect(migration).toContain("CREATE INDEX IF NOT EXISTS idx_login_attempts_user ON public.login_attempts (user_id, attempt_time DESC)");
    expect(migration).toContain("DROP INDEX IF EXISTS public.idx_vault_records_record_type");
  });
});

describe("init_db.sql matches the cleaned-up schema", () => {
  it.each(DROPPED_TABLES)("no longer creates %s", (table) => {
    expect(initDb.some((s) => s.includes(`public.${table}`))).toBe(false);
  });

  it("has no last_country column or record_type index", () => {
    expect(initDb.some((s) => /\blast_country\b/.test(s))).toBe(false);
    expect(initDb.some((s) => s.includes("idx_vault_records_record_type"))).toBe(false);
  });

  it("makes emails unique regardless of case and requires lowercase", () => {
    expect(initDb).toContain("CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower ON public.users (lower(email))");
    expect(initDb.some((s) => s.includes("CHECK (email = lower(email))"))).toBe(true);
    expect(initDb.some((s) => /email\s+TEXT\s+NOT NULL UNIQUE/i.test(s))).toBe(false);
  });
});

describe("normalizeEmail", () => {
  it("lowercases and trims", () => {
    expect(normalizeEmail("  User@Example.COM ")).toBe("user@example.com");
  });

  it("leaves non-strings alone", () => {
    expect(normalizeEmail(undefined)).toBeUndefined();
  });
});
