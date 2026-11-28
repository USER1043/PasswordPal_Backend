import { describe, it, expect, vi, beforeEach } from "vitest";
import request from "supertest";
import express from "express";
import cookieParser from "cookie-parser";

vi.mock("../models/userModel.js", () => ({
  getUserByEmail: vi.fn().mockResolvedValue(null), // unknown user -> failed attempt is recorded
  createUser: vi.fn(),
}));

vi.mock("../models/loginAttemptModel.js", () => ({
  recordLoginAttempt: vi.fn().mockResolvedValue({}),
  countRecentFailedAttempts: vi.fn().mockResolvedValue(0),
}));

vi.mock("../models/mfaSettingsModel.js", () => ({ getMfaSettings: vi.fn() }));
vi.mock("../models/deviceModel.js", () => ({}));
vi.mock("../config/db.js", () => ({ supabase: {} }));

import router from "../route/auth.js";
import { configureTrustProxy } from "../utils/clientIp.js";
import { recordLoginAttempt, countRecentFailedAttempts } from "../models/loginAttemptModel.js";

const DEVICE_ID = "3f2b8c1e-9a4d-4e7b-8c6a-1d2e3f4a5b6c";

const makeApp = (env) => {
  const app = express();
  configureTrustProxy(app, env);
  app.use(express.json());
  app.use(cookieParser());
  app.use("/auth", router);
  return app;
};

// Attempt a login and return the IP the server attributed it to
const loginFrom = async (app, forwardedFor, extraHeaders = {}) => {
  const req = request(app).post("/auth/login").set("X-Device-Id", DEVICE_ID);
  if (forwardedFor) req.set("X-Forwarded-For", forwardedFor);
  for (const [name, value] of Object.entries(extraHeaders)) req.set(name, value);
  await req.send({ email: "nobody@example.com", auth_hash: "guess" });
  return recordLoginAttempt.mock.calls.at(-1)[0].ipAddress;
};

const isLoopback = (ip) => ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(ip);

describe("client IP resolution", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe("no proxy (local development, TRUST_PROXY_HOPS unset)", () => {
    it("ignores a client-supplied X-Forwarded-For header", async () => {
      const ip = await loginFrom(makeApp({}), "6.6.6.6");

      expect(isLoopback(ip)).toBe(true);
    });

    it("rate-limits on the connection address, not the header", async () => {
      await loginFrom(makeApp({}), "6.6.6.6");

      expect(isLoopback(countRecentFailedAttempts.mock.calls[0][0])).toBe(true);
    });
  });

  describe("behind one proxy (TRUST_PROXY_HOPS=1)", () => {
    const app = makeApp({ TRUST_PROXY_HOPS: "1" });

    it("uses the address the proxy reported", async () => {
      expect(await loginFrom(app, "203.0.113.7")).toBe("203.0.113.7");
    });

    it("ignores an address the client put in front of the proxy's entry", async () => {
      // Client sent "X-Forwarded-For: 6.6.6.6"; the proxy appended the real address.
      expect(await loginFrom(app, "6.6.6.6, 203.0.113.7")).toBe("203.0.113.7");
    });
  });

  describe("edge header (CLIENT_IP_HEADER=cf-connecting-ip)", () => {
    // Render behind Cloudflare: two proxies inside Render, Cloudflare at the edge
    const app = makeApp({ CLIENT_IP_HEADER: "cf-connecting-ip", TRUST_PROXY_HOPS: "1" });
    const cf = (ip) => ({ "CF-Connecting-IP": ip });

    it("uses the address in the header, whatever the proxy chain says", async () => {
      expect(await loginFrom(app, "6.6.6.6, 198.51.100.4, 10.25.0.9", cf("203.0.113.7"))).toBe("203.0.113.7");
    });

    it("rate-limits on the header address", async () => {
      await loginFrom(app, "10.25.0.9", cf("203.0.113.7"));

      expect(countRecentFailedAttempts.mock.calls[0][0]).toBe("203.0.113.7");
    });

    it("accepts IPv6 addresses", async () => {
      expect(await loginFrom(app, "10.25.0.9", cf("2001:db8::7"))).toBe("2001:db8::7");
    });

    it.each([["not-an-ip"], ["203.0.113.7, 6.6.6.6"], [""]])("falls back to req.ip when the header is %j", async (value) => {
      expect(await loginFrom(app, "10.25.0.9", cf(value))).toBe("10.25.0.9");
    });

    it("falls back to req.ip when the header is missing", async () => {
      expect(await loginFrom(app, "10.25.0.9")).toBe("10.25.0.9");
    });

    it("ignores the header when CLIENT_IP_HEADER is not set", async () => {
      const ip = await loginFrom(makeApp({}), undefined, cf("6.6.6.6"));

      expect(isLoopback(ip)).toBe(true);
    });

    it.each([["x forwarded"], ["cf_connecting_ip"]])("ignores an invalid header name %j", async (name) => {
      const ip = await loginFrom(makeApp({ CLIENT_IP_HEADER: name }), undefined, cf("6.6.6.6"));

      expect(isLoopback(ip)).toBe(true);
    });
  });

  describe("configuration", () => {
    it.each([["0"], ["-1"], ["abc"], [""], [undefined]])("treats TRUST_PROXY_HOPS=%s as no proxy", async (value) => {
      const ip = await loginFrom(makeApp({ TRUST_PROXY_HOPS: value }), "6.6.6.6");

      expect(isLoopback(ip)).toBe(true);
    });
  });
});
