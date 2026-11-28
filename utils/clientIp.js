import { isIP } from "node:net";

/**
 * Configure how the app finds the real client IP. Call once on the app.
 *
 * Two settings, in order of preference:
 *
 * 1. CLIENT_IP_HEADER (e.g. "cf-connecting-ip"): a header set by an edge proxy
 *    that every request must pass through, and that overwrites any value a
 *    client sends. Cloudflare's CF-Connecting-IP is one. It does not depend on
 *    how many proxies sit behind the edge. Only set it where that edge really is
 *    in front of the app: anywhere else a client could send the header itself.
 *
 * 2. TRUST_PROXY_HOPS: how many reverse proxies sit in front of the app, so
 *    `req.ip` is the real client address. X-Forwarded-For is a list each proxy
 *    appends to; anything before the entries our own proxies added is supplied
 *    by the client and can be faked. With N trusted hops Express takes the Nth
 *    entry from the right and ignores the rest. With 0 (local development, no
 *    proxy) the header is ignored and the socket address is used.
 *    Too low is safe (logs a proxy's address); too high lets clients fake their IP.
 *
 * If the configured header is missing or not a valid IP, `req.ip` is used.
 */
export function configureTrustProxy(app, env = process.env) {
  const hops = Number.parseInt(env.TRUST_PROXY_HOPS ?? "0", 10);
  app.set("trust proxy", Number.isInteger(hops) && hops > 0 ? hops : false);

  const header = (env.CLIENT_IP_HEADER ?? "").trim().toLowerCase();
  app.set("client ip header", /^[a-z0-9-]+$/.test(header) ? header : null);
}

/** The client IP for rate limiting and the audit log. */
export function getClientIp(req) {
  const header = req.app?.get?.("client ip header");
  if (header) {
    const raw = req.headers[header];
    const value = (Array.isArray(raw) ? raw[0] : raw)?.trim();
    if (value && isIP(value)) return value;
  }
  return req.ip || "0.0.0.0";
}
