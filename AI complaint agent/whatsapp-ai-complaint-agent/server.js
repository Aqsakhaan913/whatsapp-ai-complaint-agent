// Complaint CRM – web server with sign-in.
// - Shows the login page, checks the email and password, and keeps the user signed in with a secure cookie.
// - Serves the dashboard (web/index.html) only to signed-in users.
// - Forwards dashboard requests to the n8n "CRM API" webhook, so the webhook address and its key
//   stay on the server and never reach the browser.
// No external packages: needs Node.js 18 or newer.
//
// Settings (Railway → service → Variables):
//   SESSION_SECRET      required  long random text (at least 32 characters), signs the login cookie
//   N8N_CRM_API_URL     required  e.g. https://<n8n-domain>/webhook/crm-api
//   ADMIN_EMAIL         required  administrator's sign-in email
//   ADMIN_PASSWORD      required  administrator's password (or a hash from: npm run hash-password)
//   ADMIN_NAME          optional  shown in the dashboard (default "Administrator")
//   USERS_JSON          optional  more users: [{"email":"","password":"","name":"","role":"agent"}]
//                                 roles: admin (everything), agent (can update complaints), viewer (read only)
//   N8N_API_KEY         optional  sent to n8n in the header below, if the webhook uses Header Auth
//   N8N_API_KEY_HEADER  optional  header name (default x-crm-key)
//   SESSION_HOURS       optional  sign-in length without "Keep me signed in" (default 8)
//   PORT                set by Railway

"use strict";
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ENV = process.env;
const PORT = Number(ENV.PORT) || 8080;
const SESSION_SECRET = ENV.SESSION_SECRET || "";
const API_URL = ENV.N8N_CRM_API_URL || "";
const API_KEY = ENV.N8N_API_KEY || "";
const API_KEY_HEADER = (ENV.N8N_API_KEY_HEADER || "x-crm-key").toLowerCase();
const SESSION_HOURS = Math.min(Math.max(Number(ENV.SESSION_HOURS) || 8, 1), 72);
const REMEMBER_DAYS = 30;
const COOKIE = "nf_session";
const MAX_FAILS = 5;
const LOCK_MINUTES = 15;

/* ---------- start-up checks ---------- */
const problems = [];
if (SESSION_SECRET.length < 32) problems.push("SESSION_SECRET is missing or shorter than 32 characters.");
if (!/^https?:\/\//.test(API_URL)) problems.push("N8N_CRM_API_URL is missing or not a web address.");
const USERS = loadUsers();
if (!USERS.size) problems.push("No users set. Add ADMIN_EMAIL and ADMIN_PASSWORD.");
if (problems.length) {
  console.error("Complaint CRM cannot start:\n - " + problems.join("\n - "));
  process.exit(1);
}

function loadUsers() {
  const map = new Map();
  const add = (u) => {
    const email = String(u.email || "").trim().toLowerCase();
    const password = String(u.password || "");
    if (!email || !password) return;
    const role = ["admin", "agent", "viewer"].includes(u.role) ? u.role : "agent";
    if (!password.startsWith("scrypt$") && password.length < 10) console.warn("Warning: the password for " + email + " is shorter than 10 characters.");
    map.set(email, { email, name: String(u.name || email.split("@")[0]).slice(0, 60), role, password });
  };
  if (ENV.ADMIN_EMAIL) add({ email: ENV.ADMIN_EMAIL, password: ENV.ADMIN_PASSWORD, name: ENV.ADMIN_NAME || "Administrator", role: "admin" });
  if (ENV.USERS_JSON) {
    try { const list = JSON.parse(ENV.USERS_JSON); (Array.isArray(list) ? list : []).forEach(add); }
    catch (e) { console.error("USERS_JSON is not valid JSON; extra users were not loaded."); }
  }
  return map;
}

/* ---------- passwords ---------- */
function hmac(s) { return crypto.createHmac("sha256", SESSION_SECRET).update(String(s)).digest(); }
function verifyPassword(input, stored) {
  if (stored.startsWith("scrypt$")) {
    const [, n, salt, hash] = stored.split("$");
    try {
      const want = Buffer.from(hash, "base64");
      const got = crypto.scryptSync(String(input), Buffer.from(salt, "base64"), want.length, { N: Number(n) || 16384 });
      return crypto.timingSafeEqual(got, want);
    } catch (e) { return false; }
  }
  return crypto.timingSafeEqual(hmac("pw:" + input), hmac("pw:" + stored));
}
// Changing a user's password signs that user out everywhere.
function pwStamp(u) { return hmac("stamp:" + u.email + ":" + u.password).toString("base64url").slice(0, 12); }

/* ---------- sessions (signed cookie) ---------- */
function makeToken(u, remember) {
  const exp = Date.now() + (remember ? REMEMBER_DAYS * 864e5 : SESSION_HOURS * 36e5);
  const body = Buffer.from(JSON.stringify({ e: u.email, s: pwStamp(u), x: exp })).toString("base64url");
  return { token: body + "." + hmac("sess:" + body).toString("base64url"), exp, remember };
}
function readSession(req) {
  const raw = parseCookies(req)[COOKIE];
  if (!raw || raw.indexOf(".") < 0) return null;
  const [body, sig] = raw.split(".");
  const want = hmac("sess:" + body);
  let got; try { got = Buffer.from(sig, "base64url"); } catch (e) { return null; }
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  let p; try { p = JSON.parse(Buffer.from(body, "base64url").toString()); } catch (e) { return null; }
  if (!p || !p.x || p.x < Date.now()) return null;
  const u = USERS.get(p.e);
  if (!u || p.s !== pwStamp(u)) return null;
  return u;
}
function parseCookies(req) {
  const out = {};
  String(req.headers.cookie || "").split(";").forEach((c) => {
    const i = c.indexOf("=");
    if (i > 0) out[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim());
  });
  return out;
}
function isHttps(req) { return String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https"; }
function sessionCookie(req, value, maxAgeSec) {
  return COOKIE + "=" + value + "; Path=/; HttpOnly; SameSite=Lax" + (isHttps(req) ? "; Secure" : "") +
    (maxAgeSec === 0 ? "; Max-Age=0" : maxAgeSec ? "; Max-Age=" + maxAgeSec : "");
}

/* ---------- failed sign-in limits ---------- */
const fails = new Map(); // key -> { n, until, first }
function clientIp(req) { return String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim(); }
function lockedFor(keys) {
  const now = Date.now();
  let wait = 0;
  for (const k of keys) { const f = fails.get(k); if (f && f.until > now) wait = Math.max(wait, f.until - now); }
  return wait;
}
function noteFail(keys) {
  const now = Date.now();
  for (const k of keys) {
    let f = fails.get(k);
    if (!f || now - f.first > LOCK_MINUTES * 6e4) f = { n: 0, until: 0, first: now };
    f.n += 1;
    if (f.n >= MAX_FAILS) { f.until = now + LOCK_MINUTES * 6e4; f.n = 0; f.first = now; }
    fails.set(k, f);
  }
}
setInterval(() => { const now = Date.now(); for (const [k, f] of fails) if (f.until < now && now - f.first > LOCK_MINUTES * 6e4) fails.delete(k); }, 6e4).unref();

/* ---------- helpers ---------- */
const ROOT = __dirname;
const LOGIN_HTML = fs.readFileSync(path.join(ROOT, "server", "login.html"), "utf8");
// The dashboard page itself (web/index.html) is not part of this public repo.
const PLACEHOLDER = "<!doctype html><meta charset=utf-8><title>Dashboard</title><body style=\"font-family:Arial;padding:40px\"><h1>Signed in</h1><p>Put your dashboard in web/index.html.</p><form method=post action=/logout><button>Log out</button></form>";
function readDashboard() { try { return fs.readFileSync(path.join(ROOT, "web", "index.html"), "utf8"); } catch (e) { return PLACEHOLDER; } }
let DASHBOARD = readDashboard();

function baseHeaders(req, extra) {
  const h = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store"
  };
  if (isHttps(req)) h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
  return Object.assign(h, extra || {});
}
function send(req, res, status, body, type, extra) {
  res.writeHead(status, baseHeaders(req, Object.assign({ "Content-Type": type || "text/plain; charset=utf-8" }, extra || {})));
  res.end(body);
}
function json(req, res, status, obj, extra) { send(req, res, status, JSON.stringify(obj), "application/json; charset=utf-8", extra); }
function redirect(req, res, to, extra) { res.writeHead(303, baseHeaders(req, Object.assign({ Location: to }, extra || {}))); res.end(); }
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", (c) => { size += c.length; if (size > limit) { reject(Object.assign(new Error("too large"), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}
function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true; // older browsers / same-origin form posts without Origin
  try { return new URL(o).host === req.headers.host; } catch (e) { return false; }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const scriptSafe = (obj) => JSON.stringify(obj).replace(/</g, "\\u003c");

/* ---------- pages ---------- */
function loginPage(req, res) {
  const nonce = crypto.randomBytes(16).toString("base64");
  const html = LOGIN_HTML.split("__NONCE__").join(nonce);
  send(req, res, 200, html, "text/html; charset=utf-8", {
    "Content-Security-Policy": "default-src 'self'; script-src 'nonce-" + nonce + "'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
  });
}

async function handleLogin(req, res) {
  const wantsJson = String(req.headers.accept || "").includes("application/json");
  const fail = (status, msg, extra) => wantsJson ? json(req, res, status, Object.assign({ ok: false, error: msg }, extra || {})) : redirect(req, res, "/login?error=1");
  if (!sameOrigin(req)) return fail(403, "This sign-in request was blocked.");
  let raw; try { raw = await readBody(req, 8 * 1024); } catch (e) { return fail(413, "Request too large."); }
  let f = {};
  const ct = String(req.headers["content-type"] || "");
  try { f = ct.includes("application/json") ? JSON.parse(raw || "{}") : Object.fromEntries(new URLSearchParams(raw)); } catch (e) { f = {}; }
  const email = String(f.email || "").trim().toLowerCase().slice(0, 200);
  const password = String(f.password || "").slice(0, 500);
  const remember = f.remember === true || f.remember === "on" || f.remember === "1";
  if (!email || !password) return fail(400, "Enter your email and password.");

  const keys = ["ip:" + clientIp(req), "email:" + email];
  const wait = lockedFor(keys);
  if (wait) return fail(429, "Too many unsuccessful attempts. Try again in " + Math.ceil(wait / 6e4) + " minute(s).", { retryAfter: Math.ceil(wait / 1000) });

  const u = USERS.get(email);
  const ok = u ? verifyPassword(password, u.password) : (verifyPassword(password, "scrypt$16384$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), false);
  if (!ok) {
    noteFail(keys);
    await sleep(400 + Math.random() * 300);
    console.log("[auth] failed sign-in for " + email + " from " + clientIp(req));
    return fail(401, "The email or password is incorrect.");
  }
  keys.forEach((k) => fails.delete(k));
  const t = makeToken(u, remember);
  console.log("[auth] " + u.email + " signed in (" + u.role + ")");
  const cookie = sessionCookie(req, t.token, remember ? REMEMBER_DAYS * 86400 : null);
  if (wantsJson) return json(req, res, 200, { ok: true, redirect: "/" }, { "Set-Cookie": cookie });
  redirect(req, res, "/", { "Set-Cookie": cookie });
}

async function handleApi(req, res, u) {
  if (!sameOrigin(req)) return json(req, res, 403, { ok: false, error: "Request blocked." });
  let raw; try { raw = await readBody(req, 256 * 1024); } catch (e) { return json(req, res, 413, { ok: false, error: "Request too large." }); }
  let body; try { body = JSON.parse(raw || "{}"); } catch (e) { return json(req, res, 400, { ok: false, error: "Invalid request." }); }
  if (!body || typeof body !== "object" || Array.isArray(body) || typeof body.action !== "string") return json(req, res, 400, { ok: false, error: "Invalid request." });
  if (body.action !== "get_all" && u.role === "viewer") return json(req, res, 403, { ok: false, error: "Your account can view complaints but not change them." });
  if (body.action !== "get_all") body.actor = u.name; // activity log shows who made the change
  const headers = { "Content-Type": "application/json", Accept: "application/json" };
  if (API_KEY) headers[API_KEY_HEADER] = API_KEY;
  try {
    const r = await fetch(API_URL, { method: "POST", headers, body: JSON.stringify(body), signal: AbortSignal.timeout(30000) });
    const text = await r.text();
    if (r.status === 401 || r.status === 403) {
      console.error("[api] n8n refused the request (" + r.status + "). Check N8N_API_KEY.");
      return json(req, res, 502, { ok: false, error: "The automation server refused the request. Ask your administrator to check the API key." });
    }
    send(req, res, r.status, text || "{}", "application/json; charset=utf-8");
  } catch (e) {
    console.error("[api] could not reach n8n: " + (e && e.message));
    json(req, res, 502, { ok: false, error: "The automation server could not be reached. Try again in a moment." });
  }
}

/* ---------- router ---------- */
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://x");
    const p = url.pathname;
    const m = req.method;

    if (p === "/healthz") return send(req, res, 200, "ok");
    if (p === "/favicon.ico") { res.writeHead(204, baseHeaders(req)); return res.end(); }

    if (p === "/login") {
      if (m === "POST") return handleLogin(req, res);
      if (m === "GET") return readSession(req) ? redirect(req, res, "/") : loginPage(req, res);
    }
    if (p === "/logout" && m === "POST") {
      if (!sameOrigin(req)) return json(req, res, 403, { ok: false });
      return redirect(req, res, "/login?signedout=1", { "Set-Cookie": sessionCookie(req, "", 0) });
    }

    const u = readSession(req);
    if (p === "/api/crm" && m === "POST") return u ? handleApi(req, res, u) : json(req, res, 401, { ok: false, error: "Your session has expired. Please sign in again." });
    if (p === "/api/me" && m === "GET") return u ? json(req, res, 200, { ok: true, email: u.email, name: u.name, role: u.role }) : json(req, res, 401, { ok: false });

    if (!u) {
      if (p === "/" || p === "/index.html" || p === "/config.js") return redirect(req, res, "/login");
      return send(req, res, 404, "Not found");
    }
    if (p === "/" || p === "/index.html") return send(req, res, 200, DASHBOARD, "text/html; charset=utf-8");
    if (p === "/config.js") {
      return send(req, res, 200, "window.CRM_CONFIG = " + scriptSafe({ apiUrl: "/api/crm", auth: true, user: { email: u.email, name: u.name, role: u.role } }) + ";\n", "application/javascript; charset=utf-8");
    }
    send(req, res, 404, "Not found");
  } catch (e) {
    console.error("[server] " + (e && e.stack || e));
    if (!res.headersSent) send(req, res, 500, "Something went wrong.");
  }
});

server.listen(PORT, () => console.log("Complaint CRM is running on port " + PORT + " with " + USERS.size + " user(s)."));
