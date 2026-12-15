

/* === Accounting roles (global) === */
function isAccountingRole(role) {
  const r = String(role || "").toLowerCase();
  return r === "admin" || r === "accounts_agent" || r === "accounts" || r === "finance_agent";
}
function isAccountsReconciliationRole(role) {
  const r = String(role || "").toLowerCase();
  return r === "admin" || r === "accounts_agent" || r === "accounts";
}
function isIssuesDeskRoleGlobal(role) {
  const r = String(role || "").toLowerCase();
  return r === "admin" || r === "risk_agent" || r === "fraud_agent";
}
function isComplianceRole(role) {
  const r = String(role || "").toLowerCase();
  return r === "admin" || r === "compliance_agent" || r === "compliance_officer";
}
function isInternalStaffRole(role) {
  const r = String(role || "").toLowerCase();
  return isIssuesDeskRoleGlobal(r) || isAccountingRole(r) || isComplianceRole(r);
}
function isPublicRole(role) {
  const r = String(role || "").toLowerCase();
  return r === "buyer" || r === "seller" || r === "service_provider";
}
function isProviderRole(role) {
  const r = String(role || "").toLowerCase();
  return r === "seller" || r === "service_provider";
}
// server.js
// TutoPay backend — non-custodial transaction workflow + catalogue + requests + disputes + partner-rail payment callbacks

const express = require("express");
const cors = require("cors");
const { v4: uuid } = require("uuid");
const path = require("path");
const fs = require("fs");
const multer = require("multer");
const crypto = require("crypto");

// ===== Partner Demo v1 operating mode =====
// APP_STAGE options used by this file: local, partner_demo, pilot, production.
// partner_demo is intentionally polished for PSP/BoZ/investor demonstrations while
// still avoiding any claim that TutoPay itself holds or moves customer funds.
const APP_ENV = String(process.env.APP_ENV || process.env.NODE_ENV || "").toLowerCase();
const APP_STAGE = String(process.env.APP_STAGE || process.env.TUTOPAY_STAGE || "partner_demo").toLowerCase();
const IS_PARTNER_DEMO = ["partner_demo", "partner-demo", "pilot"].includes(APP_STAGE);
const PLATFORM_NOTICE_TEXT = process.env.PLATFORM_NOTICE_TEXT || (
  IS_PARTNER_DEMO
    ? "Controlled partner demo: TutoPay manages workflow, evidence, confirmations, disputes and records. Customer funds must be processed, settled, refunded or reversed by licensed PSP/mobile-money/bank rails."
    : "TutoPay manages transaction workflow and records. Customer funds are processed by licensed payment partners, not held by TutoPay."
);

// Public self-signup remains available for buyer/seller onboarding unless explicitly turned off.
const DEFAULT_PUBLIC_SIGNUP = "true";
const ALLOW_PUBLIC_SIGNUP = String(process.env.ALLOW_PUBLIC_SIGNUP || DEFAULT_PUBLIC_SIGNUP).toLowerCase() !== "false";

// Demo/test flags. Keep demo wording available for internal testing, but do not make it the default public posture.
const DEMO_MODE = String(process.env.DEMO_MODE || "false").toLowerCase() === "true";
const DEMO_BANNER_TEXT = process.env.DEMO_BANNER_TEXT || "Internal test environment: no real funds are moved.";

// Staff/admin seeding: use explicit env values for partner demos instead of hard-coded public credentials.
const SEED_DEMO_USERS = String(process.env.SEED_DEMO_USERS || (APP_STAGE === "local" ? "true" : "false")).toLowerCase() === "true";
const SEED_STAFF_ADMIN = String(process.env.SEED_STAFF_ADMIN || (process.env.DEMO_ADMIN_PHONE && process.env.DEMO_ADMIN_PIN ? "true" : "false")).toLowerCase() === "true";
const DEMO_ADMIN_PHONE = process.env.DEMO_ADMIN_PHONE || (APP_STAGE === "local" ? "0770100100" : "");
const DEMO_ADMIN_PIN = process.env.DEMO_ADMIN_PIN || (APP_STAGE === "local" ? "4567" : "");

const app = express();
const PORT = process.env.PORT || 4000;
const STRICT_DB_MODE = String(process.env.STRICT_DB_MODE || ((APP_ENV === "production") ? "true" : "false")).toLowerCase() === "true";
const DB_INIT_RETRIES = Math.max(1, Number(process.env.DB_INIT_RETRIES || 10));
const DB_INIT_RETRY_DELAY_MS = Math.max(500, Number(process.env.DB_INIT_RETRY_DELAY_MS || 3000));

// Railway terminates HTTPS at its proxy. Trust one hop so request IPs and
// security-sensitive rate limits use the real client rather than the proxy.
app.set("trust proxy", Math.max(1, Number(process.env.TRUST_PROXY_HOPS || 1)));
app.disable("x-powered-by");

// Dependency-free API security baseline. Avoid a global CSP/CORP policy here:
// the frontend is intentionally served from tutopay.online while this API is
// served from api.tutopay.online.
app.use((req, res, next) => {
  res.set("X-Content-Type-Options", "nosniff");
  res.set("X-Frame-Options", "DENY");
  res.set("Referrer-Policy", "no-referrer");
  res.set("Permissions-Policy", "camera=(), microphone=(), payment=()");
  if (APP_ENV === "production") {
    res.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  const sensitiveApi = /^\/api\/(?:auth|admin|finance|issues|staff|privacy|kyc|evidence)(?:\/|$)/.test(req.path || "");
  if (sensitiveApi) res.set("Cache-Control", "private, no-store, max-age=0");
  next();
});


/**
 * Simple in-memory rate limiter (no extra dependencies).
 * NOTE: Suitable for a single-node demo deployment. For multi-node, use a shared store (Redis) or a provider limiter.
 */
function createRateLimiter({ windowMs, max, keyFn, message }) {
  const hits = new Map(); // key -> { count, resetAt }
  const defaultMsg = message || "Too many requests. Please try again shortly.";

  return function rateLimiter(req, res, next) {
    try {
      const now = Date.now();
      const key = (keyFn ? keyFn(req) : req.ip) || req.ip || "unknown";
      const rec = hits.get(key);

      if (!rec || now > rec.resetAt) {
        hits.set(key, { count: 1, resetAt: now + windowMs });
        return next();
      }

      rec.count += 1;
      if (rec.count > max) {
        const retryAfterSec = Math.ceil((rec.resetAt - now) / 1000);
        res.set("Retry-After", String(Math.max(1, retryAfterSec)));
        return res.status(429).json({ error: defaultMsg });
      }

      return next();
    } catch (e) {
      return next(); // fail open
    }
  };
}

// Limiters (tuned for public demo)
const loginLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 10,
  keyFn: (req) => `login:${req.ip}:${String((req.body || {}).phone || "").trim()}`,
  message: "Too many login attempts. Please wait a minute and try again.",
});

const payLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 20,
  keyFn: (req) => `pay:${req.ip}:${String((req.params && req.params.id) || "")}`,
  message: "Too many payment requests. Please wait a moment and try again.",
});

const requeryLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 30,
  keyFn: (req) => `requery:${req.ip}:${String((req.params && req.params.id) || "")}`,
  message: "Too many payment status checks. Please wait a moment and try again.",
});

const payoutLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  max: 10,
  keyFn: (req) => `payout:${req.ip}:${String((req.params && req.params.id) || "")}`,
  message: "Too many payout requests. Please wait a moment and try again.",
});




let dbReady = false;
let dbInitError = null;
// ===== Railway / uptime health endpoints =====
// Railway health checks cannot send custom headers, so these MUST stay public.
// (They do not expose any sensitive data.)
app.get("/", (req, res) => res.status(200).send("ok"));

// --- Railway/production startup gate ---
// Start listening immediately so Railway healthchecks can reach /health,
// then finish DB init in the background.
app.use((req, res, next) => {
  // Always allow liveness endpoints + root + preflight while DB is coming up
  if (req.method === 'OPTIONS') return next();
  const p = req.path || '';
  if (p === '/' || p === '/health' || p === '/ready') return next();
  if (dbReady) return next();
  // If DB init already failed, surface it (helps debugging)
  const msg = dbInitError ? 'DB init failed' : 'Server starting';
  return res.status(503).json({ ok: false, status: msg });
});

app.get('/ready', (req, res) => {
  if (dbReady) {
    return res.status(200).json({ ok: true, ready: true, time: new Date().toISOString() });
  }
  return res.status(dbInitError ? 500 : 503).json({ ok: false, ready: false, status: dbInitError ? 'DB init failed' : 'Server starting' });
});

app.all('/health', (req, res) => {
  // Liveness: always 200 if the HTTP server is up.
  // Do not expose raw connection errors on this public endpoint.
  res.status(200).json({
    ok: true,
    dbReady,
    dbStatus: dbInitError ? "unavailable" : (dbReady ? "ready" : "starting"),
    time: new Date().toISOString(),
  });
});
// ===== Payments mode =====
// demo: no external calls (instant success)
// mtn_sandbox / airtel_sandbox: prepared hooks (requires env vars + Node 18+ fetch)
const PAYMENTS_MODE = (process.env.PAYMENTS_MODE || "demo").toLowerCase();

// ===== Airtel Money (sandbox) integration helpers =====
// Uses Airtel Africa Open API (UAT base URL) — Collection / USSD Push.
// Docs/examples: https://openapiuat.airtel.africa with POST /auth/oauth2/token and POST /merchant/v1/payments/
const AIRTEL_BASE_URL =
  process.env.AIRTEL_BASE_URL ||
  (PAYMENTS_MODE === "airtel_sandbox"
    ? "https://openapiuat.airtel.africa"
    : "https://openapi.airtel.africa");

const AIRTEL_CLIENT_ID = process.env.AIRTEL_CLIENT_ID || "";
const AIRTEL_CLIENT_SECRET = process.env.AIRTEL_CLIENT_SECRET || "";
const AIRTEL_COUNTRY = String(process.env.AIRTEL_COUNTRY || "ZM").toUpperCase();   // ISO alpha-2 (e.g., ZM)
const AIRTEL_CURRENCY = String(process.env.AIRTEL_CURRENCY || "ZMW").toUpperCase(); // ISO currency (e.g., ZMW)

let airtelTokenCache = { token: null, expiresAt: 0 };

function airtelMsisdnFromPhone(phone) {
  // Airtel expects MSISDN without country code for many markets (e.g., "0977..." -> "977...").
  // If your sandbox expects a different format, tweak this function only.
  const digits = String(phone || "").replace(/\D/g, "");
  if (!digits) return "";
  if (digits.startsWith("0")) return digits.slice(1);
  if (digits.startsWith("260")) return digits.slice(3);
  if (digits.startsWith("00")) return digits.replace(/^00/, "");
  return digits;
}

async function airtelGetAccessToken() {
  const now = Date.now();
  if (airtelTokenCache.token && airtelTokenCache.expiresAt > now) {
    return airtelTokenCache.token;
  }

  if (!AIRTEL_CLIENT_ID || !AIRTEL_CLIENT_SECRET) {
    throw new Error("Missing AIRTEL_CLIENT_ID / AIRTEL_CLIENT_SECRET");
  }

  const url = `${AIRTEL_BASE_URL}/auth/oauth2/token`;
  const res = await fetchWithRetry(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "*/*" },
    body: JSON.stringify({
      client_id: AIRTEL_CLIENT_ID,
      client_secret: AIRTEL_CLIENT_SECRET,
      grant_type: "client_credentials",
    }),
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) {
    const msg = data && (data.error_description || data.error || data.message);
    throw new Error(`Airtel token error (${res.status}): ${msg || "unknown"}`);
  }

  const expiresInSec = Number(data.expires_in || 0);
  // Refresh 60s early to avoid edge expiry
  airtelTokenCache = {
    token: data.access_token,
    expiresAt: now + Math.max(0, expiresInSec * 1000 - 60_000),
  };
  return airtelTokenCache.token;
}

async function airtelInitiateCollection({ msisdn, amount, transactionId, reference }) {
  const token = await airtelGetAccessToken();
  const url = `${AIRTEL_BASE_URL}/merchant/v1/payments/`;

  const payload = {
    reference: reference || "TutoPay",
    subscriber: {
      country: AIRTEL_COUNTRY,
      currency: AIRTEL_CURRENCY,
      msisdn: msisdn, // phone without country code in many sandboxes
    },
    transaction: {
      amount: String(amount),
      country: AIRTEL_COUNTRY,
      currency: AIRTEL_CURRENCY,
      id: String(transactionId),
    },
  };

  const res = await fetchWithRetry(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "*/*",
      "X-Country": AIRTEL_COUNTRY,
      "X-Currency": AIRTEL_CURRENCY,
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(payload),
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data && (data.message || data.error || data.error_description);
    throw new Error(`Airtel initiate error (${res.status}): ${msg || "unknown"}`);
  }
  return data;
}

async function airtelCheckCollectionStatus(transactionId) {
  const token = await airtelGetAccessToken();
  const url = `${AIRTEL_BASE_URL}/standard/v1/payments/${encodeURIComponent(String(transactionId))}`;

  const res = await fetchWithRetry(url, {
    method: "GET",
    headers: {
      Accept: "*/*",
      "X-Country": AIRTEL_COUNTRY,
      "X-Currency": AIRTEL_CURRENCY,
      Authorization: `Bearer ${token}`,
    },
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data && (data.message || data.error || data.error_description);
    throw new Error(`Airtel status error (${res.status}): ${msg || "unknown"}`);
  }
  return data;
}


// Allow bigger JSON bodies (base64 images from frontend)
const allowedOrigins = [
  "https://tutopay.online",
  "https://www.tutopay.online",
  "http://localhost:5500",
  "http://127.0.0.1:5500",
];

const corsOptions = {
  origin: function (origin, cb) {
    // Allow non-browser tools (no Origin header) like curl/Postman
    if (!origin) return cb(null, true);
    if (allowedOrigins.includes(origin)) return cb(null, true);
    // Allow Railway preview domains too
    if (/\.up\.railway\.app$/.test(origin)) return cb(null, true);
    return cb(new Error('Not allowed by CORS: ' + origin));
  },
  methods: ['GET','POST','PUT','PATCH','DELETE','OPTIONS'],
  allowedHeaders: ['Content-Type','Authorization','Idempotency-Key'],
  optionsSuccessStatus: 204,
};

app.use(cors(corsOptions));
app.options('*', cors(corsOptions));
app.use(express.json({ limit: "50mb" }));  // ⬅️ change 5mb → 50mb

// Public operating-mode headers for partner/demo transparency.
app.use((req, res, next) => {
  res.set("X-App-Stage", APP_STAGE);
  res.set("X-Non-Custodial", "true");
  res.set("X-Funds-Handled-By", "licensed_partner");
  if (IS_PARTNER_DEMO) res.set("X-Partner-Demo", "true");
  if (DEMO_MODE) {
    res.set("X-Demo-Mode", "true");
    res.set("X-Demo-Banner", DEMO_BANNER_TEXT);
  }
  next();
});

// Lightweight config endpoint for the frontend disclosure bar.
app.get("/api/config", (req, res) => {
  res.json({
    appStage: APP_STAGE,
    partnerDemoMode: IS_PARTNER_DEMO,
    demoMode: DEMO_MODE,
    bannerText: DEMO_MODE ? DEMO_BANNER_TEXT : PLATFORM_NOTICE_TEXT,
    platformNoticeText: PLATFORM_NOTICE_TEXT,
    allowPublicSignup: ALLOW_PUBLIC_SIGNUP,
    nonCustodial: true,
    fundsHandledBy: "licensed_partner",
    moneyMovementBy: "licensed_partner",
    tutoPayRole: "workflow_evidence_disputes_records",
  });
});

// (optional, but good for safety if you use urlencoded anywhere)
app.use(express.urlencoded({ limit: "50mb", extended: true }));

// Serve the frontend and uploaded dispute docs
app.use(express.static("public"));

// ===== MTN MoMo Sandbox helpers (Collections + Disbursement) =====
const MOMO_BASE_URL = process.env.MOMO_BASE_URL || "https://sandbox.momodeveloper.mtn.com";
const MOMO_CURRENCY = process.env.MOMO_CURRENCY || "ZMW";
const PUBLIC_API_BASE = process.env.PUBLIC_API_BASE || process.env.API_PUBLIC_BASE || "https://api.tutopay.online";
const MOMO_CALLBACK_URL = process.env.MOMO_CALLBACK_URL || `${PUBLIC_API_BASE}/api/callbacks/mtn/collection`;
const MOMO_DISBURSEMENT_CALLBACK_URL = process.env.MOMO_DISBURSEMENT_CALLBACK_URL || `${PUBLIC_API_BASE}/api/callbacks/mtn/payout`;

const MTN_CALLBACK_SECRET = String(process.env.MTN_CALLBACK_SECRET || process.env.CALLBACK_SHARED_SECRET || "").trim();
const AIRTEL_CALLBACK_SECRET = String(process.env.AIRTEL_CALLBACK_SECRET || process.env.CALLBACK_SHARED_SECRET || "").trim();

function safeEq(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  if (aa.length !== bb.length) return false;
  try { return crypto.timingSafeEqual(aa, bb); } catch { return false; }
}

const SENSITIVE_FIELD_RE = /^(?:authorization|cookie|set-cookie|password|pin|secret|token|access[_-]?token|api[_-]?key|subscription[_-]?key|ocp-apim-subscription-key)$/i;
function redactSensitivePayload(value, depth = 0) {
  if (depth > 7) return "[truncated]";
  if (Array.isArray(value)) return value.slice(0, 100).map((entry) => redactSensitivePayload(entry, depth + 1));
  if (!value || typeof value !== "object") {
    if (typeof value === "string" && value.length > 4000) return `${value.slice(0, 4000)}…`;
    return value;
  }
  const clean = {};
  for (const [key, entry] of Object.entries(value)) {
    clean[key] = SENSITIVE_FIELD_RE.test(String(key)) ? "[REDACTED]" : redactSensitivePayload(entry, depth + 1);
  }
  return clean;
}

function verifyProviderCallback(req, provider) {
  const expected = provider === "airtel" ? AIRTEL_CALLBACK_SECRET : MTN_CALLBACK_SECRET;
  if (!expected) return { ok: true, skipped: true };
  const got =
    req.headers["x-callback-secret"] ||
    req.headers["x-webhook-secret"] ||
    req.headers["x-momo-callback-secret"] ||
    req.headers["x-airtel-callback-secret"] ||
    req.headers["authorization"] ||
    (req.query && (req.query.secret || req.query.token)) ||
    "";
  const cleaned = String(got).replace(/^Bearer\s+/i, "").trim();
  if (!safeEq(cleaned, expected)) return { ok: false };
  return { ok: true };
}

const callbackSeen = new Map(); // key -> expiresAtMs
function callbackAlreadyProcessed(key, ttlMs = 24*60*60*1000) {
  const now = Date.now();
  for (const [k, exp] of callbackSeen) if (exp <= now) callbackSeen.delete(k);
  if (callbackSeen.has(key)) return true;
  callbackSeen.set(key, now + ttlMs);
  return false;
}

function findTxByAnyReference(ref) {
  const sref = String(ref || "").trim();
  if (!sref) return null;
  return transactions.find((t) =>
    String(t.paymentRef || "") === sref ||
    String((t.disbursement && t.disbursement.referenceId) || "") === sref ||
    String((t.refundExecution && t.refundExecution.referenceId) || "") === sref ||
    String(t.id || "") === sref
  ) || null;
}

function normalizeCallbackStatus(raw, provider) {
  const s = String(raw || "").toUpperCase();
  if (provider === "airtel") {
    if (["TS","SUCCESS","SUCCESSFUL","PAID"].includes(s)) return "SUCCESSFUL";
    if (["TF","FAILED","FAIL","REJECTED"].includes(s)) return "FAILED";
    return "PENDING";
  }
  if (["SUCCESSFUL","SUCCESS","COMPLETED"].includes(s)) return "SUCCESSFUL";
  if (["FAILED","FAIL","REJECTED"].includes(s)) return "FAILED";
  return "PENDING";
}

function markPartnerProcessing(tx, patch) {
  if (!tx || typeof tx !== "object") return tx;
  tx.partnerProcessing = Object.assign({
    nonCustodial: true,
    fundsCustodian: "licensed_partner",
    paymentExecutionBy: "licensed_partner",
    settlementBy: "licensed_partner",
    refundBy: "licensed_partner",
    reversalBy: "licensed_partner",
  }, tx.partnerProcessing || {}, patch || {});
  return tx;
}

function applyCollectionCallbackUpdate(tx, provider, normStatus, reference, rawBody) {
  // A delayed/repeated collection callback must not undo a verified service payment,
  // regress its lifecycle, or record the same deposit a second time.
  if (tx.serviceBookingId && String(tx.paymentStatus||'').toLowerCase()==='paid') return;

  markPartnerProcessing(tx, {
    provider: provider === "airtel" ? "airtel_sandbox" : "mtn_momo",
    collectionStatus: normStatus,
    lastCollectionReference: reference,
    lastCollectionCallbackAt: nowIso(),
  });
  tx.paymentProvider = provider === "airtel" ? "airtel_sandbox" : "mtn_momo";
  tx.paymentStatus = normStatus === "SUCCESSFUL" ? "paid" : (normStatus === "FAILED" ? "failed" : "pending");
  tx.paymentMeta = tx.paymentMeta || {};
  tx.paymentMeta.callbacks = tx.paymentMeta.callbacks || [];
  tx.paymentMeta.callbacks.push({ at: nowIso(), provider, status: normStatus, reference, body: rawBody });
  if (tx.paymentMeta.callbacks.length > 20) tx.paymentMeta.callbacks.shift();

  if (normStatus === "SUCCESSFUL") {
    tx.paidAt = tx.paidAt || nowIso();
    tx.status = "pending";
    tx.collectionReconciled = false;
    recordLedger(null, tx, "deposit_confirmed", { reference, provider: tx.paymentProvider, actorPhone: "system", actorRole: "system", notes: "Callback confirmed collection" });
  } else if (normStatus === "FAILED") {
    tx.status = "pending_payment";
  }
}

function applyPayoutCallbackUpdate(tx, normStatus, reference, rawBody) {
  markPartnerProcessing(tx, {
    payoutStatus: normStatus,
    lastPayoutReference: reference,
    lastPayoutCallbackAt: nowIso(),
  });
  tx.disbursement = tx.disbursement || {};
  tx.disbursement.referenceId = tx.disbursement.referenceId || reference;
  tx.disbursement.lastCallbackAt = nowIso();
  tx.disbursement.lastCallbackBody = rawBody;

  if (normStatus === "SUCCESSFUL") {
    tx.disbursement.status = "successful";
    tx.disbursement.completedAt = Date.now();
    tx.payoutReconciled = false;
    recordLedger(null, tx, "payout_completed", { reference, provider: "mtn_momo_disbursement", actorPhone: "system", actorRole: "system", notes: "Callback confirmed payout" });
  } else if (normStatus === "FAILED") {
    tx.disbursement.status = "failed";
    tx.payoutReconciled = false;
    recordLedger(null, tx, "payout_failed", { reference, provider: "mtn_momo_disbursement", actorPhone: "system", actorRole: "system", notes: "Callback reported payout failure" });
  } else {
    tx.disbursement.status = tx.disbursement.status || "pending";
  }
}

// Expect these env vars on Railway (Settings -> Variables):
// MTN_COLLECTION_SUB_KEY, MTN_COLLECTION_APIUSER, MTN_COLLECTION_APIKEY
// MTN_DISBURSEMENT_SUB_KEY, MTN_DISBURSEMENT_APIUSER, MTN_DISBURSEMENT_APIKEY
function momoAssertEnv(keys) {
  const missing = keys.filter((k) => !process.env[k]);
  if (missing.length) {
    const err = new Error(`Missing env vars: ${missing.join(", ")}`);
    err.statusCode = 500;
    throw err;
  }
}
function momoBasicAuth(apiUser, apiKey) {
  const token = Buffer.from(`${apiUser}:${apiKey}`).toString("base64");
  return `Basic ${token}`;
}

// ---- MTN MoMo structured logs (shows up in Railway Logs) ----
function momoLog(event, payload) {
  payload = payload || {};
  try {
    const safe = Object.assign({ ts: new Date().toISOString(), event: event }, payload);
    console.log("[MTN_MOMO]", JSON.stringify(safe));
  } catch (e) {
    console.log("[MTN_MOMO]", event, payload);
  }
}



// ---- Network helper: retry transient upstream errors (502/503/504) ----
function _sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function fetchWithRetry(url, options, { retries = 3, baseDelayMs = 800 } = {}) {
  let lastErr;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, options);
      // Retry only on transient upstream errors
      if ([502, 503, 504].includes(res.status) && attempt < retries) {
        await _sleep(baseDelayMs * attempt);
        continue;
      }
      return res;
    } catch (e) {
      lastErr = e;
      if (attempt < retries) {
        await _sleep(baseDelayMs * attempt);
        continue;
      }
    }
  }
  throw lastErr || new Error('fetch failed');
}

async function momoFetchJson(url, { method = "GET", headers = {}, body } = {}) {
  // No axios dependency: use built-in fetch (Node 18+).
  const opts = { method, headers: { ...headers } };
  if (body !== undefined) opts.body = body;
  const res = await fetchWithRetry(url, opts, { retries: 3, baseDelayMs: 800 });
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    const msg = (typeof data === "string" && data) ? data : JSON.stringify(data);
    const err = new Error("MoMo HTTP " + res.status + ": " + msg);
    err.status = res.status;
    err.body = data;
    throw err;
  }
  return data;
}

async function momoGetToken(product) {
  // product: "collection" | "disbursement"
  const isCollection = product === "collection";
  if (isCollection) {
    momoAssertEnv(["MTN_COLLECTION_SUB_KEY", "MTN_COLLECTION_APIUSER", "MTN_COLLECTION_APIKEY", "MOMO_BASE_URL"]);
  } else {
    momoAssertEnv(["MTN_DISBURSEMENT_SUB_KEY", "MTN_DISBURSEMENT_APIUSER", "MTN_DISBURSEMENT_APIKEY", "MOMO_BASE_URL"]);
  }

  const subKey = isCollection ? process.env.MTN_COLLECTION_SUB_KEY : process.env.MTN_DISBURSEMENT_SUB_KEY;
  const apiUser = isCollection ? process.env.MTN_COLLECTION_APIUSER : process.env.MTN_DISBURSEMENT_APIUSER;
  const apiKey = isCollection ? process.env.MTN_COLLECTION_APIKEY : process.env.MTN_DISBURSEMENT_APIKEY;

  const url = isCollection ? `${process.env.MOMO_BASE_URL}/collection/token/` : `${process.env.MOMO_BASE_URL}/disbursement/token/`;
  const auth = Buffer.from(`${apiUser}:${apiKey}`).toString("base64");

  const data = await momoFetchJson(url, {
    method: "POST",
    headers: {
      Authorization: `Basic ${auth}`,
      "Ocp-Apim-Subscription-Key": subKey,
      "X-Target-Environment": "sandbox"
    }
  });
  return data?.access_token;
}

async function momoRequestToPay({ amount, currency, payerMsisdn, msisdn, externalId, payerMessage, payeeNote, referenceId: suppliedReferenceId }) {
  momoAssertEnv(["MOMO_BASE_URL", "MTN_COLLECTION_SUB_KEY", "MTN_COLLECTION_APIUSER", "MTN_COLLECTION_APIKEY"]);
  const token = await momoGetToken("collection");
  const referenceId = suppliedReferenceId || crypto.randomUUID();
  const currencyFinal = String(currency || process.env.MOMO_CURRENCY || "ZMW");
  const payerMsisdnFinal = String(payerMsisdn || msisdn || "");
  momoLog("requesttopay_create", { referenceId, amount: String(amount), currency: currencyFinal, payerMsisdn: payerMsisdnFinal, externalId: String(externalId || referenceId) });
  const url = `${process.env.MOMO_BASE_URL}/collection/v1_0/requesttopay`;

  await momoFetchJson(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "X-Reference-Id": referenceId,
      "X-Target-Environment": "sandbox",
      "Ocp-Apim-Subscription-Key": process.env.MTN_COLLECTION_SUB_KEY,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      amount: String(amount),
      currency: currencyFinal,
      externalId: String(externalId || referenceId),
      payer: { partyIdType: "MSISDN", partyId: payerMsisdnFinal },
      payerMessage: String(payerMessage || "TutoPay escrow"),
      payeeNote: String(payeeNote || "TutoPay escrow")
    })
  });
  momoLog("requesttopay_accepted", { referenceId });

  return { referenceId };
}

async function momoGetRequestToPayStatus(referenceId) {
  momoAssertEnv(["MOMO_BASE_URL", "MTN_COLLECTION_SUB_KEY", "MTN_COLLECTION_APIUSER", "MTN_COLLECTION_APIKEY"]);
  const token = await momoGetToken("collection");
  const url = `${process.env.MOMO_BASE_URL}/collection/v1_0/requesttopay/${referenceId}`;
  const data = await momoFetchJson(url, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${token}`,
      "X-Target-Environment": "sandbox",
      "Ocp-Apim-Subscription-Key": process.env.MTN_COLLECTION_SUB_KEY
    }
  });
  return data;
}

function momoNormalizeMsisdn(input) {
  const s = String(input || "").trim();
  return s.replace(/\D+/g, "");
}

async function momoDisburseTransfer({ amount, currency, payeeMsisdn, externalId, payerMessage, payeeNote, referenceId: suppliedReferenceId }) {
  momoAssertEnv([
    "MOMO_BASE_URL",
    "MOMO_TARGET_ENV",
    "MTN_DISBURSEMENT_SUB_KEY",
    "MTN_DISBURSEMENT_APIUSER",
    "MTN_DISBURSEMENT_APIKEY",
  ]);

  const token = await momoGetToken("disbursement");
  const referenceId = suppliedReferenceId || uuid();

  const url = `${process.env.MOMO_BASE_URL}/disbursement/v1_0/transfer`;
  const targetEnv = (process.env.MOMO_TARGET_ENV || "sandbox").trim();

  const body = {
    amount: String(amount),
    currency: currency || process.env.MOMO_CURRENCY || "EUR",
    externalId: externalId || referenceId,
    payee: {
      partyIdType: "MSISDN",
      partyId: momoNormalizeMsisdn(payeeMsisdn),
    },
    payerMessage: payerMessage || "TutoPay payout",
    payeeNote: payeeNote || "TutoPay payout",
  };

  const headers = {
    Authorization: `Bearer ${token}`,
    "X-Reference-Id": referenceId,
    "X-Target-Environment": targetEnv,
    "Ocp-Apim-Subscription-Key": process.env.MTN_DISBURSEMENT_SUB_KEY,
    "Content-Type": "application/json",
  };

  // optional, only if you have a public callback endpoint
  if (MOMO_DISBURSEMENT_CALLBACK_URL) {
    headers["X-Callback-Url"] = MOMO_DISBURSEMENT_CALLBACK_URL;
  }

  const resp = await momoFetchJson(url, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });

  console.log(
    `MTN DISBURSEMENT transfer initiated ref=${referenceId} amount=${body.amount} ${body.currency} payee=${body.payee.partyId}`
  );

  return { referenceId, request: body, response: resp };
}

async function momoGetTransferStatus(referenceId) {
  momoAssertEnv([
    "MOMO_BASE_URL",
    "MOMO_TARGET_ENV",
    "MTN_DISBURSEMENT_SUB_KEY",
    "MTN_DISBURSEMENT_APIUSER",
    "MTN_DISBURSEMENT_APIKEY",
  ]);

  const token = await momoGetToken("disbursement");
  const url = `${process.env.MOMO_BASE_URL}/disbursement/v1_0/transfer/${referenceId}`;
  const targetEnv = (process.env.MOMO_TARGET_ENV || "sandbox").trim();

  const resp = await momoFetchJson(url, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${token}`,
      "X-Target-Environment": targetEnv,
      "Ocp-Apim-Subscription-Key": process.env.MTN_DISBURSEMENT_SUB_KEY,
    },
  });

  console.log(`MTN DISBURSEMENT transfer status ref=${referenceId} ->`, resp.status);
  return resp;
}


// Provider callback handlers (MTN / Airtel) with shared-secret verification and idempotent processing
function extractMtnCallbackFields(body) {
  const b = body || {};
  const ref = b.referenceId || b.financialTransactionId || b.externalId || (b.data && (b.data.referenceId || b.data.financialTransactionId || b.data.externalId));
  const status = b.status || (b.data && b.data.status) || b.reason || (b.data && b.data.reason) || "";
  return { reference: ref, status, raw: b };
}

function extractAirtelCallbackFields(body) {
  const b = body || {};
  const txn = b.transaction || b.data || b;
  const ref = txn.airtelMoneyId || txn.txnId || txn.reference || txn.id || b.reference || b.transactionId || b.externalId;
  const status = txn.status || txn.txnStatus || b.status || b.code || "";
  return { reference: ref, status, raw: b };
}

function processProviderCallback(req, res, provider, kind) {
  const v = verifyProviderCallback(req, provider);
  if (!v.ok) {
    logAudit(req, "callback_rejected", { provider, kind, reason: "secret_mismatch" });
    return res.status(401).json({ error: "Invalid callback secret" });
  }

  const info = provider === "airtel" ? extractAirtelCallbackFields(req.body) : extractMtnCallbackFields(req.body);
  const reference = String(info.reference || "").trim();
  const normStatus = normalizeCallbackStatus(info.status, provider);

  if (!reference) {
    logAudit(req, "callback_invalid", { provider, kind, reason: "missing_reference", body: redactSensitivePayload(req.body) });
    return res.status(400).json({ error: "Missing callback reference" });
  }

  const dedupeKey = [provider, kind, reference, normStatus].join(":");
  if (callbackAlreadyProcessed(dedupeKey)) {
    logAudit(req, "callback_duplicate", { provider, kind, reference, status: normStatus });
    return res.status(200).json({ ok: true, duplicate: true });
  }

  const tx = findTxByAnyReference(reference);
  if (!tx) {
    logAudit(req, "callback_unmatched", { provider, kind, reference, status: normStatus });
    return res.status(202).json({ ok: true, unmatched: true });
  }

  ensureTxReconDefaults(tx);
  const safeRaw = redactSensitivePayload(info.raw);

  if (kind === "collection") {
    applyCollectionCallbackUpdate(tx, provider, normStatus, reference, safeRaw);
    logAudit(req, "callback_collection_processed", { provider, txId: tx.id, reference, status: normStatus });
  } else {
    const financeAction = findFinancialActionByPartnerReference(reference);
    if (financeAction && ['refund','partial_refund','reversal'].includes(String(financeAction.type))) {
      applyFinancePartnerResult(financeAction, tx, normStatus, reference, safeRaw, {phone:'system',role:'system'});
    } else {
      applyPayoutCallbackUpdate(tx, normStatus, reference, safeRaw);
      if (financeAction) applyFinancePartnerResult(financeAction, tx, normStatus, reference, safeRaw, {phone:'system',role:'system'});
    }
    logAudit(req, "callback_payout_processed", { provider, txId: tx.id, reference, status: normStatus });
  }

  if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }

  return res.status(200).json({ ok: true, txId: tx.id, reference, status: normStatus });
}

// Legacy MTN callback path (kept for compatibility)
app.post("/momo/callback", (req, res) => {
  try {
    const info = extractMtnCallbackFields(req.body);
    console.log("MoMo callback:", JSON.stringify({
      reference:info.reference || null,
      status:info.status || null,
      receivedAt:nowIso(),
    }));
  } catch {}
  return processProviderCallback(req, res, "mtn", "collection");
});

// Preferred provider-specific callback routes
app.post("/api/callbacks/mtn/collection", (req, res) => processProviderCallback(req, res, "mtn", "collection"));
app.post("/api/callbacks/mtn/payout", (req, res) => processProviderCallback(req, res, "mtn", "payout"));
app.post("/api/callbacks/airtel/collection", (req, res) => processProviderCallback(req, res, "airtel", "collection"));

// ===== Dispute document uploads (Multer) =====
const uploadDir = path.resolve(String(process.env.UPLOAD_DIR || path.join(__dirname, "uploads")));
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir);
}

const disputeUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadDir),
    filename: (req, file, cb) => {
      const unique = Date.now() + "-" + Math.round(Math.random() * 1e9);
      cb(
        null,
        "dispute-" + unique + (file.originalname ? path.extname(file.originalname) : "")
      );
    },
  }),
  limits: {
    fileSize: 10 * 1024 * 1024, // 10 MB
  },
});

// Expose uploaded dispute docs (e.g. for admin review)
app.use("/uploads", express.static(uploadDir));

// ===== Item image helpers (Cloudinary-first when configured; local /uploads fallback otherwise) =====
function extFromMime(mime) {
  if (!mime) return "png";
  if (mime.includes("jpeg")) return "jpg";
  if (mime.includes("png")) return "png";
  if (mime.includes("webp")) return "webp";
  if (mime.includes("gif")) return "gif";
  return "png";
}

function cloudinaryConfigured() {
  return !!cloudinaryConfig();
}

function cloudinaryConfig() {
  const explicit = {
    cloudName:String(process.env.CLOUDINARY_CLOUD_NAME || "").trim(),
    apiKey:String(process.env.CLOUDINARY_API_KEY || "").trim(),
    apiSecret:String(process.env.CLOUDINARY_API_SECRET || "").trim(),
  };
  if (explicit.cloudName && explicit.apiKey && explicit.apiSecret) return explicit;
  const connectionUrl = String(process.env.CLOUDINARY_URL || "").trim();
  if (!connectionUrl) return null;
  try {
    const parsed = new URL(connectionUrl);
    if (parsed.protocol !== "cloudinary:") return null;
    const fromUrl = {
      cloudName:decodeURIComponent(parsed.hostname || "").trim(),
      apiKey:decodeURIComponent(parsed.username || "").trim(),
      apiSecret:decodeURIComponent(parsed.password || "").trim(),
    };
    return fromUrl.cloudName && fromUrl.apiKey && fromUrl.apiSecret ? fromUrl : null;
  } catch (_) {
    return null;
  }
}

function durableEvidenceStorageRequired() {
  const configured = String(process.env.EVIDENCE_DURABLE_STORAGE_REQUIRED || "").trim().toLowerCase();
  if (configured) return configured === "true";
  return APP_STAGE !== "local" && String(process.env.NODE_ENV || "").toLowerCase() !== "test";
}

function removeTemporaryUpload(filePath) {
  if (!filePath) return;
  try { if (fs.existsSync(filePath)) fs.unlinkSync(filePath); } catch (_) {}
}

function normalizeCloudinaryFolder(folder) {
  return String(folder || "tutopay/catalogue")
    .replace(/\\+/g, "/")
    .replace(/^\/+|\/+$/g, "")
    .replace(/[^a-zA-Z0-9/_-]+/g, "-") || "tutopay/catalogue";
}

function cloudinarySignature(params, apiSecret) {
  const toSign = Object.keys(params)
    .filter((k) => params[k] !== undefined && params[k] !== null && params[k] !== "")
    .sort()
    .map((k) => `${k}=${params[k]}`)
    .join("&");
  return crypto.createHash("sha1").update(toSign + apiSecret).digest("hex");
}

async function uploadDataUrlToCloudinary(dataUrl, opts = {}) {
  if (typeof dataUrl !== "string") return "";
  if (!dataUrl.startsWith("data:")) return dataUrl;
  if (!cloudinaryConfigured()) return "";

  const config = cloudinaryConfig();
  if (!config) return "";
  const { cloudName, apiKey, apiSecret } = config;
  const folder = normalizeCloudinaryFolder(opts.folder || "tutopay/catalogue");
  const timestamp = Math.floor(Date.now() / 1000);
  const publicId = `${String(opts.prefix || "item")}-${Date.now()}-${Math.round(Math.random() * 1e9)}`;
  const paramsToSign = { folder, public_id: publicId, timestamp };
  const signature = cloudinarySignature(paramsToSign, apiSecret);

  const form = new FormData();
  form.append("file", dataUrl);
  form.append("api_key", apiKey);
  form.append("timestamp", String(timestamp));
  form.append("folder", folder);
  form.append("public_id", publicId);
  form.append("signature", signature);

  const resp = await fetch(`https://api.cloudinary.com/v1_1/${cloudName}/image/upload`, {
    method: "POST",
    body: form,
  });

  let payload = null;
  try { payload = await resp.json(); } catch (e) {}
  if (!resp.ok || !payload || !payload.secure_url) {
    const msg = payload && payload.error && payload.error.message ? payload.error.message : `Cloudinary upload failed (${resp.status})`;
    throw new Error(msg);
  }
  return payload.secure_url;
}

async function uploadLocalFileToCloudinary(filePath, opts = {}) {
  const config = cloudinaryConfig();
  if (!filePath || !config) return null;
  const { cloudName, apiKey, apiSecret } = config;
  const folder = normalizeCloudinaryFolder(opts.folder || "tutopay/evidence");
  const timestamp = Math.floor(Date.now() / 1000);
  const publicId = `${String(opts.prefix || "file")}-${Date.now()}-${Math.round(Math.random() * 1e9)}`;
  // resource_type belongs in the REST endpoint path and must not be included
  // in Cloudinary's signature payload.
  const paramsToSign = { folder, public_id: publicId, timestamp };
  const signature = cloudinarySignature(paramsToSign, apiSecret);

  const fileBuf = fs.readFileSync(filePath);
  const mimeType = String(opts.mimetype || "application/octet-stream");
  const form = new FormData();
  form.append("file", new Blob([fileBuf], { type: mimeType }), String(opts.filename || path.basename(filePath)));
  form.append("api_key", apiKey);
  form.append("timestamp", String(timestamp));
  form.append("folder", folder);
  form.append("public_id", publicId);
  form.append("signature", signature);

  const resp = await fetch(`https://api.cloudinary.com/v1_1/${cloudName}/auto/upload`, {
    method: "POST",
    body: form,
  });
  let payload = null;
  try { payload = await resp.json(); } catch (e) {}
  if (!resp.ok || !payload || !payload.secure_url) {
    const msg = payload && payload.error && payload.error.message ? payload.error.message : `Cloudinary file upload failed (${resp.status})`;
    throw new Error(msg);
  }
  return {
    secureUrl: payload.secure_url,
    publicId: payload.public_id || publicId,
    resourceType: payload.resource_type || "auto",
    bytes: payload.bytes || opts.size || null,
    format: payload.format || null,
    originalFilename: payload.original_filename || null,
  };
}

async function persistEvidenceUpload(file, opts = {}) {
  if (!file || !file.path) throw new Error("No evidence file was received.");
  const localUrlPath = `/uploads/${file.filename}`;
  const localUrl = `${PUBLIC_API_BASE}${localUrlPath}`;
  if (!cloudinaryConfigured()) {
    if (durableEvidenceStorageRequired()) {
      removeTemporaryUpload(file.path);
      const error = new Error("Durable evidence storage is not configured. Add CLOUDINARY_URL or the three CLOUDINARY_* variables in Railway, then retry the upload.");
      error.code = "EVIDENCE_STORAGE_UNAVAILABLE";
      throw error;
    }
    return { urlPath:localUrlPath, finalUrl:localUrl, cloudinaryMeta:null, durable:false };
  }
  try {
    const cloudinaryMeta = await uploadLocalFileToCloudinary(file.path, {
      folder:opts.folder || "tutopay/evidence",
      prefix:opts.prefix || "evidence",
      filename:file.originalname || file.filename,
      mimetype:file.mimetype,
      size:file.size,
    });
    if (!cloudinaryMeta || !cloudinaryMeta.secureUrl) throw new Error("Cloudinary returned no durable evidence URL.");
    removeTemporaryUpload(file.path);
    return { urlPath:null, finalUrl:cloudinaryMeta.secureUrl, cloudinaryMeta, durable:true };
  } catch (uploadError) {
    if (durableEvidenceStorageRequired()) {
      removeTemporaryUpload(file.path);
      const error = new Error("Durable evidence storage could not save this file. Nothing was attached; please retry after checking the Cloudinary settings.");
      error.code = "EVIDENCE_STORAGE_UNAVAILABLE";
      error.cause = uploadError;
      throw error;
    }
    console.error("[cloudinary] evidence upload failed in local mode; using temporary storage:", uploadError && uploadError.message ? uploadError.message : uploadError);
    return { urlPath:localUrlPath, finalUrl:localUrl, cloudinaryMeta:null, durable:false };
  }
}

async function persistKycDataUrl(dataUrl, opts = {}) {
  if (typeof dataUrl !== "string" || !dataUrl) return "";
  if (!dataUrl.startsWith("data:")) return dataUrl;
  return await persistImageDataUrl(dataUrl, {
    folder: opts.folder || "tutopay/kyc",
    prefix: opts.prefix || "kyc",
  });
}

function saveDataUrlToUploads(dataUrl, prefix = "item") {
  if (typeof dataUrl !== "string") return "";
  if (!dataUrl.startsWith("data:")) return dataUrl; // already a normal URL/path
  const m = dataUrl.match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,(.*)$/);
  if (!m) return "";
  const mime = m[1];
  const b64 = m[2];
  const buf = Buffer.from(b64, "base64");
  const ext = extFromMime(mime);
  const unique = Date.now() + "-" + Math.round(Math.random() * 1e9);
  const filename = `${prefix}-${unique}.${ext}`;
  const fp = path.join(uploadDir, filename);
  fs.writeFileSync(fp, buf);
  return `/uploads/${filename}`;
}

async function persistImageDataUrl(dataUrl, opts = {}) {
  if (typeof dataUrl !== "string") return "";
  if (!dataUrl.startsWith("data:")) return dataUrl;
  if (cloudinaryConfigured()) {
    try {
      return await uploadDataUrlToCloudinary(dataUrl, opts);
    } catch (err) {
      console.error("[cloudinary] upload failed, falling back to local uploads:", err && err.message ? err.message : err);
    }
  }
  return saveDataUrlToUploads(dataUrl, String(opts.prefix || "item"));
}

function migrateItemImagesInPlace(item) {
  if (!item || typeof item !== "object") return item;

  // Ensure every item has a stable id for future lookups
  if (!item.id) item.id = uuid();

  const urls = Array.isArray(item.imageUrls) && item.imageUrls.length
    ? item.imageUrls.slice()
    : (item.imageUrl ? [item.imageUrl] : []);

  // Convert any base64 blobs into uploaded files
  const cache = new Map();
  const convert = (u) => {
    if (typeof u !== "string") return "";
    if (!u.startsWith("data:")) return u;
    if (cache.has(u)) return cache.get(u);
    const saved = saveDataUrlToUploads(u, "item");
    cache.set(u, saved);
    return saved;
  };

  const converted = urls.map(convert).filter(Boolean);

  // Keep item.imageUrl aligned with first image for compatibility
  if (converted.length) {
    item.imageUrls = converted;
    item.imageUrl = converted[0];
  } else {
    item.imageUrls = [];
    item.imageUrl = "";
  }

  return item;
}


// -------- In-memory "database" --------
const items = [
  {
    id: uuid(),
    code: "1000",
    title: "Laptop, Lenovo (Used)",
    price: 5000,
    sellerPhone: "0977623456",
    holdHours: 24,
    imageUrl: "",
    availability: "available",
    condition: "used",
  },
  {
    id: uuid(),
    code: "1001",
    title: "Laptop, Lenovo (New)",
    price: 11500,
    sellerPhone: "0977100999",
    holdHours: 24,
    imageUrl: "",
    availability: "available",
    condition: "new",
  },
];

// -------- KYC TIERS & LIMITS (controlled partner-demo defaults) --------
const KYC_LIMITS = {
  basic: {
    maxPerTx: 2000,     // e.g. KYC level 1: max 2,000 ZMW per transaction
    maxDaily: 5000,     // e.g. KYC level 1: 5,000 ZMW total per day
  },
  enhanced: {
    maxPerTx: 10000,    // level 2: 10,000 ZMW per transaction
    maxDaily: 50000,    // level 2: 50,000 ZMW per day
  },
  full: {
    maxPerTx: 50000,    // level 3: 50,000 ZMW per transaction
    maxDaily: 250000,   // level 3: 250,000 ZMW per day
  },
};

const transactions = [];
const requests = [];
// -------- Audit log (in-memory) --------
// Each entry: { id, timestamp, ip, userPhone, userRole, eventType, details }
const auditLog = [];
const ledgerEntries = []; // immutable-ish append-only ledger for money events
// Operational partner-rail instructions are stored separately from the
// transaction. This keeps authorisation, execution and reconciliation as
// distinct events instead of one overloaded transaction status.
const financialActions = [];
// Internal staff communications are deliberately stored outside case,
// transaction and financial-action records. A message may link to a case, but
// it cannot change that case's workflow state.
const staffMessages = [];
// Unified staff tasks are derived from the authoritative work queues. Only a
// staff member's read/acknowledgement state is stored here, so this module
// cannot conflict with case, Finance, Accounts or Compliance workflow state.
const staffTaskStates = [];
// SLA escalation records sit beside the task centre. They reference derived
// tasks but never replace or mutate the authoritative workflow record.
const staffSlaEscalations = [];

// ===== PostgreSQL persistence (Railway) =====
// If DATABASE_URL exists and pg is installed, we persist users/items/transactions/requests/audit logs.
// If not, the app continues using in-memory arrays (demo mode).
const HAS_DATABASE_URL = !!process.env.DATABASE_URL;
let _pgPool = null;
let _dbReady = false;

function dbEnabled() {
  return !!(_dbReady && _pgPool);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function dbInit() {
  if (!HAS_DATABASE_URL) {
    const err = new Error("DATABASE_URL not set");
    dbInitError = err;
    console.error("[DB] DATABASE_URL not set.");
    if (STRICT_DB_MODE) throw err;
    console.warn("[DB] Continuing in memory-only mode because STRICT_DB_MODE=false.");
    return false;
  }

  let Pool;
  try {
    ({ Pool } = require("pg"));
  } catch (e) {
    dbInitError = e;
    console.error("[DB] pg module not installed. Run: npm i pg.");
    if (STRICT_DB_MODE) throw e;
    console.warn("[DB] Continuing in memory-only mode because STRICT_DB_MODE=false.");
    return false;
  }

  let lastErr = null;
  for (let attempt = 1; attempt <= DB_INIT_RETRIES; attempt++) {
    try {
      if (_pgPool) {
        try { await _pgPool.end(); } catch (_) {}
        _pgPool = null;
      }

      _pgPool = new Pool({
        connectionString: process.env.DATABASE_URL,
        ssl: { rejectUnauthorized: false },
        max: 5,
      });

      await _pgPool.query("SELECT 1 as ok");
      await dbEnsureSchema();
      await dbDeleteExpiredSessions();
      await dbLoadIntoMemory();
      await dbLoadOpsIntoMemory();
      await dbLoadFinancialActions();
      _dbReady = true;
      dbInitError = null;
      console.log(`[DB] Connected + schema ready. attempt=${attempt}/${DB_INIT_RETRIES}`);
      return true;
    } catch (e) {
      lastErr = e;
      dbInitError = e;
      _dbReady = false;
      if (_pgPool) {
        try { await _pgPool.end(); } catch (_) {}
      }
      _pgPool = null;
      console.error(`[DB] Init attempt ${attempt}/${DB_INIT_RETRIES} failed: ${e && e.message ? e.message : e}`);
      if (attempt < DB_INIT_RETRIES) {
        await sleep(DB_INIT_RETRY_DELAY_MS * attempt);
      }
    }
  }

  console.error("[DB] Failed to init Postgres after retries.");
  if (STRICT_DB_MODE) throw lastErr || new Error("Postgres init failed");
  console.warn("[DB] Continuing in memory-only mode because STRICT_DB_MODE=false.");
  return false;
}

async function dbEnsureSchema() {
  if (!_pgPool) return;
  // JSONB “document” tables — minimal change to existing logic
  await _pgPool.query(`
    CREATE TABLE IF NOT EXISTS tutopay_users (
      phone TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS tutopay_items (
      id TEXT PRIMARY KEY,
      code TEXT UNIQUE,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS tutopay_transactions (
      id TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS tutopay_requests (
      id TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS tutopay_audit (
      id TEXT PRIMARY KEY,
      ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      data JSONB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tutopay_ledger (
      id TEXT PRIMARY KEY,
      ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      tx_id TEXT,
      event_type TEXT,
      data JSONB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tutopay_idempotency (
      key TEXT PRIMARY KEY,
      request_hash TEXT,
      status_code INT,
      response JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tutopay_financial_actions (
      action_id TEXT PRIMARY KEY,
      tx_id TEXT,
      case_id TEXT,
      action_type TEXT,
      status TEXT,
      data JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS tutopay_sessions (
      token TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      expires_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_tutopay_sessions_expires ON tutopay_sessions(expires_at);
    CREATE INDEX IF NOT EXISTS tutopay_items_code_idx ON tutopay_items(code);
    CREATE INDEX IF NOT EXISTS tutopay_audit_ts_idx ON tutopay_audit(ts);
    CREATE INDEX IF NOT EXISTS tutopay_ledger_ts_idx ON tutopay_ledger(ts);
    CREATE INDEX IF NOT EXISTS tutopay_ledger_tx_idx ON tutopay_ledger(tx_id);
    CREATE INDEX IF NOT EXISTS tutopay_idem_expires_idx ON tutopay_idempotency(expires_at);

CREATE INDEX IF NOT EXISTS idx_tutopay_fin_actions_tx ON tutopay_financial_actions(tx_id);
CREATE INDEX IF NOT EXISTS idx_tutopay_fin_actions_case ON tutopay_financial_actions(case_id);
CREATE INDEX IF NOT EXISTS idx_tutopay_fin_actions_status ON tutopay_financial_actions(status);

CREATE TABLE IF NOT EXISTS tutopay_issue_cases (
  case_id TEXT PRIMARY KEY,
  tx_id TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  data JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS tutopay_issue_actions (
  id TEXT PRIMARY KEY,
  ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  case_id TEXT,
  tx_id TEXT,
  action_type TEXT,
  policy_code TEXT,
  data JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS tutopay_incidents (
  id TEXT PRIMARY KEY,
  ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  data JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS tutopay_staff_messages (
  id TEXT PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  data JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS tutopay_staff_task_state (
  state_id TEXT PRIMARY KEY,
  staff_phone TEXT NOT NULL,
  task_id TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  data JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS tutopay_staff_sla_escalations (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  data JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS tutopay_issue_cases_tx_idx ON tutopay_issue_cases(tx_id);
CREATE INDEX IF NOT EXISTS tutopay_issue_actions_ts_idx ON tutopay_issue_actions(ts);
CREATE INDEX IF NOT EXISTS tutopay_issue_actions_case_idx ON tutopay_issue_actions(case_id);
CREATE INDEX IF NOT EXISTS tutopay_incidents_ts_idx ON tutopay_incidents(ts);
CREATE INDEX IF NOT EXISTS tutopay_staff_messages_created_idx ON tutopay_staff_messages(created_at);
CREATE INDEX IF NOT EXISTS tutopay_staff_task_state_phone_idx ON tutopay_staff_task_state(staff_phone);
CREATE INDEX IF NOT EXISTS tutopay_staff_task_state_task_idx ON tutopay_staff_task_state(task_id);
CREATE INDEX IF NOT EXISTS tutopay_staff_sla_task_idx ON tutopay_staff_sla_escalations(task_id);
CREATE INDEX IF NOT EXISTS tutopay_staff_sla_status_idx ON tutopay_staff_sla_escalations(status);
  `);
}

function ensureTxReconDefaults(tx) {
  if (!tx || typeof tx !== "object") return tx;
  if (typeof tx.collectionReconciled !== "boolean") tx.collectionReconciled = false;
  if (typeof tx.payoutReconciled !== "boolean") tx.payoutReconciled = false;
  if (typeof tx.refundReconciled !== "boolean") tx.refundReconciled = false;
  if (!Array.isArray(tx.reconNotes)) tx.reconNotes = [];
  if (!tx.reconUpdatedAt) tx.reconUpdatedAt = null;
  if (!tx.reconciliationWork || typeof tx.reconciliationWork !== "object") tx.reconciliationWork = {};
  const work = tx.reconciliationWork;
  if (!work.assignedTo) work.assignedTo = null;
  if (!work.assignedAt) work.assignedAt = null;
  if (!Array.isArray(work.history)) work.history = [];
  if (!Array.isArray(work.exceptions)) work.exceptions = [];
  if (!Array.isArray(work.matches)) work.matches = [];
  if (!work.status) work.status = "pending";
  if (!work.completedAt) work.completedAt = null;
  if (!work.completedBy) work.completedBy = null;
  if (!work.updatedAt) work.updatedAt = null;
  if (!Array.isArray(work.expectedTargets)) work.expectedTargets = [];
  if (!Array.isArray(work.confirmedTargets)) work.confirmedTargets = [];
  if (!Array.isArray(work.waitingTargets)) work.waitingTargets = [];
  if (!work.terminalPath) work.terminalPath = null;
  return tx;
}

function reconciliationWorkEvent(tx, req, event, note, meta = {}) {
  ensureTxReconDefaults(tx);
  const row = {
    id: uuid(),
    at: nowIso(),
    event: String(event || "updated"),
    note: String(note || ""),
    byPhone: req && req.user ? req.user.phone : "system",
    byRole: req && req.user ? req.user.role : "system",
    ...meta,
  };
  tx.reconciliationWork.history.push(row);
  tx.reconciliationWork.updatedAt = row.at;
  tx.reconUpdatedAt = row.at;
  return row;
}

function requireReconciliationOwnership(req, tx) {
  ensureTxReconDefaults(tx);
  if (String(req.user.role || "").toLowerCase() === "admin") return null;
  const owner = String(tx.reconciliationWork.assignedTo || "");
  if (!owner) return "Assign this reconciliation record to yourself before taking action.";
  if (owner !== String(req.user.phone || "")) return `This reconciliation record is assigned to ${owner}.`;
  return null;
}

function openReconciliationExceptions(tx, target) {
  ensureTxReconDefaults(tx);
  return tx.reconciliationWork.exceptions.filter((row) =>
    String(row.status || "open") === "open" &&
    (!target || String(row.target || "") === String(target))
  );
}

function reconciliationRequiredTargets(tx) {
  if (!tx || typeof tx !== "object") return [];
  const targets = [];
  if (String(tx.paymentStatus || "").toLowerCase() === "paid") targets.push("collection");
  if (String((tx.disbursement && tx.disbursement.status) || "").toLowerCase() === "successful") targets.push("payout");
  const refundRequired = financialActions.some((row) =>
    String(row.txId) === String(tx.id) &&
    ["refund","partial_refund","reversal"].includes(String(row.type)) &&
    ["awaiting_reconciliation","reconciled"].includes(String(row.status))
  );
  if (refundRequired) targets.push("refund");
  return targets;
}

function reconciliationLifecycle(tx) {
  if (!tx || typeof tx !== "object") {
    return { expectedTargets: [], terminalPath: null, financeAction: null };
  }
  const txStatus = String(tx.status || "").toLowerCase();
  const payoutStatus = String((tx.disbursement && tx.disbursement.status) || "not_started").toLowerCase();
  const actionIsLive = (row) => !["cancelled","canceled","rejected","voided"].includes(String(row && row.status || "").toLowerCase());
  const refundActions = financialActions.filter((row) =>
    String(row.txId) === String(tx.id) &&
    ["refund","partial_refund","reversal"].includes(String(row.type)) &&
    actionIsLive(row)
  );
  const payoutActions = financialActions.filter((row) =>
    String(row.txId) === String(tx.id) &&
    ["payout","payout_retry"].includes(String(row.type)) &&
    actionIsLive(row)
  );
  const refundExpected = refundActions.length > 0 ||
    ["refund_authorized","refund_executed_pending_reconciliation","refunded","partially_refunded"].includes(txStatus) ||
    !!(tx.refundExecution && String(tx.refundExecution.status || "").toLowerCase() !== "cancelled");
  const payoutExpected = !refundExpected && (
    payoutActions.length > 0 ||
    ["completed","released","seller_paid"].includes(txStatus) ||
    ["pending","successful","failed"].includes(payoutStatus)
  );
  const terminalPath = refundExpected ? "refund" : (payoutExpected ? "payout" : null);
  const expectedTargets = [];
  if (String(tx.paymentStatus || "").toLowerCase() === "paid") expectedTargets.push("collection");
  if (refundExpected && (payoutStatus === "successful" || !!tx.payoutReconciled)) expectedTargets.push("payout");
  if (terminalPath) expectedTargets.push(terminalPath);
  const actions = terminalPath === "refund" ? refundActions : (terminalPath === "payout" ? payoutActions : []);
  const financeAction = actions.slice().sort((a,b) => String(b.updatedAt || b.createdAt || "").localeCompare(String(a.updatedAt || a.createdAt || "")))[0] || null;
  return { expectedTargets, terminalPath, financeAction };
}

function refreshReconciliationWorkState(tx, actorPhone = null) {
  ensureTxReconDefaults(tx);
  const work = tx.reconciliationWork;
  const targets = reconciliationRequiredTargets(tx);
  const lifecycle = reconciliationLifecycle(tx);
  const expectedTargets = lifecycle.expectedTargets;
  const waitingTargets = expectedTargets.filter((target) => !targets.includes(target));
  const openExceptions = openReconciliationExceptions(tx);
  const matched = (target) => target === "collection" ? !!tx.collectionReconciled
    : target === "payout" ? !!tx.payoutReconciled
    : !!tx.refundReconciled;
  const pendingTargets = targets.filter((target) => !matched(target));
  const complete = !!lifecycle.terminalPath && expectedTargets.length > 1 &&
    waitingTargets.length === 0 && expectedTargets.every(matched) && openExceptions.length === 0;
  work.expectedTargets = expectedTargets.slice();
  work.confirmedTargets = targets.slice();
  work.waitingTargets = waitingTargets.slice();
  work.terminalPath = lifecycle.terminalPath;
  if (complete) {
    work.status = "completed";
    work.completedAt = work.completedAt || nowIso();
    work.completedBy = actorPhone || work.completedBy || work.assignedTo || "system";
  } else {
    const financeStatus = String(lifecycle.financeAction && lifecycle.financeAction.status || "").toLowerCase();
    if (openExceptions.length) work.status = "exception";
    else if (pendingTargets.length) work.status = work.assignedTo ? "in_progress" : "pending";
    else if (!expectedTargets.length) work.status = "awaiting_payment";
    else if (!lifecycle.terminalPath) work.status = "awaiting_outcome";
    else if (waitingTargets.length) work.status = financeStatus === "processing" ? "awaiting_partner" : "awaiting_finance";
    else work.status = work.assignedTo ? "in_progress" : "pending";
    work.completedAt = null;
    work.completedBy = null;
  }
  return { targets, expectedTargets, waitingTargets, pendingTargets, terminalPath:lifecycle.terminalPath, complete, openExceptions };
}

function syncRefundCaseAfterAccountsReconciliation(tx, req, reconciled, note, at = nowIso()) {
  if (!tx || !tx.id || !tx.dispute) return null;
  const caseId = `CASE-${tx.id}`;
  const store = globalThis.__tpIssueCaseStore;
  const actions = globalThis.__tpIssueActions;
  const state = store && typeof store.get === "function" ? store.get(caseId) : null;
  if (!state || !Array.isArray(actions)) return null;

  const nextStatus = reconciled ? "resolved" : "refund_executed_pending_reconciliation";
  state.status = nextStatus;
  state.updatedAt = at;
  state.pendingAdminApproval = false;
  state.partnerActionRequired = false;
  state.partnerActionType = null;
  state.outcomeCode = reconciled ? "refund_completed_reconciled" : "refund_reconciliation_reopened";
  state.executedOutcome = reconciled ? "refund" : null;
  state.executedAt = reconciled ? at : null;
  state.closedAt = reconciled ? at : null;

  const entry = {
    id: uuid(),
    caseId,
    txId: tx.id,
    actionType: reconciled ? "accounts_refund_reconciled" : "accounts_refund_reopened",
    policyCode: reconciled ? "ACC-REF-01" : "ACC-REF-02",
    policyLabel: reconciled ? "Refund Reconciled and Case Closed" : "Refund Reconciliation Reopened",
    note: note || (reconciled
      ? "Accounts matched the licensed-partner refund statement and closed the case."
      : "Accounts reopened the refund statement match for correction."),
    actorPhone: req && req.user ? req.user.phone : "system",
    actorRole: req && req.user ? req.user.role : "system",
    timestamp: at,
    nextStatus,
  };
  actions.push(entry);
  if (actions.length > 10000) actions.splice(0, actions.length - 10000);
  dbInsertIssueAction(entry).catch(() => {});
  dbUpsertIssueCase(state).catch(() => {});
  return { caseId, status: nextStatus, entry };
}

async function dbLoadIntoMemory() {
  if (!_pgPool) return;

  // TP75: additive migration; fail database readiness if user loading/migration fails.
  const loadedUsers = await tp75LoadAndMigrateUsers(_pgPool);
  if (loadedUsers.length) {
    users.length = 0;
    for (const user of loadedUsers) users.push(ensureUserKycDefaults(user));
  } else {
    for (const user of users) if(tp75PublicAccount(user) && tp75EnsureMaster(user)) await _pgPool.query('INSERT INTO tutopay_users(phone,data,updated_at) VALUES ($1,$2::jsonb,NOW()) ON CONFLICT (phone) DO NOTHING',[user.phone,JSON.stringify(user)]);
  }

  // Items (seed if empty)
  try {
    const it = await _pgPool.query("SELECT data FROM tutopay_items ORDER BY updated_at ASC");
    if (it.rows && it.rows.length) {
      const loaded = it.rows.map(r => r.data);
      items.length = 0;
      for (const obj of loaded) items.push(obj);
      // Keep nextItemNumber in sync with max code
      const maxCode = loaded
        .map(i => parseInt(String(i.code || i.id || ""), 10))
        .filter(n => Number.isFinite(n))
        .reduce((a,b)=>Math.max(a,b), 0);
      if (maxCode && maxCode >= nextItemNumber) nextItemNumber = maxCode + 1;
    } else {
      // Seed demo items on first run
      for (const item of items) await dbUpsertItem(item);
    }
  } catch (e) {}

  // Transactions
  try {
    const tx = await _pgPool.query("SELECT data FROM tutopay_transactions ORDER BY updated_at ASC");
    if (tx.rows && tx.rows.length) {
      transactions.length = 0;
      for (const r of tx.rows) transactions.push(ensureTxReconDefaults(r.data));
    }
  } catch (e) {}

  // Requests
  try {
    const rq = await _pgPool.query("SELECT data FROM tutopay_requests ORDER BY updated_at ASC");
    if (rq.rows && rq.rows.length) {
      requests.length = 0;
      for (const r of rq.rows) requests.push(r.data);
    }
  } catch (e) {}

  // Audit (keep last 2000 for memory)
  try {
    const a = await _pgPool.query("SELECT data FROM tutopay_audit ORDER BY ts DESC LIMIT 2000");
    if (a.rows && a.rows.length) {
      auditLog.length = 0;
      for (const r of a.rows.reverse()) auditLog.push(r.data);
    }
  } catch (e) {}

  // Ledger (keep last 5000 for memory)
  try {
    const l = await _pgPool.query("SELECT data FROM tutopay_ledger ORDER BY ts DESC LIMIT 5000");
    if (l.rows && l.rows.length) {
      ledgerEntries.length = 0;
      for (const r of l.rows.reverse()) ledgerEntries.push(r.data);
    }
  } catch (e) {}

  // Internal staff mail (keep the most recent 5000 messages in memory).
  try {
    const mail = await _pgPool.query("SELECT data FROM tutopay_staff_messages ORDER BY created_at DESC LIMIT 5000");
    staffMessages.length = 0;
    for (const row of (mail.rows || []).reverse()) {
      if (row && row.data && row.data.id) staffMessages.push(row.data);
    }
  } catch (e) {}

  // Staff task read/acknowledgement state. Tasks themselves remain derived
  // from the authoritative operational records.
  try {
    const taskState = await _pgPool.query("SELECT data FROM tutopay_staff_task_state ORDER BY updated_at DESC LIMIT 10000");
    staffTaskStates.length = 0;
    for (const row of (taskState.rows || []).reverse()) {
      if (row && row.data && row.data.stateId) staffTaskStates.push(row.data);
    }
  } catch (e) {}

  // Staff SLA escalations are operational alerts only. They do not replace
  // case, Finance, Accounts or Compliance workflow state.
  try {
    const slaRows = await _pgPool.query("SELECT data FROM tutopay_staff_sla_escalations ORDER BY updated_at DESC LIMIT 10000");
    staffSlaEscalations.length = 0;
    for (const row of (slaRows.rows || []).reverse()) {
      if (row && row.data && row.data.id) staffSlaEscalations.push(row.data);
    }
  } catch (e) {}

  // Idempotency cache (optional)
  try {
    const idem = await _pgPool.query("SELECT key, request_hash, status_code, response, EXTRACT(EPOCH FROM expires_at)*1000 AS expires_ms FROM tutopay_idempotency WHERE expires_at > NOW()");
    for (const r of idem.rows || []) {
      idempotencyStore.set(r.key, {
        requestHash: r.request_hash,
        statusCode: r.status_code,
        body: r.response,
        createdAt: Date.now(),
        expiresAt: Number(r.expires_ms) || Date.now(),
      });
    }
  } catch (e) {}
  // Ensure optional bootstrap admin exists only when explicitly enabled.
  if (SEED_STAFF_ADMIN) ensureAdminUserSeed();

}


function sessionTokenKey(token) {
  return `sha256:${crypto.createHash("sha256").update(String(token || "")).digest("hex")}`;
}

async function dbUpsertSession(token, sessionObj) {
  if (!_pgPool) return;
  const expiresAtIso = sessionObj && sessionObj.expiresAt ? new Date(sessionObj.expiresAt).toISOString() : null;
  await _pgPool.query(
    `INSERT INTO tutopay_sessions (token, data, expires_at, updated_at)
     VALUES ($1, $2, $3, NOW())
     ON CONFLICT (token) DO UPDATE SET data = EXCLUDED.data, expires_at = EXCLUDED.expires_at, updated_at = NOW()`,
    [sessionTokenKey(token), sessionObj, expiresAtIso]
  );
}

async function dbGetSession(token) {
  if (!_pgPool) return null;
  const hashedToken = sessionTokenKey(token);
  const rawToken = String(token);
  const r = await _pgPool.query(
    `SELECT token, data, expires_at
       FROM tutopay_sessions
      WHERE token = $1 OR token = $2
      ORDER BY CASE WHEN token = $1 THEN 0 ELSE 1 END
      LIMIT 1`,
    [hashedToken, rawToken]
  );
  if (!r.rows || !r.rows.length) return null;
  const row = r.rows[0];
  const data = row.data || null;
  if (!data) return null;
  // normalize expiresAt for runtime checks
  if (row.expires_at) {
    try { data.expiresAt = new Date(row.expires_at).getTime(); } catch(e){}
  }
  if (data.expiresAt && Date.now() > data.expiresAt) {
    await dbDeleteSession(token);
    return null;
  }
  // Transparently migrate sessions created by earlier versions that stored raw bearer tokens.
  if (String(row.token) === rawToken) {
    await dbUpsertSession(token, data);
    await _pgPool.query(`DELETE FROM tutopay_sessions WHERE token = $1`, [rawToken]);
  }
  return data;
}

async function dbDeleteSession(token) {
  if (!_pgPool) return;
  await _pgPool.query(
    `DELETE FROM tutopay_sessions WHERE token = $1 OR token = $2`,
    [sessionTokenKey(token), String(token)]
  );
}

async function dbDeleteExpiredSessions() {
  if (!_pgPool) return 0;
  const result = await _pgPool.query(
    `DELETE FROM tutopay_sessions WHERE expires_at IS NOT NULL AND expires_at <= NOW()`
  );
  return Number(result.rowCount || 0);
}

async function dbUpsertUser(user) {
  if (!dbEnabled()) return;
  const phone = String(user.phone || "").trim();
  if (!phone) return;
  await _pgPool.query(
    `INSERT INTO tutopay_users(phone, data, updated_at)
     VALUES ($1, $2::jsonb, NOW())
     ON CONFLICT (phone) DO UPDATE SET data=EXCLUDED.data, updated_at=NOW()`,
    [phone, JSON.stringify(user)]
  );
}

async function dbUpsertItem(item) {
  if (!dbEnabled()) return;
  const id = String(item.id || "").trim();
  const code = item.code ? String(item.code).trim() : null;
  if (!id) return;
  await _pgPool.query(
    `INSERT INTO tutopay_items(id, code, data, updated_at)
     VALUES ($1, $2, $3::jsonb, NOW())
     ON CONFLICT (id) DO UPDATE SET code=EXCLUDED.code, data=EXCLUDED.data, updated_at=NOW()`,
    [id, code, JSON.stringify(item)]
  );
}

async function dbDeleteItem(id) {
  if (!dbEnabled()) return;
  await _pgPool.query("DELETE FROM tutopay_items WHERE id=$1", [String(id)]);
}

async function dbUpsertTransaction(tx) {
  if (!dbEnabled()) return;
  const id = String(tx.id || "").trim();
  if (!id) return;
  await _pgPool.query(
    `INSERT INTO tutopay_transactions(id, data, updated_at)
     VALUES ($1, $2::jsonb, NOW())
     ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data, updated_at=NOW()`,
    [id, JSON.stringify(tx)]
  );
}

async function dbUpsertRequest(rq) {
  if (!dbEnabled()) return;
  const id = String(rq.id || "").trim();
  if (!id) return;
  await _pgPool.query(
    `INSERT INTO tutopay_requests(id, data, updated_at)
     VALUES ($1, $2::jsonb, NOW())
     ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data, updated_at=NOW()`,
    [id, JSON.stringify(rq)]
  );
}

async function dbInsertAudit(entry) {
  if (!dbEnabled()) return;
  const id = String(entry.id || uuid()).trim();
  const ts = entry.timestamp ? new Date(entry.timestamp) : new Date();
  await _pgPool.query(
    `INSERT INTO tutopay_audit(id, ts, data) VALUES ($1, $2, $3::jsonb)
     ON CONFLICT (id) DO NOTHING`,
    [id, ts, JSON.stringify(entry)]
  );
}

async function dbInsertLedger(entry) {
  if (!dbEnabled()) return;
  const id = String(entry.id || uuid()).trim();
  const ts = entry.timestamp ? new Date(entry.timestamp) : new Date();
  await _pgPool.query(
    `INSERT INTO tutopay_ledger(id, ts, tx_id, event_type, data)
     VALUES ($1, $2, $3, $4, $5::jsonb)
     ON CONFLICT (id) DO NOTHING`,
    [id, ts, entry.txId ? String(entry.txId) : null, entry.eventType || null, JSON.stringify(entry)]
  );
}

async function dbUpsertStaffMessage(message) {
  if (!_pgPool || !message || !message.id) return;
  await _pgPool.query(
    `INSERT INTO tutopay_staff_messages(id, created_at, data)
     VALUES ($1, $2, $3::jsonb)
     ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data`,
    [String(message.id), message.createdAt || nowIso(), JSON.stringify(message)]
  );
}

async function dbUpsertStaffTaskState(state) {
  if (!_pgPool || !state || !state.stateId) return;
  await _pgPool.query(
    `INSERT INTO tutopay_staff_task_state(state_id, staff_phone, task_id, updated_at, data)
     VALUES ($1, $2, $3, $4, $5::jsonb)
     ON CONFLICT (state_id) DO UPDATE SET
       updated_at=EXCLUDED.updated_at,
       data=EXCLUDED.data`,
    [
      String(state.stateId),
      String(state.staffPhone || ""),
      String(state.taskId || ""),
      state.updatedAt || nowIso(),
      JSON.stringify(state),
    ]
  );
}

async function dbUpsertStaffSlaEscalation(escalation) {
  if (!_pgPool || !escalation || !escalation.id) return;
  await _pgPool.query(
    `INSERT INTO tutopay_staff_sla_escalations(id, task_id, status, created_at, updated_at, data)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb)
     ON CONFLICT (id) DO UPDATE SET
       status=EXCLUDED.status,
       updated_at=EXCLUDED.updated_at,
       data=EXCLUDED.data`,
    [
      String(escalation.id),
      String(escalation.taskId || ""),
      String(escalation.status || "open"),
      escalation.createdAt || nowIso(),
      escalation.updatedAt || nowIso(),
      JSON.stringify(escalation),
    ]
  );
}

async function dbLoadFinancialActions() {
  if (!_pgPool) return;
  try {
    const result = await _pgPool.query("SELECT data FROM tutopay_financial_actions ORDER BY created_at ASC");
    financialActions.length = 0;
    for (const row of (result.rows || [])) {
      if (row && row.data && row.data.actionId) financialActions.push(row.data);
    }
  } catch (error) {
    console.warn("[finance] Could not load financial actions:", error && error.message ? error.message : error);
  }
}

async function dbUpsertFinancialAction(action) {
  if (!_pgPool || !action || !action.actionId) return;
  await _pgPool.query(
    `INSERT INTO tutopay_financial_actions(action_id, tx_id, case_id, action_type, status, data, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
     ON CONFLICT (action_id) DO UPDATE SET
       tx_id=EXCLUDED.tx_id,
       case_id=EXCLUDED.case_id,
       action_type=EXCLUDED.action_type,
       status=EXCLUDED.status,
       data=EXCLUDED.data,
       updated_at=EXCLUDED.updated_at`,
    [
      String(action.actionId),
      action.txId ? String(action.txId) : null,
      action.caseId ? String(action.caseId) : null,
      String(action.type || "unknown"),
      String(action.status || "draft"),
      JSON.stringify(action),
      action.createdAt || nowIso(),
      action.updatedAt || nowIso(),
    ]
  );
}


async function dbUpsertIssueCase(caseObj) {
  if (!dbEnabled()) return;
  const caseId = String(caseObj.caseId || caseObj.case_id || "").trim();
  if (!caseId) return;
  const txId = caseObj.txId ? String(caseObj.txId) : (caseObj.tx_id ? String(caseObj.tx_id) : null);
  await _pgPool.query(
    `INSERT INTO tutopay_issue_cases(case_id, tx_id, data, updated_at)
     VALUES ($1, $2, $3::jsonb, NOW())
     ON CONFLICT (case_id) DO UPDATE SET tx_id=EXCLUDED.tx_id, data=EXCLUDED.data, updated_at=NOW()`,
    [caseId, txId, JSON.stringify(caseObj)]
  );
}

async function dbInsertIssueAction(actionObj) {
  if (!dbEnabled()) return;
  const id = String(actionObj.id || uuid()).trim();
  const ts = actionObj.timestamp ? new Date(actionObj.timestamp) : new Date();
  const caseId = actionObj.caseId ? String(actionObj.caseId) : null;
  const txId = actionObj.txId ? String(actionObj.txId) : null;
  await _pgPool.query(
    `INSERT INTO tutopay_issue_actions(id, ts, case_id, tx_id, action_type, policy_code, data)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
     ON CONFLICT (id) DO NOTHING`,
    [id, ts, caseId, txId, actionObj.actionType || null, actionObj.policyCode || null, JSON.stringify(actionObj)]
  );
}

async function dbInsertIncident(incidentObj) {
  if (!dbEnabled()) return;
  const id = String(incidentObj.id || uuid()).trim();
  const ts = incidentObj.createdAt ? new Date(incidentObj.createdAt) : new Date();
  await _pgPool.query(
    `INSERT INTO tutopay_incidents(id, ts, data) VALUES ($1, $2, $3::jsonb)
     ON CONFLICT (id) DO UPDATE SET ts=EXCLUDED.ts, data=EXCLUDED.data`,
    [id, ts, JSON.stringify(incidentObj)]
  );
}

async function dbLoadOpsIntoMemory() {
  if (!dbEnabled()) return;
  // Ensure globals exist (created by Step6/7 IIFE)
  const caseStore = globalThis.__tpIssueCaseStore;
  const actionsArr = globalThis.__tpIssueActions;
  const incidentsArr = globalThis.__tpComplianceIncidents;

  try {
    const ic = await _pgPool.query("SELECT data FROM tutopay_issue_cases ORDER BY updated_at DESC LIMIT 5000");
    if (caseStore && typeof caseStore.set === 'function') {
      for (const r of (ic.rows || [])) {
        const d = r.data;
        if (d && (d.caseId || d.case_id)) caseStore.set(String(d.caseId || d.case_id), d);
      }
    }
  } catch(e){}

  try {
    const ia = await _pgPool.query("SELECT data FROM tutopay_issue_actions ORDER BY ts DESC LIMIT 10000");
    if (Array.isArray(actionsArr)) {
      actionsArr.length = 0;
      for (const r of (ia.rows || [])) actionsArr.push(r.data);
    }
  } catch(e){}

  try {
    const inc = await _pgPool.query("SELECT data FROM tutopay_incidents ORDER BY ts DESC LIMIT 5000");
    if (Array.isArray(incidentsArr)) {
      incidentsArr.length = 0;
      for (const r of (inc.rows || [])) incidentsArr.push(r.data);
    }
  } catch(e){}
}


async function dbIdemGet(key) {
  if (!dbEnabled()) return null;
  const r = await _pgPool.query("SELECT request_hash, status_code, response FROM tutopay_idempotency WHERE key=$1 AND expires_at > NOW()", [key]);
  return r.rows && r.rows[0] ? r.rows[0] : null;
}

async function dbIdemSet(key, requestHash, statusCode, response, ttlMs) {
  if (!dbEnabled()) return;
  const expiresAt = new Date(Date.now() + (ttlMs || 30*60*1000));
  await _pgPool.query(
    `INSERT INTO tutopay_idempotency(key, request_hash, status_code, response, expires_at)
     VALUES ($1, $2, $3, $4::jsonb, $5)
     ON CONFLICT (key) DO UPDATE SET request_hash=EXCLUDED.request_hash, status_code=EXCLUDED.status_code, response=EXCLUDED.response, expires_at=EXCLUDED.expires_at`,
    [key, requestHash, statusCode || 200, JSON.stringify(response), expiresAt]
  );
}



function hasLedgerEvent(txId, eventType, reference) {
  return ledgerEntries.some((e) =>
    String(e.txId || "") === String(txId || "") &&
    String(e.eventType || "") === String(eventType || "") &&
    (reference == null || String(e.reference || "") === String(reference || ""))
  );
}

function recordLedger(req, tx, eventType, opts = {}) {
  if (!tx || !tx.id) return null;
  ensureTxReconDefaults(tx);
  const ref = opts.reference || opts.paymentRef || opts.referenceId || null;
  if (opts.dedupe !== false && hasLedgerEvent(tx.id, eventType, ref)) return null;

  const entry = {
    id: uuid(),
    timestamp: nowIso(),
    txId: tx.id,
    eventType,
    amount: Number(opts.amount != null ? opts.amount : tx.amount || 0) || 0,
    currency: String(opts.currency || tx.currency || process.env.MOMO_CURRENCY || "ZMW"),
    actorPhone: (req && req.user && req.user.phone) || opts.actorPhone || "system",
    actorRole: (req && req.user && req.user.role) || opts.actorRole || "system",
    fromPhone: tx.fromPhone || null,
    toPhone: tx.toPhone || null,
    statusSnapshot: {
      txStatus: tx.status || null,
      paymentStatus: tx.paymentStatus || null,
      disputeActive: !!tx.disputeActive,
    },
    reference: ref,
    provider: opts.provider || tx.paymentProvider || null,
    notes: opts.notes || null,
    meta: opts.meta || {},
  };

  ledgerEntries.push(entry);
  if (ledgerEntries.length > 10000) ledgerEntries.splice(0, ledgerEntries.length - 10000);

  tx.reconUpdatedAt = nowIso();
  if (dbEnabled()) { dbInsertLedger(entry).catch(() => {}); }
  return entry;
}

function logAudit(req, eventType, details = {}) {
  const entry = {
    id: uuid(),
    timestamp: nowIso(),
    ip: req.ip,
    userPhone: null,
    userRole: null,
    eventType,
    details,
  };

  // If authenticated, use req.user
  if (req.user) {
    entry.userPhone = req.user.phone;
    entry.userRole = req.user.role;
    if(req.user.masterAccountId) { entry.masterAccountId=req.user.masterAccountId; entry.actorAccountRole=req.user.accountRole||req.user.role; entry.roleProfileId=req.user.roleProfileId; }
  } else if (req.body && req.body.phone) {
    // for unauthenticated events like login
    entry.userPhone = String(req.body.phone).trim();
  }

  auditLog.push(entry);
  // persist audit log
  if (dbEnabled()) { dbInsertAudit(entry).catch(() => {}); }

  // keep only last 1000 entries in memory
  if (auditLog.length > 1000) {
    auditLog.shift();
  }
}

/**
 * Simple demo OTP store
 * Map of otpId -> { code, userPhone, purpose, txId, expiresAt, used }
 */
const otps = new Map();
const OTP_TTL_MS = 5 * 60 * 1000; // 5 minutes

function generateOtpCode() {
  // 6-digit numeric
  return String(Math.floor(100000 + Math.random() * 900000));
}


// -------- Profile helpers (for cross-device seller name/logo) --------
function _isNonEmptyStr(x) { return typeof x === "string" && x.trim().length > 0; }

function normalizePublicProfile(rawProfile, phone) {
  const src = rawProfile || {};
  const phoneSafe = String(phone || '').trim();

  // Accept both *DataUrl and legacy *Url fields.
  const selfieCandidate = src.selfieDataUrl || (typeof src.selfieUrl === 'string' && src.selfieUrl.startsWith('data:image') ? src.selfieUrl : '');
  const logoCandidate = src.logoDataUrl || (typeof src.logoUrl === 'string' && src.logoUrl.startsWith('data:image') ? src.logoUrl : '');

  // Keep data URLs as the primary storage format for demo reliability (works across devices without relying on /uploads persistence).
  const selfieDataUrl = typeof selfieCandidate === 'string' ? selfieCandidate : '';
  const logoDataUrl = typeof logoCandidate === 'string' ? logoCandidate : '';

  // Backward-compatible fields (some frontends look for selfieUrl/logoUrl).
  // If they aren't true URLs, we just mirror the data URL.
  const selfieUrl = (typeof src.selfieUrl === 'string' && src.selfieUrl && !src.selfieUrl.startsWith('data:image')) ? src.selfieUrl : selfieDataUrl;
  const logoUrl = (typeof src.logoUrl === 'string' && src.logoUrl && !src.logoUrl.startsWith('data:image')) ? src.logoUrl : logoDataUrl;

  const firstName = String(src.firstName || '').trim();
  const lastName = String(src.lastName || '').trim();
  const fullName = String(src.fullName || [firstName, lastName].filter(Boolean).join(' ') || '').trim();
  const displayName = String(src.displayName || fullName || firstName || '').trim();
  const businessName = String(src.businessName || '').trim();
  const email = String(src.email || '').trim();
  const accountKind = String(src.accountKind || '').trim();
  const serviceCategory = String(src.serviceCategory || '').trim();
  const serviceDeliveryMode = String(src.serviceDeliveryMode || '').trim();
  const serviceArea = String(src.serviceArea || '').trim();
  const servicePolicyAccepted = !!src.servicePolicyAccepted;
  const serviceProviderKind = ['individual','company'].includes(String(src.serviceProviderKind || '').trim().toLowerCase())
    ? String(src.serviceProviderKind).trim().toLowerCase()
    : (String(src.accountKind || '').trim().toLowerCase() === 'company' ? 'company' : 'individual');
  const serviceMultiStreamEnabled = src.serviceMultiStreamEnabled === true;

  // Normalize older alias field names.
  return { phone: phoneSafe, firstName, lastName, fullName, displayName, businessName, email, accountKind, serviceCategory, serviceDeliveryMode, serviceArea, servicePolicyAccepted, serviceProviderKind, serviceMultiStreamEnabled, selfieDataUrl, logoDataUrl, selfieUrl, logoUrl };
}

function publicProfileResponseForUser(user) {
  const phone = user && user.phone ? String(user.phone).trim() : "";
  const prof = user && user.profile ? normalizePublicProfile(user.profile, phone) : normalizePublicProfile({}, phone);
  const avatarUrl = prof.logoDataUrl || prof.selfieDataUrl || "";
  return {
    profile: prof,
    // Convenience fields for existing frontend code (non-breaking)
    displayName: prof.displayName,
    businessName: prof.businessName,
    avatarUrl,
    serviceReliability: typeof globalThis.__tpServiceReliabilityForProvider === "function" ? globalThis.__tpServiceReliabilityForProvider(phone) : null,
  };
}

// -------- Simple in-memory users & sessions (demo only) --------
const users = []; // { id, phone, role, pinHash, kycLevel, kycStatus, ... }
const sessions = new Map(); // token -> { id, phone, role, kycLevel, kycStatus, expiresAt }
const loginAttempts = new Map(); // phone -> { count, firstAt, lockedUntil }

const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS || (12 * 60 * 60 * 1000)); // 12h
const LOGIN_WINDOW_MS = Number(process.env.LOGIN_WINDOW_MS || (15 * 60 * 1000)); // 15m
const LOGIN_LOCK_MS = Number(process.env.LOGIN_LOCK_MS || (15 * 60 * 1000)); // 15m
const LOGIN_MAX_ATTEMPTS = Number(process.env.LOGIN_MAX_ATTEMPTS || 5);

function legacyHashPin(pin) {
  return crypto.createHash("sha256").update(String(pin)).digest("hex");
}

function hashPin(pin) {
  // Stronger PIN hashing using scrypt with per-user random salt.
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(String(pin), salt, 32);
  return `s2$${salt.toString("hex")}$${derived.toString("hex")}`;
}

function verifyPin(pin, storedHash) {
  if (!storedHash) return false;
  const val = String(storedHash);
  // Backward compatibility for old SHA-256 demo hashes
  if (!val.startsWith("s2$")) return legacyHashPin(pin) === val;

  const parts = val.split("$");
  if (parts.length !== 3) return false;
  const saltHex = parts[1];
  const hashHex = parts[2];
  const salt = Buffer.from(saltHex, "hex");
  const expected = Buffer.from(hashHex, "hex");
  const derived = crypto.scryptSync(String(pin), salt, expected.length);
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function pinHashNeedsUpgrade(storedHash) {
  return !String(storedHash || "").startsWith("s2$");
}

function getLoginAttemptState(phone) {
  const key = String(phone || "").trim();
  if (!key) return null;
  const now = Date.now();
  let state = loginAttempts.get(key);
  if (!state) return null;
  if (state.lockedUntil && now >= state.lockedUntil) {
    loginAttempts.delete(key);
    return null;
  }
  if (state.firstAt && now - state.firstAt > LOGIN_WINDOW_MS && !state.lockedUntil) {
    loginAttempts.delete(key);
    return null;
  }
  return state;
}

function recordLoginFailure(phone) {
  const key = String(phone || "").trim();
  if (!key) return null;
  const now = Date.now();
  let state = getLoginAttemptState(key);
  if (!state) state = { count: 0, firstAt: now, lockedUntil: 0 };
  if (!state.firstAt || now - state.firstAt > LOGIN_WINDOW_MS) {
    state.count = 0;
    state.firstAt = now;
    state.lockedUntil = 0;
  }
  state.count += 1;
  if (state.count >= LOGIN_MAX_ATTEMPTS) {
    state.lockedUntil = now + LOGIN_LOCK_MS;
  }
  loginAttempts.set(key, state);
  return state;
}

function clearLoginFailures(phone) {
  const key = String(phone || "").trim();
  if (key) loginAttempts.delete(key);
}

setInterval(() => {
  const now = Date.now();
  for (const [tok, sess] of sessions.entries()) {
    if (!sess || (sess.expiresAt && now > sess.expiresAt)) sessions.delete(tok);
  }
  for (const [phone, state] of loginAttempts.entries()) {
    if (!state) { loginAttempts.delete(phone); continue; }
    if (state.lockedUntil && now >= state.lockedUntil) { loginAttempts.delete(phone); continue; }
    if ((!state.lockedUntil) && state.firstAt && (now - state.firstAt > LOGIN_WINDOW_MS)) loginAttempts.delete(phone);
  }
  if (dbEnabled()) dbDeleteExpiredSessions().catch(() => {});
}, 60 * 1000).unref?.();


function tpAuthDigits(v) {
  return String(v == null ? '' : v).replace(/\D/g, '');
}
function tpAuthLocalPhone(v) {
  let d = tpAuthDigits(v);
  // Normalize standard +26097... and older +260097... records to local 097... format.
  if (d.length === 13 && d.startsWith('2600')) d = d.slice(3);
  else if (d.length === 12 && d.startsWith('260')) d = '0' + d.slice(3);
  return d;
}
function tpRequestPhoneMatches(a, b) {
  const left = tpAuthLocalPhone(a);
  const right = tpAuthLocalPhone(b);
  return left && right ? left === right : String(a || '').trim() === String(b || '').trim();
}
function tpAuthStrictTen(v) {
  const d = tpAuthDigits(v);
  return d.length === 10 ? d : '';
}
function findUserByPhone(phone) {
  const want = tpAuthLocalPhone(phone);
  return users.find((u) => {
    if (!u) return false;
    return String(u.phone || '') === String(phone || '') || tpAuthLocalPhone(u.phone) === want;
  });
}
// ===== TP75: additive public master-account foundation (no role switching yet) =====
function tp75PublicRole(role) {
  return ['buyer','seller','service_provider'].includes(String(role || ''));
}
function tp75PublicAccount(user) {
  return !!user && tp75PublicRole(user.role) && !user.staffAccount && !user.permissions?.internalAccess;
}
function tp75CanonicalPhone(value) {
  const p = tpAuthLocalPhone(value);
  return /^0\d{9}$/.test(p) ? p : null;
}
function tp75IdentityId(user) {
  return String(user?.masterAccount?.id || user?.id || '').trim();
}
const tp75StorageReview = new WeakSet();
function tp75Conflict(user, population = users, storagePhone = user?.phone) {
  if (!tp75PublicAccount(user)) return 'not_public';
  if(tp75StorageReview.has(user)) return 'phone_record_review';
  const phone = tp75CanonicalPhone(user.phone), key = tp75CanonicalPhone(storagePhone), id = tp75IdentityId(user);
  if (!phone || phone !== key || String(storagePhone) !== String(user.phone)) return 'phone_record_review';
  if (population.some(other => other !== user && tp75CanonicalPhone(other?.phone) === phone)) return 'duplicate_phone';
  if (id && population.some(other => other !== user && tp75IdentityId(other) === id)) return 'duplicate_identity';
  if (user.masterAccount) {
    const m=user.masterAccount;
    if(m.schemaVersion!==1 || typeof m.id!=='string' || !m.id.trim() || m.primaryRole!==user.role || !m.roles || Object.keys(m.roles).length!==3 || ['buyer','seller','service_provider'].some(role=>m.roles[role]?.id!==`${m.id}:${role}` || !(m.roles[role]?.status==='active' && (role===user.role || (m.roles[role]?.profileSource==='tp76_onboarding' && m.roles[role]?.profile && typeof m.roles[role].profile==='object')) || (role!==user.role && m.roles[role]?.status==='setup_required'))))return 'identity_record_review';
  }
  return '';
}
function tp75NewMaster(user) {
  const id = String(user.id || '').trim() || uuid();
  const roles = {};
  for (const role of ['buyer','seller','service_provider']) {
    roles[role] = { id: `${id}:${role}`, status: role === user.role ? 'active' : 'setup_required', profileSource: role === user.role ? 'existing_profile' : null };
  }
  return { schemaVersion:1, id, primaryRole:user.role, createdAt:nowIso(), roles };
}
function tp75EnsureMaster(user, population = users) {
  if (tp75Conflict(user, population)) return null;
  if (!user.masterAccount) user.masterAccount = tp75NewMaster(user);
  return user.masterAccount;
}
function tp75AccountView(user, population = users, activeRole = user?.role) {
  if (!tp75PublicAccount(user)) return null;
  const conflict = tp75Conflict(user,population), master = user.masterAccount;
  if (conflict || !master) return { schemaVersion:1, status:'review_required', reason:conflict || 'migration_pending', activeRole:user.role, switchingEnabled:false };
  return { schemaVersion:1, status:'ready', accountId:master.id, phone:tp75CanonicalPhone(user.phone), activeRole, switchingEnabled:tp76Enabled(),
    roles:['buyer','seller','service_provider'].map(role => ({ role, profileId:master.roles[role].id, status:master.roles[role].status })) };
}
// TP76: sandbox-only role activation. The original user.role and identity stay immutable.
function tp76Enabled(){return dbEnabled() && ['demo','mtn_sandbox'].includes(PAYMENTS_MODE) && String(process.env.TP76_ROLE_SWITCHING||'true').toLowerCase()!=='false';}
function tp76CanUse(user,role){return !user?.disabled&&tp75PublicAccount(user)&&!tp75Conflict(user)&&!!user.masterAccount&&tp75PublicRole(role)&&user.masterAccount.roles[role]?.status==='active';}
function tp76Role(req){return req.user?.accountRole||req.user?.role;}
function tp76Profile(user,role){
  const base=normalizePublicProfile(user.profile||{},user.phone), extra=user.masterAccount?.roles?.[role]?.profile;
  if(!extra)return base;
  const p={...base,...extra};
  if(role==='service_provider')p.serviceMultiStreamEnabled=!!base.serviceMultiStreamEnabled;
  return normalizePublicProfile(p,user.phone);
}
function tp76Kyc(user,role){return role===user.role?getEffectiveKycLevel(user):'basic';}
function tp76ProviderRole(user){return user?.role==='seller'&&!tp76CanUse(user,'service_provider')?'seller':'service_provider';}
function tp76SellerRole(user){return user?.role==='service_provider'&&!tp76CanUse(user,'seller')?'service_provider':'seller';}
function tp76IsService(record){return !!(record?.serviceBookingId||record?.providerPhone||String(record?.listingType||record?.requestType||record?.itemSnapshot?.listingType||'').toLowerCase()==='service'||(record?.itemCode&&String(findItem(record.itemCode)?.listingType||'').toLowerCase()==='service'));}
function tp76OwnRole(user,record,kind){
  if(!record||!user)return null;
  if(kind==='item')return tpRequestPhoneMatches(user.phone,record.sellerPhone)?(tp76IsService(record)?tp76ProviderRole(user):tp76SellerRole(user)):null;
  if(tpRequestPhoneMatches(user.phone,record.buyerPhone||record.fromPhone))return 'buyer';
  if(tpRequestPhoneMatches(user.phone,record.providerPhone||record.toPhone||record.sellerPhone))return tp76IsService(record)?tp76ProviderRole(user):tp76SellerRole(user);
  return null;
}
function tp76MultiAccount(user){return tp76Enabled()&&tp75PublicAccount(user)&&!tp75Conflict(user)&&Object.values(user.masterAccount?.roles||{}).filter(r=>r.status==='active').length>1;}
function tp76Visible(req,record,kind){const u=findUserByPhone(req.user.phone);return !tp76MultiAccount(u)||tp76OwnRole(u,record,kind)===tp76Role(req);}
function tp76Guard(req,user){
  if(!tp76MultiAccount(user))return '';
  const role=tp76Role(req),path=String(req.path||''),method=String(req.method||'GET').toUpperCase(),write=!['GET','HEAD','OPTIONS'].includes(method);
  const denied='Switch to the appropriate commercial console for this action.';
  if(write&&/^\/api\/(?:tp25\/items|items)$/.test(path))return role==='seller' ? '' : denied;
  if(write&&path==='/api/tp54/services')return role==='service_provider'||tp76ProviderRole(user)===role?'':denied;
  if((/\/api\/services\/streams(?:\/|$)/.test(path)||/\/api\/services\/provider-review/.test(path)))return tp76ProviderRole(user)===role?'':denied;
  let m=path.match(/^\/api\/transactions\/([^/]+)/);if(m){const t=transactions.find(x=>String(x.id)===m[1]);if(t&&tp76OwnRole(user,t)!==role)return denied;}
  m=path.match(/^\/api\/requests\/([^/]+)/);if(m){const r=requests.find(x=>String(x.id)===m[1]);if(r&&tp76OwnRole(user,r)!==role)return denied;}
  m=path.match(/^\/api\/services\/bookings\/([^/]+)/);if(m){const b=globalThis.__tp65ClassicEngine?.bookings.find(x=>String(x.id)===m[1])||requests.find(x=>String(x.serviceBookingId||x.id)===m[1]);if(b&&tp76OwnRole(user,b)!==role)return denied;if(write&&/\/(?:rating|buyer-response|payment-transaction(?:-v062)?|payment-prepare-v06[01])$/.test(path)&&role!=='buyer')return denied;if(write&&/\/respond$/.test(path)&&role!==tp76ProviderRole(user))return denied;}
  m=path.match(/^\/api\/(?:tp24\/|tp72\/|tp74\/)?(?:items|services)\/([^/]+)\/(?:pricing(?:-live)?|delivery|streams|availability|location-pin)$/);if(write&&m){const item=findItem(m[1])||items.find(x=>String(x.id)===m[1]);if(item&&tp76OwnRole(user,item,'item')!==role)return denied;}
  m=path.match(/^\/api\/archive\/([^/]+)\/([^/]+)/);if(write&&m){const list=['transaction','tx'].includes(m[1])?transactions:['request','reply'].includes(m[1])?requests:items;const r=list.find(x=>String(x.id)===m[2]||String(x.code)===m[2]);if(r&&tp76OwnRole(user,r,list===items?'item':'record')!==role)return denied;}
  if(write&&path==='/api/items/bulk-pricing')return denied; // legacy bulk endpoint is not role-scoped
  if(write&&/^\/api\/kyc\/(submit|reply)$/.test(path)&&role!==user.role)return 'Use your original console for identity verification; role-specific commercial review is not yet available.';
  return '';
}
function tp76UserResponse(user,role,token){const p=tp76Profile(user,role);return {token,user:{id:user.id,phone:user.phone,role,profile:p,displayName:p.displayName,firstName:p.firstName,businessName:p.businessName,kycLevel:tp76Kyc(user,role),masterAccount:tp75AccountView(user,users,role)}};}
const tp76Busy=new Set();
async function tp76Activate(user,role,body){
  if(!tp76Enabled()||!tp75PublicAccount(user)||tp75Conflict(user)||!user.masterAccount)throw Error('Account switching requires a ready sandbox master account.');
  if(!tp75PublicRole(role))throw Error('Choose a public commercial role.');
  if(tp76CanUse(user,role))return;
  if(body.accepted!==true)throw Error('Accept the role-specific marketplace obligations.');
  const base=user.profile||{}, name=String(body.businessName||'').trim(), kind=String(body.accountKind||'');
  if(role!=='buyer'&&(!['individual','company'].includes(kind)||name.length<2||name.length>100))throw Error('Enter a business or trading name and ownership type.');
  const profile={businessName:role==='buyer'?'':name,accountKind:role==='buyer'?'':kind};
  if(role==='service_provider'){
    if(!['single','streams'].includes(body.capacity)||typeof body.serviceCategory!=='string'||body.serviceCategory.trim().length<2||body.serviceCategory.length>100||typeof body.serviceArea!=='string'||body.serviceArea.trim().length<2||body.serviceArea.length>120)throw Error('Enter your service category, area and delivery capacity.');
    Object.assign(profile,{serviceCategory:body.serviceCategory.trim(),serviceArea:body.serviceArea.trim(),serviceProviderKind:kind,servicePolicyAccepted:true});
  }
  const master=JSON.parse(JSON.stringify(user.masterAccount));master.roles[role]={...master.roles[role],status:'active',profileSource:'tp76_onboarding',profile,activatedAt:nowIso()};
  // Existing legacy service streams must retain their capacity settings.
  const mode=role==='service_provider'?!!base.serviceMultiStreamEnabled||body.capacity==='streams':!!base.serviceMultiStreamEnabled;
  const result=await _pgPool.query("UPDATE tutopay_users SET data=jsonb_set(jsonb_set(data,'{masterAccount}',$2::jsonb,true),'{profile}',COALESCE(data->'profile','{}'::jsonb)||$3::jsonb,true),updated_at=NOW() WHERE phone=$1 AND data->'masterAccount'=$4::jsonb AND COALESCE(data->>'disabled','false')<>'true' RETURNING phone",[user.phone,JSON.stringify(master),JSON.stringify(role==='service_provider'?{serviceMultiStreamEnabled:mode}:{}),JSON.stringify(user.masterAccount)]);
  if(!result.rows?.length)throw Error('Account changed. Refresh or sign in again.');
  user.masterAccount=master;if(role==='service_provider')user.profile={...base,serviceMultiStreamEnabled:mode};
}
function tp75SameAccount(a,b,population=users) {
  if (!a || !b) return false;
  if (tpRequestPhoneMatches(a,b)) return true;
  const lookup = phone => population.find(u => tpRequestPhoneMatches(u?.phone,phone));
  const left=lookup(a),right=lookup(b);
  const id=tp75IdentityId(left);
  return !!(left && right && id && id === tp75IdentityId(right));
}
async function tp75LoadAndMigrateUsers(pool) {
  const conn=await pool.connect();
  try {
    await conn.query('BEGIN');
    const result=await conn.query('SELECT phone, data FROM tutopay_users ORDER BY phone FOR UPDATE');
    const population=result.rows.map(row=>row.data);
    let migrated=0, review=0;
    for (let i=0;i<population.length;i++) {
      const user=population[i];
      if (!tp75PublicAccount(user)) continue;
      if(String(result.rows[i].phone)!==String(user.phone))tp75StorageReview.add(user);
      if (tp75Conflict(user,population,result.rows[i].phone)) { review++; continue; }
      if (!user.masterAccount) {
        const master=tp75NewMaster(user);
        await conn.query("UPDATE tutopay_users SET data=jsonb_set(data, '{masterAccount}', $2::jsonb, true) WHERE phone=$1",[result.rows[i].phone,JSON.stringify(master)]);
        user.masterAccount=master; migrated++;
      }
    }
    await conn.query('COMMIT');
    console.log(`[TP75] master-account migration: ${migrated} added; ${review} require review`);
    return population;
  } catch(e) { try { await conn.query('ROLLBACK'); } catch(_) {} throw e; }
  finally { conn.release(); }
}
async function tp75InsertNewUser(user) {
  if (!dbEnabled()) return;
  // Insert-only, never overwrite another registration or credentials on conflict.
  await _pgPool.query('INSERT INTO tutopay_users(phone,data,updated_at) VALUES ($1,$2::jsonb,NOW())',[user.phone,JSON.stringify(user)]);
}

function ensureUserKycDefaults(user) {
  if (!user || typeof user !== "object") return user;
  if (!user.kycLevel) user.kycLevel = (user.role === "admin" ? "admin" : "basic");
  if (!user.kycStatus) user.kycStatus = (user.role === "admin" ? "verified" : "unsubmitted");
  if (!user.kycHistory) user.kycHistory = [];
  return user;
}


function ensureKycThreadDefaults(user) {
  if (!user || typeof user !== "object") return user;
  if (!Array.isArray(user.kycThread)) user.kycThread = [];
  return user;
}

function kycAttachmentEntriesFromProfile(profile) {
  const p = profile && typeof profile === "object" ? profile : {};
  const specs = [
    ["idFrontUrl", "ID Front"],
    ["idBackUrl", "ID Back"],
    ["passportUrl", "Passport"],
    ["selfieUrl", "Selfie"],
    ["proofOfAddressUrl", "Proof of Address"],
    ["businessCertUrl", "Business Certificate"],
  ];
  return specs
    .map(([key, label]) => {
      const url = typeof p[key] === "string" ? p[key].trim() : "";
      return url ? { key, label, url } : null;
    })
    .filter(Boolean);
}

function sanitizeKycThread(thread) {
  return (Array.isArray(thread) ? thread : []).map((m) => ({
    id: m && m.id ? String(m.id) : uuid(),
    at: m && m.at ? String(m.at) : nowIso(),
    byRole: m && m.byRole ? String(m.byRole) : "user",
    byPhone: m && m.byPhone ? String(m.byPhone) : "",
    message: m && m.message ? String(m.message) : "",
    attachments: Array.isArray(m && m.attachments) ? m.attachments.filter(Boolean) : [],
    statusAfter: m && m.statusAfter ? String(m.statusAfter) : null,
  }));
}

function pushKycThreadMessage(user, msg) {
  ensureKycThreadDefaults(user);
  const clean = sanitizeKycThread([msg])[0];
  user.kycThread.push(clean);
  if (user.kycThread.length > 100) user.kycThread.splice(0, user.kycThread.length - 100);
  return clean;
}

function getEffectiveKycLevel(user) {
  if (!user) return "basic";
  if (user.role === "admin") return "admin";
  if (String(user.kycStatus || "").toLowerCase() !== "verified") return "basic";
  return user.kycLevel || "basic";
}

// KYC documents use the same proven multipart/storage path as dispute evidence.
// Keep the field map in one place so the initial submission and later replies
// cannot drift into incompatible upload contracts.
const KYC_UPLOAD_FIELD_SPECS = [
  ["idFront", "idFrontUrl", "id-front"],
  ["idBack", "idBackUrl", "id-back"],
  ["passport", "passportUrl", "passport"],
  ["selfie", "selfieUrl", "selfie"],
  ["proofOfAddress", "proofOfAddressUrl", "proof-address"],
  ["businessCert", "businessCertUrl", "business-cert"],
];

const receiveKycUploadFields = (req, res, next) => {
  disputeUpload.fields(KYC_UPLOAD_FIELD_SPECS.map(([name]) => ({ name, maxCount:1 })))(req, res, (err) => {
    if (!err) return next();
    if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({ error:"Each KYC file must be 10 MB or smaller." });
    }
    return res.status(400).json({ error:err.message || "KYC file upload failed." });
  });
};

function cleanupKycMultipartFiles(files) {
  for (const rows of Object.values(files || {})) {
    for (const file of (Array.isArray(rows) ? rows : [])) removeTemporaryUpload(file && file.path);
  }
}

async function persistKycMultipartFiles(files) {
  const docs = {};
  for (const [fieldName, destinationKey, prefix] of KYC_UPLOAD_FIELD_SPECS) {
    const file = files && Array.isArray(files[fieldName]) ? files[fieldName][0] : null;
    if (!file) continue;
    const mime = String(file.mimetype || "").toLowerCase();
    if (!(mime.startsWith("image/") || mime === "application/pdf" || mime === "application/octet-stream")) {
      removeTemporaryUpload(file.path);
      const error = new Error(`${file.originalname || "KYC document"} must be an image or PDF.`);
      error.statusCode = 415;
      throw error;
    }
    const stored = await persistEvidenceUpload(file, { folder:"tutopay/kyc", prefix });
    docs[destinationKey] = stored.finalUrl;
  }
  return docs;
}


function ensureAdminUserSeed() {
  // Optional staff/admin bootstrap for controlled environments only.
  const adminPhone = String(DEMO_ADMIN_PHONE || "").trim();
  if (!SEED_STAFF_ADMIN || !adminPhone || !DEMO_ADMIN_PIN) return;
  let admin = users.find((u) => u && String(u.phone).trim() === adminPhone && u.role === "admin");
  if (!admin) {
    if (findUserByPhone(adminPhone)) { console.error('[AUTH] Admin seed phone already belongs to another account; seed skipped.'); return; }
    admin = {
      id: uuid(),
      phone: adminPhone,
      role: "admin",
      pinHash: hashPin(DEMO_ADMIN_PIN),
      kycLevel: "admin",
      kycStatus: "verified",
      disabled: false,
    };
    users.push(admin);
  } else {
    // Keep PIN in sync only with explicit environment bootstrap values.
    admin.pinHash = hashPin(DEMO_ADMIN_PIN);
    admin.kycLevel = "admin";
    admin.kycStatus = "verified";
    if (admin.disabled) admin.disabled = false;
  }

  // Persist if DB is enabled
  if (dbEnabled()) {
    dbUpsertUser(admin).catch(() => {});
  }
}

// Optional seeded accounts are disabled by default in Partner Demo v1.
if (SEED_DEMO_USERS) {
  users.push({
    id: uuid(),
    phone: "0977123456",
    role: "buyer",
    pinHash: hashPin("1111"),
    kycLevel: "basic",
    kycStatus: "unsubmitted",
  });

  users.push({
    id: uuid(),
    phone: "0977234567",
    role: "seller",
    pinHash: hashPin("2222"),
    kycLevel: "basic",
    kycStatus: "unsubmitted",
  });
}

if (SEED_STAFF_ADMIN) ensureAdminUserSeed();

function queryExportTokenAllowed(req) {
  if (String(req.method || "").toUpperCase() !== "GET") return false;
  const path = String(req.path || "").toLowerCase();
  return path.endsWith(".csv") ||
    path.endsWith(".txt") ||
    /\/export(?:\/|$)/.test(path);
}

// Auth middleware
async function requireAuth(req, res, next) {
  const auth = req.headers.authorization || "";
  const parts = auth.split(" ");
  let token = parts.length === 2 && parts[0] === "Bearer" ? parts[1] : null;
  // Only explicit read-only download/export endpoints may use a query token.
  if (!token && queryExportTokenAllowed(req)) {
    const q = req.query || {};
    token = q.export_token ? String(q.export_token) : null;
  }

  
  // If running multiple instances, the in-memory session map may not have the token.
  // Fallback to Postgres-backed sessions for consistency across instances.
  if (token && !sessions.has(token) && dbEnabled()) {
    try {
      const s = await dbGetSession(token);
      if (s) sessions.set(token, s);
    } catch (e) {
      // ignore DB lookup errors; will fail auth below
    }
  }

if (!token || !sessions.has(token)) {
    return res.status(401).json({ error: "Not authenticated" });
  }

  const session = sessions.get(token);
  if (!session || (session.expiresAt && Date.now() > session.expiresAt)) {
    if (token) { sessions.delete(token); if (dbEnabled()) { dbDeleteSession(token).catch(()=>{}); } }
    return res.status(401).json({ error: "Session expired. Please sign in again." });
  }

  // Refresh role/KYC flags from user record on every request (important after admin KYC reviews)
  const currentUser = findUserByPhone(session.phone);
  if (currentUser) {
    ensureUserKycDefaults(currentUser);
    session.role = tp76Enabled()&&tp76CanUse(currentUser,session.selectedRole)?session.selectedRole:currentUser.role;
    session.kycLevel = tp76Kyc(currentUser,session.role);
    session.kycStatus = currentUser.kycStatus;
    session.disabled = !!currentUser.disabled;
    if (session.disabled) {
      sessions.delete(token);
      if (dbEnabled()) dbDeleteSession(token).catch(() => {});
      return res.status(403).json({ error: "This account has been disabled. Please contact support." });
    }
  }

  req.authToken = token;
  req.user = {...session}; // Keep the stored session role canonical.
  delete req.user.accountRole;
  const master = currentUser && tp75AccountView(currentUser);
  if (master?.status === 'ready') { req.user.masterAccountId=master.accountId; req.user.roleProfileId=`${master.accountId}:${session.role}`; }
  // Compatibility boundary: service providers use the proven seller workflow
  // internally, while their persisted/public account category remains distinct.
  if (req.user && req.user.role === "service_provider") {
    req.user.accountRole = "service_provider";
    req.user.role = "seller";
  }
  if(currentUser){if(tp76MultiAccount(currentUser)&&/^\/api\/services\/bookings\//.test(String(req.path||''))){try{await globalThis.__tp65ClassicEngine?.load();}catch(e){return res.status(503).json({error:'Service records are unavailable. Retry.'});}}const denied=tp76Guard(req,currentUser);if(denied)return res.status(403).json({error:denied});}
  next();
}

// ===== Idempotency middleware (prevents duplicates on retries/double-taps) =====
const IDEM_TTL_MS = 30 * 60 * 1000; // 30 minutes
const idempotencyStore = new Map(); // key -> { requestHash, statusCode, body, createdAt }

function _hashBody(body) {
  try {
    const str = typeof body === "string" ? body : JSON.stringify(body || {});
    return crypto.createHash("sha256").update(str).digest("hex");
  } catch (e) {
    return "na";
  }
}

function _cleanupIdempotency() {
  const now = Date.now();
  for (const [k, v] of idempotencyStore.entries()) {
    if (!v || now - v.createdAt > IDEM_TTL_MS) idempotencyStore.delete(k);
  }
}

async function idempotencyMiddleware(req, res, next) {
  const key = req.get("Idempotency-Key");
  if (!key) return next();

  _cleanupIdempotency();
  const userPart = req.user && req.user.phone ? req.user.phone : "anon";
  const storeKey = `${userPart}:${req.method}:${req.originalUrl}:${key}`;
  const requestHash = _hashBody(req.body);

  // Check Postgres idempotency cache (persists across redeploys)
  if (dbEnabled()) {
    try {
      const dbExisting = await dbIdemGet(storeKey);
      if (dbExisting) {
        if (dbExisting.request_hash && dbExisting.request_hash !== requestHash) {
          return res.status(409).json({ error: "Idempotency key reuse with different payload." });
        }
        return res.status(dbExisting.status_code || 200).json(dbExisting.response);
      }
    } catch (e) {
      // ignore DB cache errors
    }
  }

const existing = idempotencyStore.get(storeKey);
  if (existing) {
    if (existing.requestHash && existing.requestHash !== requestHash) {
      return res.status(409).json({ error: "Idempotency key reuse with different payload." });
    }
    return res.status(existing.statusCode || 200).json(existing.body);
  }

  const origStatus = res.status.bind(res);
  const origJson = res.json.bind(res);

  let statusCode = 200;
  res.status = (code) => {
    statusCode = code;
    return origStatus(code);
  };

  res.json = (body) => {
    idempotencyStore.set(storeKey, {
      requestHash,
      statusCode,
      body,
      createdAt: Date.now(),
    });
    if (dbEnabled()) { dbIdemSet(storeKey, requestHash, statusCode, body, IDEM_TTL_MS).catch(() => {}); }
    return origJson(body);
  };

  return next();
}



let nextItemNumber = 1002;

// -------- Helpers --------
function normalizeItemCode(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  // IMPORTANT: do NOT join all digit groups.
  // Example: "TP-1003-496" MUST resolve to item "1003", not "1003496".

  // If the code looks like an official TP code, prefer the first number after TP.
  const mTp = s.match(/tp\s*[-_#:\s]*\s*(\d+)/i);
  if (mTp && mTp[1]) return mTp[1];

  // Otherwise, grab the first digit group (e.g. "Item #1004" -> "1004")
  const groups = s.match(/\d+/g);
  return groups && groups.length ? groups[0] : s;
}

function findItem(code) {
  const want = normalizeItemCode(code);
  if (!want) return null;
  // Try normalized compare (handles TP-1004 style inputs)
  const byNorm = items.find((i) => normalizeItemCode(i.code) === want);
  if (byNorm) return byNorm;
  // Fallback to exact string match
  return items.find((i) => String(i.code) === String(code));
}
function nowIso() {
  return new Date().toISOString();
}

// -------- OTP START (demo: code logged to backend console) --------
app.post("/api/otp/start", requireAuth, (req, res) => {
  const { purpose, txId } = req.body || {};

  if (!purpose || !txId) {
    return res.status(400).json({ error: "Missing purpose or txId" });
  }

  const tx = transactions.find((t) => t.id === txId);
  if (!tx) {
    return res.status(404).json({ error: "Transaction not found" });
  }

  // Only allow seller (or admin) to start OTP for refund-agree
  if (purpose === "seller_refund_agree") {
    const isSeller =
      req.user.phone === tx.toPhone && req.user.role === "seller";
    const isAdmin = req.user.role === "admin";
    if (!isSeller && !isAdmin) {
      return res.status(403).json({
        error: "Only the seller (or admin) can initiate refund OTP for this transaction.",
      });
    }
  }

  const otpId = uuid();
  const code = generateOtpCode();
  const expiresAt = Date.now() + OTP_TTL_MS;

  otps.set(otpId, {
    code,
    userPhone: req.user.phone,
    purpose,
    txId,
    expiresAt,
    used: false,
  });

  // For demo: code is logged in backend console instead of SMS
  console.log(
    `🔐 OTP for ${purpose} on tx ${txId} for ${req.user.phone}: ${code}`
  );
  logAudit(req, "otp_start", {
    txId,
    purpose,
  });

  res.json({
    otpId,
    code,          // 👈 add this line so frontend can show the demo OTP
    expiresAt,     // or expiresInMs: OTP_TTL_MS if you prefer
  });
});

// -------- Auth (phone + PIN) --------
app.post("/api/auth/signup", loginLimiter, async (req, res) => {
  const { phone, pin, rolePreference, profile } = req.body || {};
  const pilotInviteCode = String(((req.body || {}).pilotInviteCode || (profile && profile.pilotInviteCode) || "")).trim().toUpperCase();

  const phoneNorm = tpAuthStrictTen(phone);
  if (!phoneNorm) {
    return res.status(400).json({ error: "Phone number must be exactly 10 digits, for example 0977123456." });
  }
  if (!pin || !/^\d{4}$/.test(String(pin))) {
    return res.status(400).json({ error: "PIN must be exactly 4 digits." });
  }

  const wantedRole = String(rolePreference || "").trim().toLowerCase();
  if (isInternalStaffRole(wantedRole) || wantedRole === "admin") {
    logAudit(req, "auth_signup_blocked", { reason: "staff_public_signup_blocked", phoneTried: phoneNorm, rolePreference: wantedRole });
    return res.status(403).json({ error: "Staff accounts cannot be created from the public create-account form." });
  }
  if (!ALLOW_PUBLIC_SIGNUP) {
    logAudit(req, "auth_signup_blocked", { reason: "public_signup_disabled", phoneTried: phoneNorm });
    return res.status(403).json({ error: "Sign-up is disabled on this environment." });
  }

  let user = findUserByPhone(phoneNorm);
  if (user) {
    logAudit(req, "auth_signup_blocked", { reason: "account_exists", phoneTried: phoneNorm, role: user.role });
    return res.status(409).json({ error: "An account already exists for this number. Please use Sign in instead." });
  }

  const allowedRoles = ["buyer", "seller", "service_provider"];
  if (wantedRole && !allowedRoles.includes(wantedRole)) return res.status(400).json({error:'Choose a public account type.'});
  if (!tp75CanonicalPhone(phoneNorm)) return res.status(400).json({error:'Enter a valid local 10-digit phone number.'});
  const role = wantedRole || "buyer";

  let pilotSignupResult = null;
  if (typeof globalThis.__tpPilotConsumeInviteForSignup === "function") {
    pilotSignupResult = globalThis.__tpPilotConsumeInviteForSignup({ req, code: pilotInviteCode, role, phone: phoneNorm, profile });
    if (pilotSignupResult && pilotSignupResult.error) {
      logAudit(req, "pilot_signup_invite_failed", { phoneTried: phoneNorm, role, code: pilotInviteCode || null, reason: pilotSignupResult.error });
      return res.status(pilotSignupResult.statusCode || 400).json({ error: pilotSignupResult.error });
    }
  }

  const normalizedProfile = normalizePublicProfile(profile || {}, phoneNorm);
  user = {
    id: uuid(),
    phone: phoneNorm,
    role,
    pinHash: hashPin(pin),
    kycLevel: "basic",
    kycStatus: "unsubmitted",
    kycHistory: [],
    profile: normalizedProfile,
    consents: profile && profile.consents ? profile.consents : {},
    pilotOnboarding: pilotSignupResult && pilotSignupResult.participant ? pilotSignupResult.participant : null,
  };
  if (!tp75EnsureMaster(user)) return res.status(409).json({error:'Account identity requires review.'});
  try { if(dbEnabled()) await tp75InsertNewUser(user); }
  catch(e) { return res.status(e?.code==='23505'?409:503).json({error:e?.code==='23505'?'An account already exists for this number. Please sign in.':'Account could not be saved. Please retry.'}); }
  users.push(user);
  logAudit(req, "auth_signup_success", { phone: user.phone, role: user.role, firstName: normalizedProfile.firstName || null });

  clearLoginFailures(phoneNorm);
  const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, {
    id: user.id,
    phone: user.phone,
    role: user.role,
    kycLevel: getEffectiveKycLevel(user),
    kycStatus: user.kycStatus,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  if (dbEnabled()) { dbUpsertSession(token, sessions.get(token)).catch(()=>{}); }

  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  return res.json({
    token,
    expiresAt,
    user: {
      id: user.id,
      phone: user.phone,
      role: user.role,
      kycLevel: getEffectiveKycLevel(user),
      kycStatus: user.kycStatus,
      pilotOnboarding: user.pilotOnboarding || null,
      masterAccount: tp75AccountView(user),
      profile: normalizedProfile,
      firstName: normalizedProfile.firstName || "",
      lastName: normalizedProfile.lastName || "",
      fullName: normalizedProfile.fullName || "",
      displayName: normalizedProfile.displayName || "",
      businessName: normalizedProfile.businessName || "",
    },
  });
});

app.post("/api/auth/login", loginLimiter, (req, res) => {
  const { phone, pin, rolePreference, profile } = req.body || {};
  const pilotInviteCode = String(((req.body || {}).pilotInviteCode || (profile && profile.pilotInviteCode) || "")).trim().toUpperCase();
  if (!phone || !pin) {
    return res.status(400).json({ error: "Phone and PIN are required." });
  }

  const phoneNorm = tpAuthLocalPhone(phone) || String(phone).trim();
  const lockState = getLoginAttemptState(phoneNorm);
  if (lockState && lockState.lockedUntil && Date.now() < lockState.lockedUntil) {
    const retryAfterSec = Math.max(1, Math.ceil((lockState.lockedUntil - Date.now()) / 1000));
    logAudit(req, "auth_login_blocked", { phoneTried: phoneNorm, retryAfterSec });
    return res.status(429).json({ error: "Too many failed PIN attempts. Try again later.", retryAfterSec });
  }

  let user = findUserByPhone(phoneNorm);

  // Optional bootstrap admin login: enabled only when explicit env values are present.
  if ((!user) && rolePreference === "admin" && SEED_STAFF_ADMIN) {
    const adminPhone = String(DEMO_ADMIN_PHONE || "").trim();
    const pinOk = String(pin) === String(DEMO_ADMIN_PIN);
    if (tpAuthLocalPhone(phoneNorm) === tpAuthLocalPhone(adminPhone) && pinOk) {
      ensureAdminUserSeed();
      user = findUserByPhone(adminPhone);
    }
  }


  if (!user) {
    logAudit(req, "auth_login_failed", { reason: "account_not_found", phoneTried: phoneNorm });
    return res.status(404).json({ error: "No account found for this number. Please create an account first." });
  } else {
    ensureUserKycDefaults(user);
    // Hardening: if an admin bootstrap phone is configured, restrict bootstrap admin access to it.
    if (DEMO_ADMIN_PHONE && user.role === "admin" && tpAuthLocalPhone(user.phone) !== tpAuthLocalPhone(DEMO_ADMIN_PHONE)) {
      logAudit(req, "auth_login_failed", { reason: "admin_phone_mismatch", phoneTried: phoneNorm });
      return res.status(403).json({ error: "Admin access is restricted." });
    }

    if (user.disabled) {
      logAudit(req, "auth_login_failed", { reason: "user_disabled", phoneTried: phoneNorm });
      return res.status(403).json({ error: "This account has been disabled. Please contact support." });
    }

    if (rolePreference && String(rolePreference).trim()) {
      const requestedRole = String(rolePreference).trim().toLowerCase();
      const actualRole = String(user.role || "").trim().toLowerCase();
      if (requestedRole !== actualRole && !(tp76Enabled()&&tp76CanUse(user,requestedRole))) {
        logAudit(req, "auth_login_failed", { reason: "role_mismatch", phoneTried: phoneNorm, requestedRole, actualRole });
        return res.status(403).json({ error: "Selected role does not match this account." });
      }
    }

    if (!verifyPin(pin, user.pinHash)) {
      const state = recordLoginFailure(phoneNorm);
      logAudit(req, "auth_login_failed", {
        reason: "invalid_pin",
        phoneTried: phoneNorm,
        failedAttempts: state ? state.count : 1,
        lockedUntil: state && state.lockedUntil ? new Date(state.lockedUntil).toISOString() : null,
      });
      const payload = { error: "Invalid PIN." };
      if (state && state.lockedUntil && Date.now() < state.lockedUntil) {
        payload.error = "Too many failed PIN attempts. Try again later.";
        payload.retryAfterSec = Math.max(1, Math.ceil((state.lockedUntil - Date.now()) / 1000));
        return res.status(429).json(payload);
      }
      return res.status(401).json(payload);
    }

    // Transparently upgrade legacy SHA-256 PIN hashes after a successful login
    if (pinHashNeedsUpgrade(user.pinHash)) {
      user.pinHash = hashPin(pin);
      if (dbEnabled()) { dbUpsertUser(user).catch(() => {}); }
    }
    if (rolePreference && rolePreference !== user.role) {
      console.log(
        "Role preference",
        rolePreference,
        "ignored, existing role:",
        user.role
      );
    }
  }

  
// If frontend sent profile data (name/selfie/logo), store it for cross-device display
if (profile && typeof profile === "object" && !tp76MultiAccount(user)) {
  try {
    const normalized = normalizePublicProfile({...profile,serviceMultiStreamEnabled:!!user.profile?.serviceMultiStreamEnabled}, phoneNorm);
    user.profile = normalized;
    if (profile.consents && typeof profile.consents === "object") user.consents = profile.consents;
    // persist user profile
    if (dbEnabled()) { dbUpsertUser(user).catch(() => {}); }
  } catch (e) {}
}

// Link a pilot invite to an existing account when a valid invite code is submitted during signup.
if (pilotInviteCode && (!user.pilotOnboarding || !user.pilotOnboarding.inviteCode)) {
  try {
    if (typeof globalThis.__tpPilotConsumeInviteForSignup === "function") {
      const linkResult = globalThis.__tpPilotConsumeInviteForSignup({ req, code: pilotInviteCode, role: user.role, phone: phoneNorm, profile });
      if (linkResult && linkResult.error) {
        logAudit(req, "pilot_existing_invite_failed", { phoneTried: phoneNorm, role: user.role, code: pilotInviteCode, reason: linkResult.error });
        return res.status(linkResult.statusCode || 400).json({ error: linkResult.error });
      }
      if (linkResult && linkResult.participant) {
        user.pilotOnboarding = linkResult.participant;
        if (dbEnabled()) { dbUpsertUser(user).catch(() => {}); }
      }
    }
  } catch (e) {}
}

clearLoginFailures(phoneNorm);

const selectedRole=tp76Enabled()&&tp76CanUse(user,String(rolePreference||''))?String(rolePreference):user.role;
const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, {
    id: user.id,
    phone: user.phone,
    role: selectedRole,
    selectedRole,
    kycLevel: tp76Kyc(user,selectedRole),
    kycStatus: user.kycStatus,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  if (dbEnabled()) { dbUpsertSession(token, sessions.get(token)).catch(()=>{}); }

  logAudit(req, "auth_login_success", {
  phone: user.phone,
  role: selectedRole,
  kycLevel: tp76Kyc(user,selectedRole),
  kycStatus: user.kycStatus,
});

  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  return res.json({
    token,
    expiresAt,
    user: {
      id: user.id,
      phone: user.phone,
      role: selectedRole,
      kycLevel: tp76Kyc(user,selectedRole),
      kycStatus: user.kycStatus,
      pilotOnboarding: user.pilotOnboarding || null,
      masterAccount: tp75AccountView(user,users,selectedRole),
      profile: tp76Profile(user,selectedRole),
      firstName: user.profile ? normalizePublicProfile(user.profile, user.phone).firstName : "",
      lastName: user.profile ? normalizePublicProfile(user.profile, user.phone).lastName : "",
      fullName: user.profile ? normalizePublicProfile(user.profile, user.phone).fullName : "",
      displayName: user.profile ? normalizePublicProfile(user.profile, user.phone).displayName : "",
      businessName: tp76Profile(user,selectedRole).businessName,
    },
  });
});


app.post("/api/auth/logout", requireAuth, async (req, res) => {
  const token = req.authToken;
  if (token) sessions.delete(token);
  try {
    if (token && dbEnabled()) await dbDeleteSession(token);
    logAudit(req, "auth_logout", { phone: req.user && req.user.phone, role: req.user && req.user.role });
  } catch (e) {
    console.error("[AUTH] Persistent sign-out failed:", e && e.message ? e.message : e);
    return res.status(503).json({ error: "Sign-out could not be completed. Please retry." });
  }
  return res.json({ ok: true });
});

// TP75 account registry is private and read-only until role onboarding is implemented.
app.get('/api/tp75/account-health',(req,res)=>{
  res.set('Cache-Control','no-store');
  res.json({ok:true,version:'0.75',masterAccountSchema:1,storage:dbEnabled()?'postgres':'memory',roleSwitching:false,staffRolesSeparated:true});
});
app.get('/api/tp75/account',requireAuth,(req,res)=>{
  res.set('Cache-Control','private, no-store');
  const user=findUserByPhone(req.user.phone);
  const account=tp75AccountView(user,users,tp76Role(req));
  if(!account)return res.status(403).json({error:'Master account is available only for public marketplace accounts.'});
  return res.json({ok:true,account});
});

app.get('/api/tp76/account-health',(req,res)=>{res.set('Cache-Control','no-store');res.json({ok:true,version:'0.76',storage:dbEnabled()?'postgres':'memory',roleSwitching:tp76Enabled(),staffRolesSeparated:true});});
app.get('/api/tp76/account/profile',requireAuth,(req,res)=>{const u=findUserByPhone(req.user.phone);if(!u)return res.status(404).json({error:'Account not found.'});const p=tp76Profile(u,tp76Role(req));res.set('Cache-Control','private, no-store');return res.json({profile:p,businessName:p.businessName,displayName:p.displayName,avatarUrl:p.logoDataUrl||p.selfieDataUrl||p.logoUrl||p.selfieUrl||''});});
app.post('/api/tp76/account/activate',requireAuth,async(req,res)=>{
  const user=findUserByPhone(req.user.phone),role=String(req.body?.role||'');
  if(!tp76Enabled()||!tp75PublicAccount(user))return res.status(403).json({error:'Public sandbox account required.'});
  if(tp76Busy.has(user.phone))return res.status(409).json({error:'Account update in progress.'});tp76Busy.add(user.phone);
  try{await tp76Activate(user,role,req.body||{});logAudit(req,'commercial_role_activated',{role});return res.json({ok:true,account:tp75AccountView(user,users,tp76Role(req))});}catch(e){return res.status(409).json({error:e.message});}finally{tp76Busy.delete(user.phone);}
});
app.post('/api/tp76/account/switch',requireAuth,async(req,res)=>{
  const user=findUserByPhone(req.user.phone),role=String(req.body?.role||''),session=sessions.get(req.authToken);
  if(!tp76Enabled()||!tp76CanUse(user,role)||!session)return res.status(403).json({error:'This role is not activated or requires review.'});
  if(tp76Busy.has(user.phone))return res.status(409).json({error:'Account update in progress.'});tp76Busy.add(user.phone);
  let conn;try{const updated={...session,selectedRole:role,role,kycLevel:tp76Kyc(user,role)},newToken=crypto.randomBytes(24).toString('hex');conn=await _pgPool.connect();await conn.query('BEGIN');const removed=await conn.query('DELETE FROM tutopay_sessions WHERE token=$1 OR token=$2 RETURNING token',[sessionTokenKey(req.authToken),req.authToken]);if(!removed.rows?.length)throw Error('Session expired');await conn.query('INSERT INTO tutopay_sessions(token,data,expires_at,updated_at) VALUES($1,$2::jsonb,$3,NOW())',[sessionTokenKey(newToken),JSON.stringify(updated),new Date(updated.expiresAt).toISOString()]);await conn.query('COMMIT');sessions.delete(req.authToken);sessions.set(newToken,updated);logAudit(req,'commercial_console_switched',{role});return res.json(tp76UserResponse(user,role,newToken));}catch(e){if(conn)try{await conn.query('ROLLBACK');}catch(_){}return res.status(503).json({error:'Unable to save console session. Retry or sign in again.'});}finally{if(conn)conn.release();tp76Busy.delete(user.phone);}
});
// -------- KYC (PSP/BoZ partner-demo prep) --------
app.get("/api/kyc/me", requireAuth, (req, res) => {
  const user = ensureUserKycDefaults(findUserByPhone(req.user.phone));
  if (!user) return res.status(404).json({ error: "User not found" });
  ensureKycThreadDefaults(user);
  return res.json({
    phone: user.phone,
    role: tp76Role(req),
    kycStatus: user.kycStatus,
    kycLevel: tp76Kyc(user,tp76Role(req)),
    requestedKycLevel: user.kycLevel || "basic",
    kycSubmittedAt: user.kycSubmittedAt || null,
    kycReviewedAt: user.kycReviewedAt || null,
    kycReviewedBy: user.kycReviewedBy || null,
    kycRejectionReason: user.kycRejectionReason || null,
    kycProfile: user.kycProfile || {},
    kycHistory: Array.isArray(user.kycHistory) ? user.kycHistory : [],
    kycThread: sanitizeKycThread(user.kycThread),
    attachmentList: kycAttachmentEntriesFromProfile(user.kycProfile || {}),
  });
});

app.post("/api/kyc/submit", requireAuth, receiveKycUploadFields, async (req, res) => {
  if (req.user.role === "admin") {
    cleanupKycMultipartFiles(req.files);
    return res.status(403).json({ error: "Admin accounts do not require KYC submission." });
  }
  const user = ensureUserKycDefaults(findUserByPhone(req.user.phone));
  if (!user) {
    cleanupKycMultipartFiles(req.files);
    return res.status(404).json({ error: "User not found" });
  }

  const body = req.body || {};
  const requestedKycLevel = ["basic","enhanced","full"].includes(body.requestedKycLevel) ? body.requestedKycLevel : (user.kycLevel || "basic");
  const idType = String(body.idType || "").trim();
  const idNumber = String(body.idNumber || body.nrcNumber || "").trim();
  const fullName = String(body.fullName || (user.profile && (user.profile.displayName || user.profile.fullName)) || "").trim();
  if (!idType || !idNumber || !fullName) {
    cleanupKycMultipartFiles(req.files);
    return res.status(400).json({ error: "fullName, idType, and idNumber are required for KYC submission." });
  }

  let kycDocs = {};
  try {
    kycDocs = await persistKycMultipartFiles(req.files);
  } catch (fileError) {
    cleanupKycMultipartFiles(req.files);
    console.error("[kyc] multipart upload failed:", fileError && fileError.message ? fileError.message : fileError);
    return res.status(Number(fileError && fileError.statusCode) || (fileError && fileError.code === "EVIDENCE_STORAGE_UNAVAILABLE" ? 503 : 500)).json({
      error:fileError.message || "KYC documents could not be stored."
    });
  }
  const kycDocSpecs = [
    ["idFrontDataUrl", "idFrontUrl", "id-front"],
    ["idBackDataUrl", "idBackUrl", "id-back"],
    ["passportDataUrl", "passportUrl", "passport"],
    ["selfieDataUrl", "selfieUrl", "selfie"],
    ["proofOfAddressDataUrl", "proofOfAddressUrl", "proof-address"],
    ["businessCertDataUrl", "businessCertUrl", "business-cert"],
  ];
  for (const [srcKey, dstKey, prefix] of kycDocSpecs) {
    if (kycDocs[dstKey]) continue;
    const raw = body[srcKey] || body[dstKey] || "";
    if (typeof raw === "string" && raw.trim()) {
      try {
        kycDocs[dstKey] = await persistKycDataUrl(raw, { folder: "tutopay/kyc", prefix });
      } catch (e) {
        console.error(`[kyc] failed to persist ${srcKey}:`, e && e.message ? e.message : e);
        kycDocs[dstKey] = raw;
      }
    }
  }

  user.kycProfile = {
    ...(user.kycProfile || {}),
    fullName,
    idType,
    idNumber,
    dob: body.dob ? String(body.dob) : undefined,
    address: body.address ? String(body.address).trim() : undefined,
    businessName: body.businessName ? String(body.businessName).trim() : undefined,
    sellerType: body.sellerType ? String(body.sellerType).trim() : undefined,
    selfieProvided: !!((user.profile && user.profile.selfieDataUrl) || kycDocs.selfieUrl),
    logoProvided: !!(user.profile && user.profile.logoDataUrl),
    submittedFields: Object.keys(body || {}).sort(),
    ...kycDocs,
  };
  ensureKycThreadDefaults(user);
  user.kycStatus = "pending";
  user.kycSubmittedAt = nowIso();
  user.kycRejectionReason = null;
  user.kycLevel = requestedKycLevel; // requested target level; effective level stays basic until verified
  user.kycHistory = Array.isArray(user.kycHistory) ? user.kycHistory : [];
  user.kycHistory.push({
    at: user.kycSubmittedAt,
    action: "submitted",
    by: req.user.phone,
    requestedKycLevel,
    docsStored: Object.keys(kycDocs),
  });
  const submitMessage = String(body.message || "").trim() || "Initial KYC submission sent for review.";
  pushKycThreadMessage(user, {
    at: user.kycSubmittedAt,
    byRole: user.role || "user",
    byPhone: req.user.phone,
    message: submitMessage,
    attachments: kycAttachmentEntriesFromProfile(kycDocs).length ? kycAttachmentEntriesFromProfile(kycDocs) : kycAttachmentEntriesFromProfile(user.kycProfile),
    statusAfter: user.kycStatus,
  });

  if (dbEnabled()) dbUpsertUser(user).catch(() => {});
  logAudit(req, "kyc_submit", { phone: user.phone, requestedKycLevel, idType, docsStored: Object.keys(kycDocs) });
  return res.json({
    ok: true,
    message: "KYC submitted for review.",
    kycStatus: user.kycStatus,
    requestedKycLevel: user.kycLevel,
    effectiveKycLevel: getEffectiveKycLevel(user),
    kycSubmittedAt: user.kycSubmittedAt,
    docsStored: Object.keys(kycDocs),
  });
});



app.post("/api/kyc/reply", requireAuth, receiveKycUploadFields, async (req, res) => {
  if (req.user.role === "admin") {
    cleanupKycMultipartFiles(req.files);
    return res.status(403).json({ error: "Admin cannot use the KYC reply endpoint." });
  }
  const user = ensureKycThreadDefaults(ensureUserKycDefaults(findUserByPhone(req.user.phone)));
  if (!user) {
    cleanupKycMultipartFiles(req.files);
    return res.status(404).json({ error: "User not found" });
  }

  const body = req.body || {};
  const message = String(body.message || "").trim();
  let kycDocs = {};
  try {
    kycDocs = await persistKycMultipartFiles(req.files);
  } catch (fileError) {
    cleanupKycMultipartFiles(req.files);
    console.error("[kyc-reply] multipart upload failed:", fileError && fileError.message ? fileError.message : fileError);
    return res.status(Number(fileError && fileError.statusCode) || (fileError && fileError.code === "EVIDENCE_STORAGE_UNAVAILABLE" ? 503 : 500)).json({
      error:fileError.message || "KYC documents could not be stored."
    });
  }
  const kycDocSpecs = [
    ["idFrontDataUrl", "idFrontUrl", "id-front"],
    ["idBackDataUrl", "idBackUrl", "id-back"],
    ["passportDataUrl", "passportUrl", "passport"],
    ["selfieDataUrl", "selfieUrl", "selfie"],
    ["proofOfAddressDataUrl", "proofOfAddressUrl", "proof-address"],
    ["businessCertDataUrl", "businessCertUrl", "business-cert"],
  ];

  for (const [srcKey, dstKey, prefix] of kycDocSpecs) {
    if (kycDocs[dstKey]) continue;
    const raw = body[srcKey] || body[dstKey] || "";
    if (typeof raw === "string" && raw.trim()) {
      try {
        kycDocs[dstKey] = await persistKycDataUrl(raw, { folder: "tutopay/kyc", prefix });
      } catch (e) {
        console.error(`[kyc-reply] failed to persist ${srcKey}:`, e && e.message ? e.message : e);
        kycDocs[dstKey] = raw;
      }
    }
  }

  if (!message && !Object.keys(kycDocs).length) {
    return res.status(400).json({ error: "Add a message or at least one attachment." });
  }

  user.kycProfile = { ...(user.kycProfile || {}), ...kycDocs };
  user.kycStatus = "pending";
  user.kycSubmittedAt = nowIso();
  user.kycHistory = Array.isArray(user.kycHistory) ? user.kycHistory : [];
  user.kycHistory.push({
    at: user.kycSubmittedAt,
    action: "user_reply",
    by: req.user.phone,
    docsStored: Object.keys(kycDocs),
    message: message || null,
  });

  const attachments = kycAttachmentEntriesFromProfile(kycDocs);
  pushKycThreadMessage(user, {
    at: user.kycSubmittedAt,
    byRole: user.role || "user",
    byPhone: req.user.phone,
    message: message || "Additional KYC information submitted.",
    attachments,
    statusAfter: user.kycStatus,
  });

  if (dbEnabled()) dbUpsertUser(user).catch(() => {});
  logAudit(req, "kyc_reply", { phone: user.phone, docsStored: Object.keys(kycDocs), hasMessage: !!message });

  return res.json({
    ok: true,
    message: "KYC reply sent to admin.",
    kycStatus: user.kycStatus,
    attachmentList: attachments,
    kycThread: sanitizeKycThread(user.kycThread),
  });
});

app.get("/api/admin/kyc/pending", requireAuth, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Admin only" });
  const pending = users
    .map(u => ensureUserKycDefaults(u))
    .filter(u => u.role !== "admin" && (u.kycStatus === "pending" || u.kycStatus === "under_review" || u.kycStatus === "needs_more_info"))
    .map(u => ({
      phone: u.phone,
      role: u.role,
      kycStatus: u.kycStatus,
      requestedKycLevel: u.kycLevel || "basic",
      effectiveKycLevel: getEffectiveKycLevel(u),
      kycSubmittedAt: u.kycSubmittedAt || null,
      displayName: u.profile && (u.profile.displayName || u.profile.fullName),
      businessName: u.profile && u.profile.businessName,
      kycProfile: u.kycProfile || {},
      kycThread: sanitizeKycThread(u.kycThread),
      attachmentList: kycAttachmentEntriesFromProfile(u.kycProfile || {}),
      complianceAssessment: u.complianceAssessment || null,
      complianceRecommendation: u.complianceRecommendation || null,
      complianceWork: u.complianceWork || null,
    }));
  return res.json(pending);
});

app.post("/api/admin/kyc/:phone/review", requireAuth, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Admin only" });
  const phone = String(req.params.phone || "").trim();
  const user = ensureUserKycDefaults(findUserByPhone(phone));
  if (!user) return res.status(404).json({ error: "User not found" });
  if (user.role === "admin") return res.status(400).json({ error: "Cannot review admin KYC." });

  const body = req.body || {};
  const decision = String(body.decision || "").toLowerCase(); // approve/reject/request_more
  const level = ["basic","enhanced","full"].includes(body.kycLevel) ? body.kycLevel : (user.kycLevel || "basic");
  const reason = String(body.reason || "").trim();

  if (!["approve","approved","verify","verified","reject","rejected","request_more","needs_more_info"].includes(decision)) {
    return res.status(400).json({ error: "decision must be approve, reject, or request_more" });
  }

  const at = nowIso();
  ensureKycThreadDefaults(user);
  if (["approve","approved","verify","verified"].includes(decision)) {
    user.kycStatus = "verified";
    user.kycLevel = level;
    user.kycReviewedAt = at;
    user.kycReviewedBy = req.user.phone;
    user.kycRejectionReason = null;
  } else if (["reject","rejected"].includes(decision)) {
    user.kycStatus = "rejected";
    user.kycReviewedAt = at;
    user.kycReviewedBy = req.user.phone;
    user.kycRejectionReason = reason || "KYC review rejected";
  } else {
    user.kycStatus = "needs_more_info";
    user.kycReviewedAt = at;
    user.kycReviewedBy = req.user.phone;
    user.kycRejectionReason = reason || "Additional KYC information required";
  }

  user.kycHistory = Array.isArray(user.kycHistory) ? user.kycHistory : [];
  user.kycHistory.push({
    at,
    action: "reviewed",
    decision: user.kycStatus,
    by: req.user.phone,
    kycLevel: user.kycLevel,
    reason: user.kycRejectionReason || null,
  });
  if (user.complianceRecommendation && typeof user.complianceRecommendation === "object") {
    user.complianceRecommendation.status = "admin_decided";
    user.complianceRecommendation.adminDecision = user.kycStatus;
    user.complianceRecommendation.adminNote = reason || user.kycRejectionReason || "";
    user.complianceRecommendation.decidedAt = at;
    user.complianceRecommendation.decidedBy = req.user.phone;
  }
  pushKycThreadMessage(user, {
    at,
    byRole: "admin",
    byPhone: req.user.phone,
    message: user.kycRejectionReason || (user.kycStatus === "verified" ? `KYC approved at ${level} level.` : "KYC reviewed."),
    attachments: [],
    statusAfter: user.kycStatus,
  });

  if (dbEnabled()) dbUpsertUser(user).catch(() => {});
  logAudit(req, "kyc_review", { targetPhone: user.phone, decision: user.kycStatus, kycLevel: user.kycLevel });

  // Refresh any active sessions for that user
  for (const sess of sessions.values()) {
    if (sess && sess.phone === user.phone) {
      sess.kycStatus = user.kycStatus;
      sess.kycLevel = getEffectiveKycLevel(user);
    }
  }

  return res.json({
    ok: true,
    phone: user.phone,
    kycStatus: user.kycStatus,
    kycLevel: getEffectiveKycLevel(user),
    requestedKycLevel: user.kycLevel,
    kycReviewedAt: user.kycReviewedAt,
    kycReviewedBy: user.kycReviewedBy,
    reason: user.kycRejectionReason || null,
    kycThread: sanitizeKycThread(user.kycThread),
    attachmentList: kycAttachmentEntriesFromProfile(user.kycProfile || {}),
  });
});


// ===== Canonical item pricing / discount rules (v14.3.1) =====
function tpPricingCleanText(v, max = 180) {
  return String(v == null ? "" : v).trim().slice(0, max);
}

function tpPricingMode(raw) {
  const m = String(raw || "fixed").trim().toUpperCase();
  if (m === "SD" || m === "SOLID" || m === "SOLID_DISCOUNT") return "SD";
  if (m === "DMP" || m === "MULTIPLE" || m === "MULTI") return "DMP";
  if (m === "N" || m === "NEGOTIABLE") return "N";
  return "fixed";
}

function tpPricingKind(raw) {
  const k = String(raw || "percent").trim().toLowerCase();
  return k === "amount" || k === "fixed" || k === "kwacha" ? "amount" : "percent";
}

function tpPricingDiscountedPrice(basePrice, rules, qty = 1) {
  const base = Number(basePrice || 0);
  if (!Number.isFinite(base) || base <= 0) return 0;
  const r = rules || {};
  const mode = tpPricingMode(r.mode || r.pricingMode || r.discountMode);
  if (mode !== "SD" && mode !== "DMP") return base;
  if (mode === "DMP") {
    const minQty = Math.max(2, Number(r.dmpMinQty || r.discountMinQty || 2) || 2);
    if ((Number(qty || 1) || 1) < minQty) return base;
  }
  const kind = tpPricingKind(r.discountKind || r.type);
  const val = Math.max(0, Number(r.discountValue || r.discountPercent || r.discountAmount || 0) || 0);
  let finalPrice = base;
  if (kind === "amount") finalPrice = base - val;
  else finalPrice = base - (base * Math.min(val, 95) / 100);
  return Math.max(0, Number(finalPrice.toFixed(2)));
}

function tpPricingRulesFromBody(body, basePrice) {
  const b = body || {};
  const mode = tpPricingMode(b.pricingMode || b.mode || b.discountMode);
  const discountKind = tpPricingKind(b.discountKind || b.discountType || b.type);
  const discountValue = Math.max(0, Number(b.discountValue || b.discountPercent || b.discountAmount || 0) || 0);
  const dmpMinQty = Math.max(2, Number(b.dmpMinQty || b.discountMinQty || 2) || 2);
  const note = tpPricingCleanText(b.pricingNote || b.discountNote || b.sellerPricingNote || "", 180);
  const rules = {
    mode,
    discountKind,
    discountValue,
    dmpMinQty,
    note,
    updatedAt: (typeof nowIso === "function" ? nowIso() : new Date().toISOString())
  };
  rules.discountPricePreview = tpPricingDiscountedPrice(basePrice, rules, dmpMinQty);
  return rules;
}

function tpApplyPricingRulesToItem(item, rules) {
  if (!item || !rules) return item;
  item.pricingRules = { ...rules };
  item.pricingTerms = { ...rules }; // backward-compatible public name
  item.pricingMode = rules.mode;
  item.discountKind = rules.discountKind;
  item.discountValue = rules.discountValue;
  item.dmpMinQty = rules.dmpMinQty;
  item.pricingNote = rules.note;
  item.discountPricePreview = rules.discountPricePreview;
  item.pricingUpdatedAt = rules.updatedAt;
  return item;
}

function tpItemPricingRules(item) {
  if (!item) return tpPricingRulesFromBody({ mode: "fixed" }, 0);
  return item.pricingRules || item.pricingTerms || tpPricingRulesFromBody({
    mode: item.pricingMode || "fixed",
    discountKind: item.discountKind || "percent",
    discountValue: item.discountValue || item.discountPercent || 0,
    dmpMinQty: item.dmpMinQty || item.discountMinQty || 2,
    pricingNote: item.pricingNote || ""
  }, item.price);
}

function tpPricingSnapshotForItem(item, qty = 1) {
  const base = Number(item && item.price || 0) || 0;
  const rules = tpItemPricingRules(item);
  const mode = tpPricingMode(rules.mode);
  const minQty = Math.max(2, Number(rules.dmpMinQty || 2) || 2);
  const discountEligible = mode === "SD" || (mode === "DMP" && (Number(qty || 1) || 1) >= minQty);
  const discountPrice = discountEligible ? tpPricingDiscountedPrice(base, rules, qty) : base;
  return {
    basePrice: base,
    mode,
    discountKind: rules.discountKind || "percent",
    discountValue: Number(rules.discountValue || 0) || 0,
    dmpMinQty: minQty,
    discountEligible,
    discountPrice,
    negotiable: mode === "N",
    note: rules.note || "",
    capturedAt: (typeof nowIso === "function" ? nowIso() : new Date().toISOString())
  };
}

function tpPricingMaxQuoteForRequest(rq) {
  const snap = rq && rq.itemPricingSnapshot;
  if (!snap) return 0;
  const mode = tpPricingMode(snap.mode);
  if (mode === "SD" || (mode === "DMP" && snap.discountEligible)) return Number(snap.discountPrice || 0) || 0;
  return 0;
}

function tpPricingNegotiationAllowed(rq) {
  const snap = rq && rq.itemPricingSnapshot;
  if (snap && tpPricingMode(snap.mode) === "N") return true;
  if (rq && rq.negotiation && Array.isArray(rq.negotiation.history) && rq.negotiation.history.length) return true; // legacy continuity
  return false;
}

// -------- User archive / panel housekeeping --------
// Archive is deliberately non-destructive. Canonical transaction/request records
// remain available for audit, dispute and reconciliation work; public users simply
// hide terminal records from their own active panels. Catalogue archive is global
// for the listing owner because an archived listing must no longer be discoverable.
function tpArchivePhones(record) {
  return Array.isArray(record && record.archivedBy) ? record.archivedBy.map(String) : [];
}
function tpArchivedForUser(record, phone) {
  const key = String(phone || '');
  return !!key && tpArchivePhones(record).includes(key);
}
function tpSetArchivedForUser(record, phone, archived) {
  const key = String(phone || '');
  if (!record || !key) return;
  const set = new Set(tpArchivePhones(record));
  if (archived) set.add(key); else set.delete(key);
  record.archivedBy = Array.from(set);
  record.updatedAt = nowIso();
}
function tpTerminalTransaction(tx) {
  if (!tx || tx.disputeActive) return false;
  const st = String(tx.status || '').toLowerCase();
  const service = String(tx.serviceFulfilmentStatus || '').toLowerCase();
  const terminalTx = new Set(['completed','released','refunded','cancelled','canceled','rejected','failed','expired','voided','settled']);
  const terminalService = new Set(['completed','cancelled','canceled','case_resolved']);
  if (service && !terminalService.has(service) && !terminalTx.has(st)) return false;
  return terminalTx.has(st) || terminalService.has(service);
}
function tpRequestLinkedTransactions(rq) {
  if (!rq) return [];
  const requestId = String(rq.id || '');
  const bookingId = String(rq.serviceBookingId || '');
  const directId = String(rq.transactionId || '');
  return transactions.filter((tx) => {
    if (directId && String(tx.id || '') === directId) return true;
    if (bookingId && String(tx.serviceBookingId || '') === bookingId) return true;
    return requestId && String(tx.requestId || tx.quoteRequestId || '') === requestId;
  });
}
function tpRequestArchiveCheck(rq) {
  if (!rq) return { ok:false, reason:'Request not found.' };
  const activeTx = tpRequestLinkedTransactions(rq).find((tx) => !tpTerminalTransaction(tx));
  if (activeTx) return { ok:false, reason:'This request is still linked to an active transaction.' };
  const st = String(rq.status || '').toLowerCase();
  const wf = String(rq.serviceWorkflowStatus || '').toLowerCase();
  const activeService = new Set(['pending_provider','awaiting_buyer','agreement_ready','payment_pending','booked','awaiting_client_start','awaiting_provider_start','start_window_expired','reschedule_pending_client','reschedule_pending_provider','in_progress','completion_overdue','service_stale','service_resolution_review','provider_delivered','awaiting_rating','ready_for_release','provider_defaulted']);
  if (activeService.has(wf)) return { ok:false, reason:'This service request is still active. Resolve, cancel or complete it before archiving.' };
  if (st === 'open' || st === 'pending') return { ok:false, reason:'This request is still awaiting action.' };
  return { ok:true };
}
function tpItemArchiveBlockers(item) {
  if (!item) return ['Listing not found.'];
  const code = String(item.code || item.id || '');
  const blockers = [];
  const activeTx = transactions.filter((tx) => {
    const txCode = String(tx.itemCode || (tx.itemSnapshot && tx.itemSnapshot.code) || '');
    return txCode === code && !tpTerminalTransaction(tx);
  });
  if (activeTx.length) blockers.push(`${activeTx.length} active transaction${activeTx.length === 1 ? '' : 's'}`);
  const terminalRequestStatuses = new Set(['declined','cancelled','canceled','timed_out','expired','closed','completed','rejected']);
  const terminalServiceWorkflows = new Set(['completed','case_resolved','cancelled','canceled','timed_out']);
  const unresolvedReq = requests.filter((rq) => {
    if (String(rq.itemCode || (rq.itemSnapshot && rq.itemSnapshot.code) || '') !== code) return false;
    const st = String(rq.status || '').toLowerCase(), wf = String(rq.serviceWorkflowStatus || '').toLowerCase();
    if (terminalRequestStatuses.has(st) || terminalServiceWorkflows.has(wf)) return false;
    return true;
  });
  if (unresolvedReq.length) blockers.push(`${unresolvedReq.length} unresolved request${unresolvedReq.length === 1 ? '' : 's'}`);
  return blockers;
}

// -------- Items --------
function tp72DeliveryError(delivery, operating, hasPin = true) {
  const allowed = {on_site:['mobile','stationary_mobile'],provider_location:['stationary','stationary_mobile'],hybrid:['stationary_mobile'],remote:['stationary','mobile','stationary_mobile','virtual']};
  if (!Object.prototype.hasOwnProperty.call(allowed, delivery)) return 'Choose where the service will be delivered.';
  if (!['stationary','mobile','stationary_mobile','virtual'].includes(operating)) return ({on_site:'Choose Mobile or Stationary & mobile to travel to the client.',provider_location:'Choose Stationary or Stationary & mobile to serve at your premises.',hybrid:'Choose Stationary & mobile to serve at either location.',remote:'Choose your operating model. Online-only providers can select Virtual.'})[delivery];
  if (!allowed[delivery].includes(operating)) return ({on_site:'Client-location services require Mobile or Stationary & mobile.',provider_location:'Provider-location services require Stationary or Stationary & mobile.',hybrid:'Either location requires Stationary & mobile.',remote:'Choose a supported operating model.'})[delivery];
  if (['provider_location','hybrid'].includes(delivery) && !hasPin) return 'Set the GPS pin for the provider premises before accepting bookings.';
  return '';
}
function tp72Pin(raw) {
  if(!raw || typeof raw !== 'object' || raw.lat == null || raw.lng == null || String(raw.lat).trim()==='' || String(raw.lng).trim()==='') return null;
  if(!['number','string'].includes(typeof raw.lat)||!['number','string'].includes(typeof raw.lng))return null;
  const lat=Number(raw.lat),lng=Number(raw.lng);
  if(!Number.isFinite(lat)||!Number.isFinite(lng)||Math.abs(lat)>90||Math.abs(lng)>180)return null;
  const accuracy=raw.accuracy==null?null:Number(raw.accuracy);
  return {lat,lng,accuracy:Number.isFinite(accuracy)?Math.max(0,Math.round(accuracy)):null,capturedAt:typeof raw.capturedAt==='string'&&Number.isFinite(Date.parse(raw.capturedAt))?new Date(raw.capturedAt).toISOString():nowIso(),source:'provider_gps'};
}
function tp72IsService(item){return String(item?.listingType||'').toLowerCase()==='service';}
function tp72ListingIssue(item){return tp72IsService(item)?tp72DeliveryError(String(item.deliveryMode||''),String(item.operatingMode||''),!!tp72Pin(item.serviceLocationPin)):'';}
function tp72CatalogueItem(item){
  if(!tp72IsService(item))return item;
  const out={...item,hasServiceLocationPin:!!tp72Pin(item.serviceLocationPin),serviceListingIssue:tp72ListingIssue(item)};
  delete out.serviceLocationPin;
  if(typeof globalThis.__tp74Summary==='function'){try{Object.assign(out,globalThis.__tp74Summary(item));}catch(_){}}
  return out;
}

app.get("/api/items", (req, res) => {
  // Ensure images are served as /uploads files (not giant base64 blobs)
  items.forEach(migrateItemImagesInPlace);
  const activeItems = items.filter((it) => !it.archivedAt);
  // Default: return a lightweight list (no huge base64 images).
  // Use ?full=1 to return full objects, including imageUrls/base64.
  const full = String(req.query.full || '').toLowerCase();
  const wantFull = full === '1' || full === 'true' || full === 'yes';

  if (wantFull) return res.json(activeItems.map((it) => {
    const out = { ...it };
    if (String(it.listingType || "").toLowerCase() === "service") {
      out.hasServiceLocationPin = !!(it.serviceLocationPin && Number.isFinite(Number(it.serviceLocationPin.lat)) && Number.isFinite(Number(it.serviceLocationPin.lng)));
      delete out.serviceLocationPin; // exact pin is disclosed only through an authorised service agreement/booking
    }
    if (typeof globalThis.__tpServiceAvailabilityForItem === "function" && String(it.listingType || "").toLowerCase() === "service") out.serviceAvailability = globalThis.__tpServiceAvailabilityForItem(it);
    return {...out,...(tp72IsService(it)?{hasServiceLocationPin:!!tp72Pin(it.serviceLocationPin),serviceListingIssue:tp72ListingIssue(it)}:{})};
  }));

  const lite = activeItems.map((it) => {
    const out = { ...it };
    const urls = Array.isArray(it.imageUrls) ? it.imageUrls : (it.imageUrl ? [it.imageUrl] : []);
    const thumb = urls.length ? urls[0] : null;
    // If thumb is a huge base64 blob, don't send it in list responses.
    if (typeof thumb === 'string' && thumb.startsWith('data:') && thumb.length > 2000) {
      out.imageUrl = null;
    } else {
      out.imageUrl = thumb;
    }
    out.imageCount = urls.length;
    delete out.imageUrls;
    if (String(it.listingType || "").toLowerCase() === "service") {
      out.hasServiceLocationPin = !!(it.serviceLocationPin && Number.isFinite(Number(it.serviceLocationPin.lat)) && Number.isFinite(Number(it.serviceLocationPin.lng)));
      delete out.serviceLocationPin;
    }
    if (typeof globalThis.__tpServiceAvailabilityForItem === "function" && String(it.listingType || "").toLowerCase() === "service") {
      out.serviceAvailability = globalThis.__tpServiceAvailabilityForItem(it);
    }
    return {...out,...(tp72IsService(it)?{hasServiceLocationPin:!!tp72Pin(it.serviceLocationPin),serviceListingIssue:tp72ListingIssue(it)}:{})};
  });

  res.json(lite);
});

// Fetch full item details (including imageUrls) when user opens a listing
app.get("/api/items/:id", (req, res) => {
  items.forEach(migrateItemImagesInPlace);
  const idOrCode = String(req.params.id || "");
  const it = items.find((x) => x.id === idOrCode) || findItem(idOrCode);
if (!it || it.archivedAt) return res.status(404).json({ error: "Item not found" });
  const out = { ...it };
  if (typeof globalThis.__tpServiceAvailabilityForItem === "function" && String(it.listingType || "").toLowerCase() === "service") out.serviceAvailability = globalThis.__tpServiceAvailabilityForItem(it);
  res.json(tp72CatalogueItem(out));
});

app.post("/api/items", requireAuth, async (req, res) => {
    const {
  title,
  details,
  price,
  sellerPhone,
  holdHours,
  imageUrl,
  imageUrls,
  availability,
  condition,
} = req.body || {};

  if (!sellerPhone) {
    return res
      .status(400)
      .json({ error: "Missing seller phone number" });
  }

  if (!isProviderRole(req.user.role) && req.user.role !== "admin") {
    return res.status(403).json({ error: "Only sellers and service providers can create listings." });
  }

  if (req.user.phone !== sellerPhone && req.user.role !== "admin") {
    return res.status(403).json({
      error: "You can only list items for your own phone number.",
    });
  }

  if (!title || price == null || !sellerPhone) {
    return res
      .status(400)
      .json({ error: "Missing title, price or seller phone" });
  }

  const createIdempotencyKey = String(req.get("Idempotency-Key") || req.body?.idempotencyKey || "").trim().slice(0, 160);
  const createIdempotencyScope = createIdempotencyKey ? `${String(req.user.phone)}:${createIdempotencyKey}` : "";
  const createLocks = globalThis.__tpItemCreateLocks || (globalThis.__tpItemCreateLocks = new Map());
  if (createIdempotencyKey) {
    const existing = items.find((x) => String(x.sellerPhone) === String(sellerPhone) && String(x.createIdempotencyKey || "") === createIdempotencyKey);
    if (existing) return res.status(200).json({ ...existing, idempotentReplay: true });
  }

  const itemNumber = String(nextItemNumber++);
  if (findItem(itemNumber)) {
    return res.status(409).json({ error: "Item number already exists" });
  }

const cache = new Map();
  const convert = async (u) => {
    if (typeof u !== "string") return "";
    if (!u.startsWith("data:")) return u;
    if (cache.has(u)) return cache.get(u);
    const saved = await persistImageDataUrl(u, {
      prefix: "item",
      folder: `tutopay/catalogue/${String(sellerPhone || "unknown").replace(/[^0-9A-Za-z_-]+/g, "-")}`
    });
    cache.set(u, saved);
    return saved;
  };

  const urlsArray = Array.isArray(imageUrls) ? imageUrls.slice(0, 15) : [];
  const convertedUrls = (await Promise.all(urlsArray.map(convert))).filter(Boolean);
  const firstUrl = imageUrl || (convertedUrls[0] || (urlsArray[0] || ""));
  const convertedFirst = (await convert(firstUrl)) || convertedUrls[0] || "";

  const listingType = req.user.accountRole === "service_provider" || String(req.body.listingType || "").toLowerCase() === "service" ? "service" : "product";
  if (listingType === "service" && typeof globalThis.__tpServiceProviderCanList === "function") {
    const gate = globalThis.__tpServiceProviderCanList(req.user.phone);
    if (gate && gate.ok === false) return res.status(403).json({ error: gate.error || "Service-provider privileges are currently suspended." });
  }
  const serviceCategories = new Set(["home_maintenance","professional_business","technology_digital","education_tutoring","events_creative","transport_delivery","personal_care_wellness","other_review_required"]);
  const serviceCategory = String(req.body.serviceCategory || "").trim().toLowerCase();
  const serviceText = `${title || ""} ${details || ""} ${serviceCategory}`.toLowerCase();
  const serviceDeliveryMode = String(req.body.deliveryMode || "").trim().toLowerCase();
  const serviceOperatingMode = String(req.body.operatingMode || "").trim().toLowerCase();
  const serviceLocationPin = tp72Pin(req.body.serviceLocationPin);
  const prohibited = ["gambling","betting","casino","alcohol","tobacco","nicotine","weapon","firearm","adult service","sexual service","illegal drug","fake document","document forgery","hack account"];
  if (listingType === "service") {
    if (!serviceCategories.has(serviceCategory)) return res.status(400).json({ error: "Select an approved service category." });
    if (prohibited.some((term) => serviceText.includes(term))) return res.status(400).json({ error: "This service is not permitted on TutoPay." });
    const listingIssue=tp72DeliveryError(serviceDeliveryMode,serviceOperatingMode,!!serviceLocationPin);
    if(listingIssue)return res.status(400).json({error:listingIssue,code:'SERVICE_LISTING_INVALID'});
    if (!["per_hour","per_day","per_completion"].includes(String(req.body.chargeBasis || "").trim())) return res.status(400).json({ error: "Select the service charge basis." });
    if (!["solid","discount","negotiable"].includes(String(req.body.rateFlexibility || "").trim())) return res.status(400).json({ error: "Select the service rate terms." });
    if (!String(req.body.serviceArea || "").trim()) return res.status(400).json({ error: "Enter the service location or coverage area." });
    if (!String(req.body.completionEvidence || "").trim()) return res.status(400).json({ error: "State how service completion will be evidenced." });
  }

  const serviceEstimatedDurationMinutes = listingType === "service"
    ? Math.max(15, Math.min(43200, Math.round(Number(req.body.estimatedDurationMinutes || (Number(req.body.estimatedDurationHours || 1) * 60)))))
    : null;
  const serviceAvailabilityMode = listingType === "service"
    ? (serviceEstimatedDurationMinutes <= 300 ? "instant" : (serviceEstimatedDurationMinutes <= 1440 ? "time_bound" : "scheduled"))
    : "";

  if (createIdempotencyKey) {
    const lockAt = Number(createLocks.get(createIdempotencyScope) || 0);
    if (lockAt && Date.now() - lockAt < 30000) return res.status(409).json({ error: "This listing is already being published. Please wait a moment.", code: "IDEMPOTENCY_IN_PROGRESS" });
    createLocks.set(createIdempotencyScope, Date.now());
  }

  const item = {
    id: uuid(),
    code: itemNumber,
    title,
    details: details || "",
    price: Number(price),
    sellerPhone,
    // Product holds do not apply to service bookings. Service timing is controlled
    // by scheduled start, actual start, expected duration and the review window.
    holdHours: listingType === "service" ? null : (holdHours ? Number(holdHours) : 24),
    imageUrl: convertedFirst || "",
    imageUrls: convertedUrls.length ? convertedUrls : (convertedFirst ? [convertedFirst] : []),
    availability: availability || "available",
    condition: listingType === "service" ? "service" : (condition || "used"),
    category: req.body && req.body.category ? String(req.body.category) : "",
    listingType,
    createIdempotencyKey: createIdempotencyKey || null,
    serviceCategory: listingType === "service" ? serviceCategory : "",
    deliveryMode: listingType === "service" ? serviceDeliveryMode : "",
    operatingMode: listingType === "service" ? serviceOperatingMode : "",
    chargeBasis: listingType === "service" ? String(req.body.chargeBasis || "").trim() : "",
    rateFlexibility: listingType === "service" ? String(req.body.rateFlexibility || "").trim() : "",
    serviceArea: listingType === "service" ? String(req.body.serviceArea || "").trim().slice(0, 160) : "",
    serviceLocationPin: listingType === "service" ? serviceLocationPin : null,
    estimatedDuration: listingType === "service" ? String(req.body.estimatedDuration || "").trim().slice(0, 120) : "",
    estimatedDurationMinutes: serviceEstimatedDurationMinutes,
    estimatedDurationHours: listingType === "service" ? serviceEstimatedDurationMinutes / 60 : null,
    availabilityMode: serviceAvailabilityMode,
    completionEvidence: listingType === "service" ? String(req.body.completionEvidence || "").trim().slice(0, 240) : "",
    turnaroundMinutes: listingType === "service" ? Math.max(0, Math.min(240, Number(req.body.turnaroundMinutes || 0))) : 0,
    serviceStreamIds: listingType === "service" ? [...new Set((Array.isArray(req.body.serviceStreamIds) ? req.body.serviceStreamIds : []).map(v => String(v || "").trim()).filter(Boolean))].slice(0, 30) : [],
    servicePolicyVersion: listingType === "service" ? "2.8-location-pinning" : null,
  };

  // v14.3.1: seller-controlled discount / negotiation rules; default is fixed price.
  tpApplyPricingRulesToItem(item, tpPricingRulesFromBody(req.body || {}, Number(price)));

  items.push(item);
  try { await dbUpsertItem(item); } catch (e) { console.error("[items] dbUpsertItem failed:", e && e.message ? e.message : e); }
  finally { if (createIdempotencyScope) createLocks.delete(createIdempotencyScope); }
  res.status(201).json(item);
});

// Public: catalogue for a given seller
app.get("/api/public/seller/:sellerPhone", (req, res) => {
  const phone = req.params.sellerPhone;
  const sellerItems = items.filter((i) => i.sellerPhone === phone).map((item) => {
    const out = { ...item };
    if (String(item.listingType || "").toLowerCase() === "service") {
      out.hasServiceLocationPin = !!(item.serviceLocationPin && Number.isFinite(Number(item.serviceLocationPin.lat)) && Number.isFinite(Number(item.serviceLocationPin.lng)));
      delete out.serviceLocationPin;
    }
    return out;
  });
  res.json(sellerItems);
});

// Public: fetch item by code
app.get("/api/public/item/:code", (req, res) => {
  const codeRaw = String(req.params.code || "").trim();
  const item = findItem(codeRaw);
if (!item) {
    return res.status(404).json({ error: "Item not found." });
  }

  migrateItemImagesInPlace(item);

  res.json({
    id: item.id,
    code: item.code,
    title: item.title,
    details: item.details || "",
    price: item.price,
    holdHours: item.holdHours,
    imageUrl: item.imageUrl,
    imageUrls: Array.isArray(item.imageUrls)
      ? item.imageUrls
      : (item.imageUrl ? [item.imageUrl] : []),
    availability: item.availability,
    condition: item.condition || "used",
    category: item.category || "",
    listingType: item.listingType || "product",
    serviceCategory: item.serviceCategory || "",
    deliveryMode: item.deliveryMode || "",
    operatingMode: item.operatingMode || "",
    chargeBasis: item.chargeBasis || "",
    rateFlexibility: item.rateFlexibility || "",
    serviceArea: item.serviceArea || "",
    estimatedDuration: item.estimatedDuration || "",
    estimatedDurationMinutes: item.estimatedDurationMinutes || (item.estimatedDurationHours ? Math.round(Number(item.estimatedDurationHours) * 60) : null),
    estimatedDurationHours: item.estimatedDurationHours || (item.estimatedDurationMinutes ? Number(item.estimatedDurationMinutes) / 60 : null),
    availabilityMode: item.availabilityMode || "",
    completionEvidence: item.completionEvidence || "",
    turnaroundMinutes: Number(item.turnaroundMinutes || 0),
    serviceStreamIds: Array.isArray(item.serviceStreamIds) ? item.serviceStreamIds : [],
    hasServiceLocationPin: !!(item.serviceLocationPin && Number.isFinite(Number(item.serviceLocationPin.lat)) && Number.isFinite(Number(item.serviceLocationPin.lng))),
    serviceAvailability: (typeof globalThis.__tpServiceAvailabilityForItem === "function" && String(item.listingType || "").toLowerCase() === "service") ? globalThis.__tpServiceAvailabilityForItem(item) : null,
    sellerPhone: item.sellerPhone,
  });
});


// Public: fetch a user's public profile for cross-device display (seller name/logo)
app.get("/api/users/public/:phone", (req, res) => {
  const phone = String(req.params.phone || "").trim();
  if (!phone) return res.status(400).json({ error: "Missing phone" });

  const user = findUserByPhone(phone);
  if (!user) {
    // Return a minimal profile so UI can still show something
    return res.json({
      profile: {
        displayName: phone,
        businessName: "",
        selfieDataUrl: "",
        logoDataUrl: "",
      },
    });
  }

  return res.json(publicProfileResponseForUser(user));
});

// Backwards-compatible alias used by some frontend builds
app.get("/api/public/user/:phone", (req, res) => {
  const phone = String(req.params.phone || "").trim();
  if (!phone) return res.status(400).json({ error: "Missing phone" });

  const user = findUserByPhone(phone);
  if (!user) return res.json({ displayName: phone, businessName: "", avatarUrl: "" });

  const out = publicProfileResponseForUser(user);
  // old clients expect top-level fields
  return res.json({
    displayName: out.displayName,
    businessName: out.businessName,
    avatarUrl: out.avatarUrl,
    profile: out.profile,
  });
});


// -------- Transactions (escrow) --------
app.post("/api/transactions", requireAuth, idempotencyMiddleware, (req, res) => {
  const {
    fromPhone,
    toPhone,
    itemCode,
    amount,
    deliveryMethod,
    deliveryPoint,
    serviceBookingId,
    serviceFulfilmentMethod,
  } = req.body || {};

  if (req.user.role !== "buyer" && req.user.role !== "admin") {
    return res
      .status(403)
      .json({ error: "Only buyers can create transactions." });
  }

  if (req.user.phone !== fromPhone && req.user.role !== "admin") {
    return res.status(403).json({
      error: "You can only create transactions from your own phone number.",
    });
  }

  if (!fromPhone || !toPhone || !itemCode || !amount) {
    return res.status(400).json({ error: "Missing required fields" });
  }

  const itemCodeStr = String(itemCode || "").trim();
  const item = findItem(itemCodeStr);
  if (tp75SameAccount(fromPhone,toPhone) || (item && tp75SameAccount(fromPhone,item.sellerPhone))) return res.status(400).json({error:'You cannot transact with your own account.'});
  if (item && req.user.role!=='admin' && !tpRequestPhoneMatches(toPhone,item.sellerPhone)) return res.status(409).json({error:'The selected recipient does not match the listing owner.'});
  if (item && item.archivedAt) return res.status(409).json({ error: "This listing has been archived by the seller and can no longer start a new transaction." });
  if (item) migrateItemImagesInPlace(item);
  const isServiceItem = !!(item && String(item.listingType || "").toLowerCase() === "service");
  if (!isServiceItem && !deliveryMethod) return res.status(400).json({ error: "Choose the product collection/delivery method." });
  if (isServiceItem && !String(serviceBookingId || "").trim()) {
    return res.status(409).json({ error: "A service payment must come from an agreed service booking. Reopen Requests & Replies and choose Proceed to escrow." });
  }
  const priceNum = Number(amount);
  if (Number.isNaN(priceNum) || priceNum <= 0) {
    return res.status(400).json({ error: "Invalid amount" });
  }

  // 🔹🔹 KYC ENFORCEMENT GOES HERE 🔹🔹
  const buyerUser = findUserByPhone(req.user.phone) || { kycLevel: req.user.kycLevel, kycStatus: req.user.kycStatus };
  ensureUserKycDefaults(buyerUser);
  const kycLevel = tp76Kyc(buyerUser,tp76Role(req));
  const limits = KYC_LIMITS[kycLevel] || KYC_LIMITS.basic;

  // 1) Per-transaction limit
  if (priceNum > limits.maxPerTx) {
    return res.status(400).json({
      error: `Amount exceeds your per-transaction limit for your KYC level (${limits.maxPerTx} ZMW).`,
    });
  }

  // 2) Daily outgoing total limit for this buyer
  const todayStr = new Date().toISOString().slice(0, 10); // "YYYY-MM-DD"
  const todayTotal = transactions
    .filter(
      (t) =>
        t.fromPhone === req.user.phone &&
        typeof t.amount === "number" &&
        t.createdAt &&
        t.createdAt.startsWith(todayStr)
    )
    .reduce((sum, t) => sum + t.amount, 0);

  if (todayTotal + priceNum > limits.maxDaily) {
    return res.status(400).json({
      error: `This payment would exceed your daily limit for your KYC level (${limits.maxDaily} ZMW total per day).`,
    });
  }
  // 🔹🔹 END KYC ENFORCEMENT 🔹🔹

  const now = new Date();
const holdDurationHours = isServiceItem
  ? null
  : (item && item.holdHours != null ? Number(item.holdHours) : 24);

// Hold countdown starts when seller confirms "Hold item"
const holdExpiresAt = null;

const tx = {
    id: uuid(),
    fromPhone,
    toPhone,
  itemCode: itemCodeStr,
    amount: priceNum,
    deliveryMethod: isServiceItem ? "service_fulfilment" : deliveryMethod,
    deliveryPoint: isServiceItem ? "" : (deliveryPoint || ""),
    liveLocation: null, // { lat, lng, updatedAt }
    status: "pending_payment",
    createdAt: nowIso(),
    paymentProvider: PAYMENTS_MODE,
    paymentStatus: "unpaid",
    paymentRef: null,
    paidAt: null,
    holdDurationHours: holdDurationHours,

    holdExpiresAt,
    holdStartedAt: null,
    transitStartedAt: null,
    completedAt: null,
    disputeActive: false,
    dispute: null,
    disputeDocs: [],
    requestedServiceBookingId: String(serviceBookingId || "").trim() || null,
    requestedServiceFulfilmentMethod: String(serviceFulfilmentMethod || "").trim().toLowerCase() || null,
    itemSnapshot: item
      ? {
          code: item.code,
          title: item.title,
          details: item.details || "",
          price: item.price,
          holdHours: isServiceItem ? null : item.holdHours,
          imageUrl: item.imageUrl || "",
          imageUrls: Array.isArray(item.imageUrls)
            ? item.imageUrls
            : item.imageUrl
            ? [item.imageUrl]
            : [],
          listingType: item.listingType || "product",
          serviceCategory: item.serviceCategory || "",
          deliveryMode: item.deliveryMode || "",
          operatingMode: item.operatingMode || "",
          serviceArea: item.serviceArea || "",
          estimatedDurationMinutes: item.estimatedDurationMinutes || null,
          availabilityMode: item.availabilityMode || "",
        }
      : null,
  };
  ensureTxReconDefaults(tx);
  if (typeof globalThis.__tpAttachServiceAgreementToTransaction === "function") {
    const serviceLink = globalThis.__tpAttachServiceAgreementToTransaction(tx);
    if (serviceLink && serviceLink.error) {
      return res.status(409).json({ error: serviceLink.error });
    }
  }

  transactions.push(tx);
  if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
  logAudit(req, "tx_create", {
  txId: tx.id,
  fromPhone,
  toPhone,
  itemCode: itemCodeStr,
  amount: priceNum,
  deliveryMethod,
  deliveryPoint: deliveryPoint || "",
});
res.status(201).json(tx);
});

// Option B: initiate payment AFTER escrow is created
app.post("/api/transactions/:id/pay", requireAuth, payLimiter, idempotencyMiddleware, async (req, res) => {
  const id = req.params.id;
  const tx = transactions.find((t) => t.id === id);
  if (!tx) return res.status(404).json({ error: "Transaction not found" });

  const isBuyer = req.user.phone === tx.fromPhone && (req.user.role === "buyer" || req.user.role === "admin");
  const isAdmin = req.user.role === "admin";
  if (!isBuyer && !isAdmin) {
    return res.status(403).json({ error: "Only the buyer can initiate payment." });
  }
  if (tx.serviceBookingId && typeof globalThis.__tpServicePaymentGate === "function") {
    const gate = globalThis.__tpServicePaymentGate(tx,'pay');
    if (gate && gate.ok === false) return res.status(409).json({ error: gate.error || "This service payment window is no longer active." });
  }

  if (tx.paymentStatus === "paid" || tx.status !== "pending_payment") {
    if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
    return res.json(tx);
  }

  if (PAYMENTS_MODE === "demo") {
    tx.paymentProvider = "demo";
    tx.paymentStatus = "paid";
    markPartnerProcessing(tx, { provider: "demo", collectionStatus: "SUCCESSFUL", settlementStatus: "pending_workflow", lastCollectionCallbackAt: nowIso() });
    tx.paymentRef = tx.paymentRef || ("demo_" + uuid());
    tx.collectionReconciled = false;
    tx.paidAt = nowIso();
    tx.status = "pending"; // now seller can hold
    recordLedger(req, tx, "deposit_confirmed", { reference: tx.paymentRef, provider: "demo", notes: "Demo payment confirmed" });
    logAudit(req, "tx_pay_demo", { txId: tx.id, paymentRef: tx.paymentRef });
    if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
    return res.json(tx);
  }

  // ===== Airtel Money sandbox (Collection / USSD Push) =====
  if (PAYMENTS_MODE === "airtel_sandbox") {
    tx.paymentProvider = "airtel_sandbox";
    tx.paymentStatus = "pending";
    tx.paymentRef = tx.paymentRef || uuid();
    markPartnerProcessing(tx, { provider: "airtel_sandbox", collectionStatus: "PENDING", paymentExecutionBy: "licensed_partner", lastCollectionReference: tx.paymentRef });

    const msisdn = airtelMsisdnFromPhone(tx.fromPhone);

    try {
      const resp = await airtelInitiateCollection({
        msisdn,
        amount: tx.amount,
        transactionId: tx.paymentRef,
        reference: `TutoPay-${tx.id}`,
      });

      tx.paymentMeta = tx.paymentMeta || {};
      tx.paymentMeta.airtel = {
        initiatedAt: nowIso(),
        transactionId: tx.paymentRef,
        response: resp,
      };

      recordLedger(req, tx, "deposit_initiated", { reference: tx.paymentRef, provider: "airtel_sandbox", notes: "Airtel collection initiated" });
      logAudit(req, "tx_pay_airtel_start", {
        txId: tx.id,
        paymentRef: tx.paymentRef,
        msisdn,
      });

      if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
      return res.json(tx);
    } catch (err) {
      console.error("Airtel initiate error:", err);
      if(tx.serviceBookingId && tx.paymentStatus==='paid')return res.json(tx);
      // A timeout is not proof that the service collection failed; retain its reference for verification.
      if(!tx.serviceBookingId)tx.paymentStatus = "unpaid"; // allow retry for products
      if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
      return res.status(502).json({
        error:
          "Airtel Money sandbox payment initiation failed. " +
          (err && err.message ? err.message : ""),
      });
    }
  } else if (PAYMENTS_MODE === "mtn_sandbox") {
    // ===== MTN MoMo sandbox (Collections: RequestToPay) =====
    try {
      const phone = (req.body && req.body.phone) || (req.user && req.user.phone) || "";
      if (!phone) return res.status(400).json({ error: "phone is required" });

      if(tx.serviceBookingId){tx.serviceCollectionInFlight=true;tx.serviceCollectionAttemptedAt=nowIso();tx.paymentRef=crypto.randomUUID();tx.paymentProvider='mtn_momo';tx.paymentStatus='pending';if(dbEnabled())await dbUpsertTransaction(tx);}
      const { referenceId } = await momoRequestToPay({
        ...(tx.serviceBookingId?{referenceId:tx.paymentRef}:{}),
        amount: tx.amount,
        msisdn: phone,
        externalId: tx.id,
        payerMessage: "TutoPay transaction payment",
        payeeNote: "Transaction payment",
        callbackUrl: MOMO_CALLBACK_URL,
      });

      // A fast callback can confirm collection while the request-to-pay HTTP call is still awaiting its reply.
      if(tx.serviceBookingId && tx.paymentStatus==='paid'){
        tx.serviceCollectionInFlight=false;
        if(dbEnabled())await dbUpsertTransaction(tx);
        return res.json(tx);
      }
      tx.paymentProvider = "mtn_momo";
      tx.paymentStatus = "pending";
      tx.paymentRef = referenceId;
      if(tx.serviceBookingId)tx.serviceCollectionInFlight=false;
      markPartnerProcessing(tx, { provider: "mtn_momo", collectionStatus: "PENDING", paymentExecutionBy: "licensed_partner", lastCollectionReference: referenceId });
      recordLedger(req, tx, "deposit_initiated", { reference: referenceId, provider: "mtn_momo", notes: "MTN collection initiated" });
      logAudit(req, "tx_pay_mtn_start", { txId: tx.id, provider: "mtn_momo", paymentRef: referenceId });
    } catch (err) {
      console.error("MTN MoMo sandbox requesttopay failed:", { message: err && err.message, status: err && (err.status || err.statusCode), body: err && err.body });
      return res.status(502).json({
        error:
          "MTN MoMo sandbox payment initiation failed. " +
          (err && err.message ? err.message : ""),
      });
    }
  } else {

    // ===== Default / other providers (placeholder) =====
    tx.paymentProvider = PAYMENTS_MODE;
    tx.paymentStatus = "pending";
    tx.paymentRef = tx.paymentRef || uuid();
    markPartnerProcessing(tx, { provider: PAYMENTS_MODE, collectionStatus: "PENDING", paymentExecutionBy: "licensed_partner", lastCollectionReference: tx.paymentRef });
    recordLedger(req, tx, "deposit_initiated", { reference: tx.paymentRef, provider: PAYMENTS_MODE, notes: "Payment initiated" });
    logAudit(req, "tx_pay_start", { txId: tx.id, provider: PAYMENTS_MODE, paymentRef: tx.paymentRef });

  }

  if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
  return res.json(tx);
});

app.post("/api/transactions/:id/payment/requery", requireAuth, requeryLimiter, idempotencyMiddleware, async (req, res) => {
  const id = req.params.id;
  const tx = transactions.find((t) => t.id === id);
  if (!tx) return res.status(404).json({ error: "Transaction not found" });

  const isBuyer = req.user.phone === tx.fromPhone && (req.user.role === "buyer" || req.user.role === "admin");
  const isSeller = req.user.phone === tx.toPhone && (req.user.role === "seller" || req.user.role === "admin");
  const isAdmin = req.user.role === "admin";
  if (!isBuyer && !isSeller && !isAdmin) {
    return res.status(403).json({ error: "Not allowed." });
  }

  // If already paid, nothing to do
  if (tx.paymentStatus === "paid" || (!tx.serviceBookingId && tx.status === "pending")) {
    if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
    return res.json(tx);
  }
  if (tx.serviceBookingId && typeof globalThis.__tpServicePaymentGate === "function") {
    const gate = globalThis.__tpServicePaymentGate(tx,'requery');
    if (gate && gate.ok === false) return res.status(409).json({ error: gate.error || "This service payment window is no longer active." });
  }

  // ===== Airtel Money sandbox status check =====
  const provider = String(tx.paymentProvider || PAYMENTS_MODE || "").toLowerCase();
  if (provider === "airtel_sandbox") {
    if (!tx.paymentRef) {
      if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
      return res.json(tx);
    }

    try {
      const resp = await airtelCheckCollectionStatus(tx.paymentRef);
      if(tx.serviceBookingId && tx.paymentStatus==='paid')return res.json(tx);

      // Common: resp.data.data.transaction.status OR resp.data.transaction.status OR resp.transaction.status
      const t =
        (resp && resp.data && resp.data.data && resp.data.data.transaction) ||
        (resp && resp.data && resp.data.transaction) ||
        (resp && resp.data && resp.data.txn) ||
        (resp && resp.transaction) ||
        null;

      const status = t && t.status ? String(t.status) : null;
      const message = t && t.message ? String(t.message) : null;

      tx.paymentMeta = tx.paymentMeta || {};
      tx.paymentMeta.airtel = tx.paymentMeta.airtel || {};
      tx.paymentMeta.airtel.lastRequeryAt = nowIso();
      tx.paymentMeta.airtel.lastStatus = status;
      tx.paymentMeta.airtel.lastMessage = message;
      tx.paymentMeta.airtel.lastResponse = resp;

      if (status === "TS") {
        tx.paymentProvider = "airtel_sandbox";
        tx.paymentStatus = "paid"; if(tx.serviceBookingId)tx.serviceCollectionInFlight=false;
        tx.paidAt = nowIso();
        tx.collectionReconciled = false;
        tx.status = "pending"; // seller can now hold
        recordLedger(req, tx, "deposit_confirmed", { reference: tx.paymentRef, provider: "airtel_sandbox" });
        logAudit(req, "tx_pay_airtel_paid", { txId: tx.id, paymentRef: tx.paymentRef });
      } else if (status === "TF") {
        tx.paymentProvider = "airtel_sandbox";
        tx.paymentStatus = "failed"; if(tx.serviceBookingId)tx.serviceCollectionInFlight=false;
        tx.status = "pending_payment"; // allow buyer to try again
        logAudit(req, "tx_pay_airtel_failed", { txId: tx.id, paymentRef: tx.paymentRef, message });
      } else {
        // TIP (in progress), TA (ambiguous), or unknown
        tx.paymentProvider = "airtel_sandbox";
        tx.paymentStatus = "pending";
        logAudit(req, "tx_pay_airtel_pending", { txId: tx.id, paymentRef: tx.paymentRef, status, message });
      }

      if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
      return res.json(tx);
    } catch (err) {
      console.error("Airtel requery error:", err);
      return res.status(502).json({
        error:
          "Airtel Money sandbox status check failed. " +
          (err && err.message ? err.message : ""),
      });
    }
  } else if (tx.paymentProvider === "mtn_momo") {
    try {
      const data = await momoGetRequestToPayStatus(tx.paymentRef);
      if(tx.serviceBookingId && tx.paymentStatus==='paid')return res.json(tx);
      const st = (data && data.status) ? String(data.status).toUpperCase() : "";

      if (st === "SUCCESSFUL") {
        tx.paymentStatus = "paid"; if(tx.serviceBookingId)tx.serviceCollectionInFlight=false;
        tx.status = "pending"; // seller can now hold
        tx.paidAt = tx.paidAt || nowIso();
        tx.collectionReconciled = false;
        recordLedger(req, tx, "deposit_confirmed", { reference: tx.paymentRef, provider: "mtn_momo" });
        logAudit(req, "tx_pay_mtn_success", { txId: tx.id, paymentRef: tx.paymentRef });
        momoLog("requery_success", { txId: tx.id, paymentRef: tx.paymentRef, status: st });
      } else if (st === "FAILED" || st === "REJECTED") {
        tx.paymentStatus = "failed"; if(tx.serviceBookingId)tx.serviceCollectionInFlight=false;
        tx.status = "pending_payment"; // allow buyer to retry
        momoLog("requery_failed", { txId: tx.id, paymentRef: tx.paymentRef, status: st });
        logAudit(req, "tx_pay_mtn_failed", { txId: tx.id, paymentRef: tx.paymentRef, status: st, data });
      } else {
        momoLog("requery_pending", { txId: tx.id, paymentRef: tx.paymentRef, status: st || "PENDING" });
        tx.paymentStatus = "pending";
      }
    } catch (err) {
      console.error("MTN MoMo status requery failed:", { message: err && err.message, status: err && (err.status || err.statusCode), body: err && err.body });
      // keep existing status if requery fails
    }
  }

  // Default: no provider integration yet
  if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
  return res.json(tx);
});

// MTN MoMo Disbursement (payout to seller)
app.post("/api/transactions/:id/payout", requireAuth, payoutLimiter, idempotencyMiddleware, async (req, res) => {
  const id = String(req.params.id || "");
  const tx = transactions.find((t) => String(t.id) === id);
  if (!tx) return res.status(404).json({ error: "Transaction not found" });

  // Phase 2 segregation of duties: users and Admin approve workflow outcomes;
  // only Finance sends a validated instruction to the licensed partner rail.
  if (String(req.user.role || "").toLowerCase() !== "finance_agent") {
    return res.status(403).json({ error: "Payout execution is restricted to the Finance action queue." });
  }

  if (tx.serviceBookingId&&(tx.serviceOverrun70?.settlementReviewRequired||globalThis.__tp65ClassicEngine?.bookings.find(b=>String(b.id)===String(tx.serviceBookingId))?.overrun70?.settlementReviewRequired))return res.status(409).json({error:'Adjusted service payout requires reconciled split settlement; routine payout disabled.'});
  if (tx.status !== "completed") {
    return res.status(400).json({ error: "Transaction must be completed before payout" });
  }
  if (tx.paymentStatus !== "paid") {
    return res.status(400).json({ error: "Payment is not marked as paid" });
  }

  // Prevent duplicate payouts
  if (tx.disbursement && (tx.disbursement.status === "pending" || tx.disbursement.status === "successful")) {
    return res.status(400).json({ error: `Disbursement already ${tx.disbursement.status}` });
  }

  const amount = tx.amount;
  const currency = tx.currency || process.env.MOMO_CURRENCY || "ZMW";
  const payeeMsisdn = tx.toPhone;

  try {
    const { referenceId } = await momoDisburseTransfer({
      amount,
      currency,
      payeeMsisdn,
      externalId: String(tx.id),
      payerMessage: `TutoPay payout for TX ${tx.id}`,
      payeeNote: `TutoPay payout for TX ${tx.id}`,
    });

    tx.disbursement = {
      referenceId,
      status: "pending",
      startedAt: Date.now(),
      processedBy: "licensed_partner",
    };
    markPartnerProcessing(tx, {
      payoutStatus: "pending",
      provider: "mtn_momo_disbursement",
      settlementBy: "licensed_partner",
      payoutInitiatedAt: nowIso(),
      lastPayoutReference: referenceId,
    });
    recordLedger(req, tx, "payout_initiated", { reference: referenceId, provider: "mtn_momo_disbursement", amount, currency, notes: "Seller payout initiated" });

    logAudit(req, "mtn_disbursement_initiated", {
      txId: tx.id,
      referenceId,
      amount,
      currency,
      payeeMsisdn: momoNormalizeMsisdn(payeeMsisdn),
      by: req.user.phone,
    });

    if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }

    return res.json({ ok: true, referenceId, status: tx.disbursement.status });
  } catch (e) {
    console.error("MTN DISBURSEMENT failed:", e?.message || e);
    return res.status(502).json({ error: "Disbursement failed", detail: e?.message || String(e) });
  }
});

app.get("/api/transactions/:id/payout-status", requireAuth, async (req, res) => {
  const id = String(req.params.id || "");
  const tx = transactions.find((t) => String(t.id) === id);
  if (!tx) return res.status(404).json({ error: "Transaction not found" });

  if (req.user.role !== "admin" && req.user.phone !== tx.toPhone && req.user.phone !== tx.fromPhone) {
    return res.status(403).json({ error: "Not allowed" });
  }

  if (!tx.disbursement?.referenceId) {
    return res.status(400).json({ error: "No disbursement started for this transaction" });
  }

  try {
    const status = await momoGetTransferStatus(tx.disbursement.referenceId);

    // Keep raw status for visibility
    tx.disbursement.lastStatus = status;

    const st = String(status?.status || "").toUpperCase();
    if (st.includes("SUCCESS")) tx.disbursement.status = "successful";
    else if (st.includes("FAIL") || st.includes("REJECT")) tx.disbursement.status = "failed";
    else tx.disbursement.status = "pending";

    if (tx.disbursement.status === "successful") {
      tx.payoutReconciled = false;
      markPartnerProcessing(tx, { payoutStatus: "successful", settlementStatus: "settled", lastPayoutReference: tx.disbursement.referenceId, lastPayoutCheckAt: nowIso() });
      recordLedger(req, tx, "payout_completed", { reference: tx.disbursement.referenceId, provider: "mtn_momo_disbursement", notes: "Seller payout successful" });
    } else if (tx.disbursement.status === "failed") {
      markPartnerProcessing(tx, { payoutStatus: "failed", settlementStatus: "failed", lastPayoutReference: tx.disbursement.referenceId, lastPayoutCheckAt: nowIso() });
      recordLedger(req, tx, "payout_failed", { reference: tx.disbursement.referenceId, provider: "mtn_momo_disbursement", notes: "Seller payout failed" });
    }

    tx.disbursement.updatedAt = Date.now();

    logAudit(req, "mtn_disbursement_status", {
      txId: tx.id,
      referenceId: tx.disbursement.referenceId,
      status: tx.disbursement.status,
      raw: status,
    });

    if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }

    return res.json({ ok: true, referenceId: tx.disbursement.referenceId, status: tx.disbursement.status, raw: status });
  } catch (e) {
    console.error("MTN DISBURSEMENT status check failed:", e?.message || e);
    return res.status(502).json({ error: "Status check failed", detail: e?.message || String(e) });
  }
});




// Auto-resolve certain dispute states (e.g. auto-refund after 72h)
function maybeAutoResolveDispute(tx) {
  if (!tx.disputeActive || !tx.dispute) return;
  // Silence after commencement is not evidence of non-delivery.
  if(tx.serviceBookingId&&(tx.serviceStartedAt||globalThis.__tp65ClassicEngine?.bookings.find(b=>String(b.id)===String(tx.serviceBookingId))?.actualStartedAt)&&tx.dispute.type==='escrow_refund'&&tx.dispute.autoRefundAfter){
    tx.dispute.autoRefundAfter=null;tx.dispute.status='pending_admin_review';if(dbEnabled())dbUpsertTransaction(tx).catch(()=>{});return;
  }

  if (
    tx.dispute.type === "escrow_refund" &&
    tx.dispute.status === "pending_seller_response" &&
    tx.dispute.autoRefundAfter
  ) {
    const deadlineTs = Date.parse(tx.dispute.autoRefundAfter);
    if (!Number.isNaN(deadlineTs) && Date.now() >= deadlineTs) {
      tx.dispute.status = "auto_refunded";
      tx.dispute.resolvedAt = nowIso();
      tx.disputeActive = false;
      tx.status = "refunded";
      tx.payoutReconciled = true;
      recordLedger(null, tx, "refund_completed", { actorPhone: "system", actorRole: "system", notes: "Auto-refund after seller timeout" });
    }
  }
}

app.get("/api/transactions", requireAuth, async (req, res) => {
  // Refresh time-driven service-booking states before returning transaction
  // cards, so the client only sees start/delivery actions authorized by the
  // backend's canonical schedule.
  let serviceReadError=false;
  try { const e=globalThis.__tp65ClassicEngine; if(e){await e.load();e.prune();}else if(typeof globalThis.__tpServiceRefreshStates==='function')globalThis.__tpServiceRefreshStates(); }
  catch(err){serviceReadError=true;console.error('[v068] service state refresh failed:',err.message); }
  transactions.forEach(maybeAutoResolveDispute);
  if (isAccountingRole(req.user.role)) {
    transactions.forEach((tx) => {
      ensureTxReconDefaults(tx);
      refreshReconciliationWorkState(tx);
    });
  }

  let view = transactions;
  // Internal staff consoles need platform-wide visibility for operational work.
  // Public buyers/sellers still only see their own transactions.
  if (req.user.role !== "admin" && !isInternalStaffRole(req.user.role)) {
    view = transactions.filter(
      (t) => (t.fromPhone === req.user.phone || t.toPhone === req.user.phone) && !tpArchivedForUser(t, req.user.phone)
    );
  }

  // Explicit authoritative delivery projection. Never infer payment from a UI status.
  res.set('X-TutoPay-Service-Build','0.69');
  res.set('Cache-Control','private, no-store, max-age=0');
  res.json(view.filter(t=>tp76Visible(req,t)).map(t=>t.serviceBookingId?{...t,serviceDelivery:globalThis.__tp68DeliveryView(t,serviceReadError)}:t));
});

// Advance or update a transaction state
app.post("/api/transactions/:id/action", requireAuth, idempotencyMiddleware, (req, res) => {
  const { action } = req.body || {};
  const id = req.params.id;
  const tx = transactions.find((t) => t.id === id);

  if (!tx) return res.status(404).json({ error: "Transaction not found" });
  if (!action) return res.status(400).json({ error: "Missing action" });
  
    const isBuyer =
    req.user.phone === tx.fromPhone && req.user.role === "buyer";
  const isSeller =
    req.user.phone === tx.toPhone && req.user.role === "seller";
  const isAdmin = req.user.role === "admin";

  if (action.startsWith("buyer_") && !isBuyer && !isAdmin) {
    return res
      .status(403)
      .json({ error: "Only the buyer can perform this action." });
  }

  if (action.startsWith("seller_") && !isSeller && !isAdmin) {
    return res
      .status(403)
      .json({ error: "Only the seller can perform this action." });
  }

  // 🔒 Dispute freeze – block normal actions while dispute is active
  const frozenActions = [
    "seller_hold",
    "seller_start_delivery",
    "seller_mark_delivered",
    "buyer_confirm_collected",
    "buyer_confirm_received",
  ];

  if (tx.disputeActive && frozenActions.includes(action) && !isAdmin) {
    return res.status(400).json({
      error:
        "Transaction is under dispute – actions are frozen until the issue is resolved.",
    });
  }
  if (tx.serviceBookingId && ["seller_hold","seller_start_delivery","seller_mark_delivered"].includes(action) && !isAdmin) {
    return res.status(409).json({ error: "Product delivery controls do not apply to service bookings. Use the service start/delivery controls." });
  }
  const prevStatus = tx.status;
  const now = nowIso();

  switch (action) {
    case "seller_hold": {
      // Option B: cannot hold until buyer payment is confirmed
      if (tx.status === "pending_payment" || tx.paymentStatus !== "paid") {
        return res.status(400).json({ error: "Cannot hold item until payment is confirmed." });
      }

      if (tx.deliveryMethod !== "self_collect" || tx.status !== "pending") {
        return res
          .status(400)
          .json({ error: "Cannot hold item in current state" });
      }
      tx.status = "held";
tx.holdStartedAt = now;
const hrs = Number(tx.holdDurationHours || 24);
tx.holdExpiresAt = new Date(Date.now() + hrs * 60 * 60 * 1000).toISOString();
recordLedger(req, tx, "escrow_held", { notes: "Seller confirmed item held" });
break;
    }

    case "seller_start_delivery": {
      if (tx.deliveryMethod === "self_collect" || tx.status !== "pending") {
        return res
          .status(400)
          .json({ error: "Cannot start delivery in current state" });
      }
      tx.status = "in_transit";
      tx.transitStartedAt = now;
      break;
    }

    case "seller_mark_delivered": {
      if (tx.deliveryMethod === "self_collect" || tx.status !== "in_transit") {
        return res
          .status(400)
          .json({ error: "Cannot mark delivered in current state" });
      }
      tx.status = "delivered";
      break;
    }

    case "buyer_confirm_collected": {
      if(tx.serviceBookingId)return res.status(409).json({error:"Use service completion, rating and release controls for a service booking."});
      if (
        tx.deliveryMethod !== "self_collect" ||
        !["held", "delivered"].includes(tx.status)
      ) {
        return res
          .status(400)
          .json({ error: "Cannot confirm collected in current state" });
      }
      tx.status = "completed";
      tx.completedAt = now;
      if (tx.serviceBookingId) {
        tx.serviceFulfilmentStatus = "completed_confirmed";
        tx.serviceBuyerConfirmedAt = now;
      }
      tx.payoutReconciled = false;
      recordLedger(req, tx, "escrow_completed", { notes: "Buyer confirmed collection" });
      break;
    }

    case "buyer_confirm_received": {
      const adjustedBooking=tx.serviceBookingId&&globalThis.__tp65ClassicEngine?.bookings.find(b=>String(b.id)===String(tx.serviceBookingId));
      if(tx.serviceBookingId&&(adjustedBooking?.overrun70?.settlementReviewRequired||tx.serviceOverrun70?.settlementReviewRequired))return res.status(409).json({error:'Adjusted service settlement requires staff review; ordinary full-value release is disabled.'});
      const serviceReleaseReady = !!tx.serviceBookingId &&
        String(tx.serviceFulfilmentStatus || "").toLowerCase() === "ready_for_release" &&
        tx.status === "delivered" && tx.paymentStatus === "paid" && !tx.disputeActive && !tx.servicePaymentReviewRequired && !tx.servicePaymentVerificationRequired &&
        !!tx.serviceClientCompletedAt && !!tx.serviceClientRatingSubmittedAt;
      if (!serviceReleaseReady && (
        tx.deliveryMethod === "self_collect" ||
        !["in_transit", "delivered"].includes(tx.status)
      )) {
        return res
          .status(400)
          .json({ error: "Cannot confirm received in current state" });
      }
      if (tx.serviceBookingId && !serviceReleaseReady) {
        return res.status(409).json({ error: "Confirm service completion and submit the client rating before release." });
      }
      tx.status = "completed";
      tx.completedAt = now;
      if (tx.serviceBookingId) {
        tx.serviceFulfilmentStatus = "completed";
        tx.serviceBuyerConfirmedAt = now;
        if (typeof globalThis.__tpServiceMarkReleased === "function") globalThis.__tpServiceMarkReleased(tx, now);
      }
      tx.payoutReconciled = false;
      recordLedger(req, tx, "escrow_completed", { notes: tx.serviceBookingId ? "Client rated service and confirmed protected payment release" : "Buyer confirmed delivery received" });
      break;
    }

    case "open_dispute": {
      // Legacy simple dispute toggle (kept for backward compatibility)
      tx.disputeActive = true;
      tx.status = "disputed";
      break;
    }

    default:
      return res.status(400).json({ error: "Unknown action" });
  }

    logAudit(req, "tx_action", {
    txId: tx.id,
    action,
    prevStatus,
    newStatus: tx.status,
  });

  if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
    return res.json(tx);
});


// Structured dispute / issue opening (buyer or seller)
app.post("/api/transactions/:id/dispute", requireAuth, (req, res) => {
  const id = req.params.id;
  const tx = transactions.find((t) => t.id === id);
  if (!tx) return res.status(404).json({ error: "Transaction not found" });

  const isBuyer =
    req.user.phone === tx.fromPhone && req.user.role === "buyer";
  const isSeller =
    req.user.phone === tx.toPhone && req.user.role === "seller";
  const isAdmin = req.user.role === "admin";

  if (!isBuyer && !isSeller && !isAdmin) {
    return res
      .status(403)
      .json({ error: "Only buyer, seller, or admin can open a dispute." });
  }

  const { type, reasonCode, reasonText, openedBy } = req.body || {};
  const allowedTypes = ["escrow_refund", "report_seller", "report_admin"];

  if (!type || !allowedTypes.includes(type)) {
    return res.status(400).json({ error: "Invalid or missing dispute type" });
  }

  if (tx.disputeActive) {
    return res
      .status(400)
      .json({ error: "There is already an active issue on this transaction" });
  }

  // Only allow refund-style disputes while money is still locked in escrow
  const refundableStatuses = ["pending", "held", "in_transit", "delivered", "disputed"];
  if (type === "escrow_refund") {
    if (!refundableStatuses.includes(tx.status)) {
      return res
        .status(400)
        .json({ error: "Escrow refund can only be requested while funds are still held" });
    }
    if (tx.holdExpiresAt && Date.now() > Date.parse(tx.holdExpiresAt)) {
      return res
        .status(400)
        .json({ error: "Holding period has expired – refund window has closed" });
    }
  }

  const now = nowIso();
  const dispute = {
    id: uuid(),
    type,
    openedBy: openedBy || "buyer",
    reasonCode: reasonCode || null,
    reasonText: reasonText || "",
    status: type === "escrow_refund" ? "pending_seller_response" : "pending_admin_review",
    openedAt: now,
    sellerDecision: null,
    autoRefundAfter:
      type === "escrow_refund"
        ? new Date(Date.now() + 72 * 60 * 60 * 1000).toISOString()
        : null,
    previousTxStatus: tx.status || null,
  };

  tx.disputeActive = true;
  tx.dispute = dispute;
  tx.status = "disputed";

   logAudit(req, "dispute_open", {
    txId: tx.id,
    type,
    openedBy: tx.dispute.openedBy,
    reasonCode: tx.dispute.reasonCode,
    reasonText: tx.dispute.reasonText,
  });

  if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
    return res.json(tx);
});

// Seller decision on an escrow refund request
app.post("/api/transactions/:id/dispute/decision", requireAuth, (req, res) => {
  const id = req.params.id;
  const tx = transactions.find((t) => t.id === id);
  if (!tx) return res.status(404).json({ error: "Transaction not found" });

  const isSeller =
    req.user.phone === tx.toPhone && req.user.role === "seller";
  const isAdmin = req.user.role === "admin";

  if (!isSeller && !isAdmin) {
    return res
      .status(403)
      .json({ error: "Only the seller or admin can decide on this dispute." });
  }

  const { decision, reasonCode, reasonText, otpId, otpCode } = req.body || {};

  if (!tx.disputeActive || !tx.dispute) {
    return res.status(400).json({ error: "No active dispute on this transaction" });
  }

  if (tx.dispute.type !== "escrow_refund") {
    return res
      .status(400)
      .json({ error: "This dispute does not support seller decisions in the app" });
  }

  if (tx.dispute.status !== "pending_seller_response") {
    return res
      .status(400)
      .json({ error: "Dispute is not waiting for seller response" });
  }

  if (!decision || !["agree", "disagree"].includes(decision)) {
    return res.status(400).json({ error: "Missing or invalid decision" });
  }

  // 🔐 OTP check only when seller agrees to refund (admin can bypass)
  if (decision === "agree" && isSeller) {
    if (!otpId || !otpCode) {
      return res
        .status(400)
        .json({ error: "OTP is required to confirm refund." });
    }

    const otp = otps.get(otpId);
    if (!otp || otp.used) {
      return res
        .status(400)
        .json({ error: "Invalid or expired OTP (not found)." });
    }

    if (
      otp.userPhone !== req.user.phone ||
      otp.purpose !== "seller_refund_agree" ||
      otp.txId !== tx.id
    ) {
      return res
        .status(400)
        .json({ error: "OTP does not match this refund action." });
    }

    if (Date.now() > otp.expiresAt) {
      return res
        .status(400)
        .json({ error: "OTP has expired. Please request a new one." });
    }

    if (String(otp.code).trim() !== String(otpCode).trim()) {
      return res.status(400).json({ error: "Incorrect OTP code." });
    }

    // Mark OTP as used
    otp.used = true;
  }

  const now = nowIso();
  tx.dispute.sellerDecision = {
    decision,
    reasonCode: reasonCode || null,
    reasonText: reasonText || "",
    decidedAt: now,
  };

  if (decision === "agree"&&(tx.serviceOverrun70?.settlementReviewRequired||globalThis.__tp65ClassicEngine?.bookings.find(b=>String(b.id)===String(tx.serviceBookingId))?.overrun70?.settlementReviewRequired)) {
    tx.dispute.status='pending_admin_review';tx.dispute.autoRefundAfter=null;tx.dispute.reasonText=String(tx.dispute.reasonText||'')+' · Provider agrees to refund; adjusted service requires reconciliation and separate settlement.';
  } else if (decision === "agree") {
    tx.dispute.status = "seller_agreed_refund";
    tx.dispute.resolvedAt = now;
    tx.disputeActive = false;
    tx.status = "refunded";
    tx.payoutReconciled = true;
    recordLedger(req, tx, "refund_completed", { notes: "Seller agreed refund via dispute flow" });
  } else {
    tx.dispute.status = "seller_disagreed";
  }

   logAudit(req, "dispute_decision", {
    txId: tx.id,
    decision,
    reasonCode: reasonCode || null,
    reasonText: reasonText || "",
    bySeller: isSeller,
    byAdmin: isAdmin,
    disputeStatus: tx.dispute.status,
    txStatus: tx.status,
  });

  if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }


  res.json(tx);
});

// Upload a supporting document for a dispute (up to 10 MB)
app.post("/api/transactions/:id/dispute/upload", requireAuth, (req, res) => {
  disputeUpload.single("file")(req, res, async (err) => {
    if (err) {
      if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
        return res.status(413).json({ error: "File too large (max 10 MB)" });
      }
      return res.status(400).json({ error: err.message || "Upload failed" });
    }

    const id = req.params.id;
    const tx = transactions.find((t) => t.id === id);
    if (!tx) {
      removeTemporaryUpload(req.file && req.file.path);
      return res.status(404).json({ error: "Transaction not found" });
    }

    if (!tx.disputeActive || !tx.dispute) {
      removeTemporaryUpload(req.file && req.file.path);
      return res.status(400).json({ error: "No active dispute on this transaction" });
    }

    if (!req.file) {
      return res.status(400).json({ error: "No file uploaded" });
    }

    if (!Array.isArray(tx.disputeDocs)) {
      tx.disputeDocs = [];
    }

    let storage;
    try {
      storage = await persistEvidenceUpload(req.file, { folder:"tutopay/evidence", prefix:"evidence" });
    } catch (storageError) {
      console.error("[evidence] durable upload failed:", storageError && storageError.cause && storageError.cause.message ? storageError.cause.message : storageError.message);
      return res.status(storageError && storageError.code === "EVIDENCE_STORAGE_UNAVAILABLE" ? 503 : 500).json({ error:storageError.message || "Evidence storage failed." });
    }
    const { urlPath, finalUrl, cloudinaryMeta } = storage;

    const doc = {
      id: uuid(),
      filename: req.file.filename,
      originalname: req.file.originalname,
      name: req.file.originalname,
      mimetype: req.file.mimetype,
      size: req.file.size,
      uploadedAt: nowIso(),
      uploadedByPhone: (req.user && req.user.phone) ? String(req.user.phone) : null,
      urlPath,
      // Absolute URL so evidence links work from tutopay.online (frontend) to api.tutopay.online (backend)
      url: finalUrl,
      cloudinary: cloudinaryMeta ? {
        publicId: cloudinaryMeta.publicId,
        resourceType: cloudinaryMeta.resourceType,
        bytes: cloudinaryMeta.bytes,
        format: cloudinaryMeta.format,
      } : null,
      storage: storage.durable ? "cloudinary" : "local_temporary",
    };

    tx.disputeDocs.push(doc);
    if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
    logAudit(req, 'dispute_evidence_upload', { txId: tx.id, filename: doc.name, mimeType: doc.mimetype, cloudinary: !!cloudinaryMeta });

    res.json({ ok: true, doc });
  });
});

// Live GPS for product delivery and provider-to-client service travel.
// Precise GPS is intentionally NOT used for remote/online services, and it is
// not needed when the client travels to a fixed provider location.
app.post("/api/transactions/:id/location", requireAuth, (req, res) => {
  const id = req.params.id;
  const tx = transactions.find((t) => t.id === id);
  if (!tx) return res.status(404).json({ error: "Transaction not found" });

  const isAdmin = req.user.role === "admin";
  const isServiceTx = !!(tx.serviceBookingId || tx.deliveryMethod === "service_fulfilment" || (tx.itemSnapshot && String(tx.itemSnapshot.listingType || "").toLowerCase() === "service"));
  const isProvider = req.user.phone === tx.toPhone && (isProviderRole(req.user.role) || String(req.user.accountRole || "").toLowerCase() === "service_provider");
  const isSeller = req.user.phone === tx.toPhone && req.user.role === "seller";
  const body = req.body || {};

  if (isServiceTx) {
    if (!isProvider && !isAdmin) return res.status(403).json({ error: "Only the assigned service provider can share travel location for this service." });
    const method = String(tx.serviceFulfilmentMethod || (tx.serviceAgreement && tx.serviceAgreement.fulfilmentMethod) || "").toLowerCase();
    if (method !== "provider_to_client") return res.status(409).json({ error: method === "remote" ? "GPS is not used for remote/online services." : "Live GPS is only used when the service provider is travelling to the client." });

    if (body.stop === true) {
      tx.liveLocation = null;
      tx.liveLocationStoppedAt = nowIso();
      if (dbEnabled()) dbUpsertTransaction(tx).catch(() => {});
      return res.json({ ok: true, liveLocation: null });
    }

    if (String(tx.paymentStatus || "").toLowerCase() !== "paid") return res.status(409).json({ error: "Trip GPS becomes available after protected payment is confirmed." });
    const serviceState = String(tx.serviceFulfilmentStatus || "").toLowerCase();
    if (!["booked", "awaiting_client_start", "awaiting_provider_start"].includes(serviceState)) return res.status(409).json({ error: "Trip GPS is available only before the service itself starts." });
    if (tx.disputeActive) return res.status(409).json({ error: "Location sharing is paused while this service issue is under review." });
  } else {
    if (!isSeller && !isAdmin) return res.status(403).json({ error: "Only the seller can send live location for this transaction." });
    if (body.stop === true) {
      tx.liveLocation = null;
      tx.liveLocationStoppedAt = nowIso();
      if (dbEnabled()) dbUpsertTransaction(tx).catch(() => {});
      return res.json({ ok: true, liveLocation: null });
    }
  }

  const lat = Number(body.lat);
  const lng = Number(body.lng);
  const accuracy = body.accuracy == null ? null : Number(body.accuracy);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) return res.status(400).json({ error: "Invalid GPS coordinates" });

  tx.liveLocation = {
    lat,
    lng,
    accuracy: Number.isFinite(accuracy) ? Math.max(0, Math.round(accuracy)) : null,
    updatedAt: nowIso(),
    sharedBy: isServiceTx ? "service_provider" : "seller",
    purpose: isServiceTx ? "service_travel" : "product_delivery",
  };
  tx.liveLocationStartedAt = tx.liveLocationStartedAt || tx.liveLocation.updatedAt;
  if (dbEnabled()) dbUpsertTransaction(tx).catch(() => {});

  res.json({ ok: true, liveLocation: tx.liveLocation });
});

// -------- Quote Requests --------
app.get("/api/requests", requireAuth, (req, res) => {
  const isAdmin = req.user.role === "admin";

  if (isAdmin) {
    return res.json(requests);
  }

  const myPhone = tpAuthLocalPhone(req.user.phone) || String(req.user.phone || "").trim();
  let myReqs = requests.filter((rq) => {
    const from = tpAuthLocalPhone(rq && rq.fromPhone) || String((rq && rq.fromPhone) || "").trim();
    const to = tpAuthLocalPhone(rq && rq.toPhone) || String((rq && rq.toPhone) || "").trim();
    return from === myPhone || to === myPhone;
  });
  if (typeof globalThis.__tpFilterServiceRequestsForUser === "function") {
    myReqs = globalThis.__tpFilterServiceRequestsForUser(req.user, myReqs);
  }
  myReqs = myReqs.filter((rq) => !tpArchivedForUser(rq, req.user.phone));

  res.json(myReqs.filter(r=>tp76Visible(req,r)));
});

// Personal Archive: canonical records are retained; only panel visibility changes.
app.get("/api/archive", requireAuth, (req, res) => {
  const phone = String(req.user.phone || '');
  const archivedTransactions = transactions.filter((tx) => (String(tx.fromPhone) === phone || String(tx.toPhone) === phone) && tpArchivedForUser(tx, phone));
  const archivedRequests = requests.filter((rq) => (tpRequestPhoneMatches(rq.fromPhone, phone) || tpRequestPhoneMatches(rq.toPhone, phone)) && tpArchivedForUser(rq, phone));
  const archivedItems = items.filter((it) => String(it.sellerPhone || '') === phone && !!it.archivedAt);
  res.json({ ok:true, transactions: archivedTransactions.filter(t=>tp76Visible(req,t)), requests: archivedRequests.filter(r=>tp76Visible(req,r)), items: archivedItems.filter(i=>tp76Visible(req,i,'item')) });
});

app.post("/api/archive/:kind/:id", requireAuth, async (req, res) => {
  const kind = String(req.params.kind || '').toLowerCase();
  const id = String(req.params.id || '');
  const action = String((req.body && req.body.action) || 'archive').toLowerCase();
  const restore = action === 'restore';
  const phone = String(req.user.phone || '');
  const isAdmin = req.user.role === 'admin';
  if (!['archive','restore'].includes(action)) return res.status(400).json({ error:'Choose archive or restore.' });

  if (kind === 'transaction' || kind === 'tx') {
    const tx = transactions.find((row) => String(row.id || '') === id);
    if (!tx) return res.status(404).json({ error:'Transaction not found.' });
    if (!isAdmin && String(tx.fromPhone) !== phone && String(tx.toPhone) !== phone) return res.status(403).json({ error:'This transaction does not belong to you.' });
    if (!restore && !tpTerminalTransaction(tx)) return res.status(409).json({ error:'Active transactions cannot be archived. Complete, cancel or resolve the transaction first.' });
    tpSetArchivedForUser(tx, phone, !restore);
    if (dbEnabled()) await dbUpsertTransaction(tx);
    logAudit(req, restore ? 'transaction_restored_from_archive' : 'transaction_archived_from_panel', { txId:tx.id });
    return res.json({ ok:true, kind:'transaction', action, id:tx.id });
  }

  if (kind === 'request' || kind === 'reply') {
    const rq = requests.find((row) => String(row.id || '') === id);
    if (!rq) return res.status(404).json({ error:'Request not found.' });
    if (!isAdmin && !tpRequestPhoneMatches(rq.fromPhone, phone) && !tpRequestPhoneMatches(rq.toPhone, phone)) return res.status(403).json({ error:'This request does not belong to you.' });
    const check = tpRequestArchiveCheck(rq);
    if (!restore && !check.ok) return res.status(409).json({ error:check.reason });
    tpSetArchivedForUser(rq, phone, !restore);
    if (dbEnabled()) await dbUpsertRequest(rq);
    logAudit(req, restore ? 'request_restored_from_archive' : 'request_archived_from_panel', { requestId:rq.id });
    return res.json({ ok:true, kind:'request', action, id:rq.id });
  }

  if (kind === 'item' || kind === 'listing' || kind === 'catalogue') {
    const item = items.find((row) => String(row.id || '') === id || String(row.code || '') === id);
    if (!item) return res.status(404).json({ error:'Listing not found.' });
    if (!isAdmin && String(item.sellerPhone || '') !== phone) return res.status(403).json({ error:'Only the listing owner can archive it.' });
    if (!restore) {
      const blockers = tpItemArchiveBlockers(item);
      if (blockers.length) return res.status(409).json({ error:`This listing cannot be archived yet: ${blockers.join(' and ')}.` });
      item.archivedAt = nowIso(); item.archivedByPhone = phone; item.updatedAt = item.archivedAt;
    } else {
      item.archivedAt = null; item.archivedByPhone = null; item.updatedAt = nowIso();
    }
    if (dbEnabled()) await dbUpsertItem(item);
    logAudit(req, restore ? 'listing_restored_from_archive' : 'listing_archived', { itemId:item.id, itemCode:item.code });
    return res.json({ ok:true, kind:'item', action, id:item.id, code:item.code });
  }

  return res.status(400).json({ error:'Unsupported archive record type.' });
});

app.post("/api/requests", requireAuth, (req, res) => {
  const { fromPhone: bodyFromPhone, toPhone: bodyToPhone, itemCode, quantity, qty, itemSnapshot } = req.body || {};

  if (req.user.role !== "buyer" && req.user.role !== "admin") {
    return res.status(403).json({ error: "Only buyers can create requests." });
  }

  const authFromPhone = String(req.user.phone || "").trim();
  const authFromLocal = tpAuthLocalPhone(authFromPhone) || authFromPhone;
  const bodyFromLocal = tpAuthLocalPhone(bodyFromPhone) || String(bodyFromPhone || "").trim();
  if (bodyFromPhone && bodyFromLocal !== authFromLocal && req.user.role !== "admin") {
    return res.status(403).json({ error: "You can only send requests from your own phone number." });
  }

  if (!itemCode) {
    return res.status(400).json({ error: "Missing itemCode" });
  }

  // Resolve the canonical seller directly from the live listing whenever possible.
  // This prevents a frontend phone-format mismatch from creating a request that the
  // seller cannot retrieve later.
  const item = findItem(itemCode);
  if (item && item.archivedAt) {
    return res.status(409).json({ error: "This listing has been archived and is no longer accepting new requests." });
  }
  if(tp72ListingIssue(item))return res.status(409).json({error:"This service is temporarily unavailable while the provider corrects its delivery settings.",code:"SERVICE_LISTING_INVALID"});
  const resolvedToPhone = String((item && item.sellerPhone) || bodyToPhone || "").trim();
  const resolvedToLocal = tpAuthLocalPhone(resolvedToPhone) || resolvedToPhone;
  if (!resolvedToPhone) {
    return res.status(400).json({ error: "This listing has no seller recipient." });
  }
  if (tp75SameAccount(authFromPhone,resolvedToPhone)) {
    return res.status(400).json({ error: "You cannot send a request to your own listing." });
  }

  const requestedQty = Math.max(1, Number(quantity != null ? quantity : qty) || 1);
  const snapSource = item || itemSnapshot || null;
  const itemPricingSnapshot = snapSource ? tpPricingSnapshotForItem(snapSource, requestedQty) : null;

  const reqObj = {
    id: uuid(),
    fromPhone: authFromPhone,
    toPhone: resolvedToPhone,
    itemCode,
    quantity: requestedQty,
    status: "open",
    createdAt: nowIso(),
    repliedAt: null,
    reply: null,
    itemSnapshot: snapSource
      ? {
          code: snapSource.code,
          title: snapSource.title,
          details: snapSource.details || "",
          price: snapSource.price,
          imageUrl: snapSource.imageUrl || "",
          imageUrls: Array.isArray(snapSource.imageUrls)
            ? snapSource.imageUrls
            : (snapSource.imageUrl ? [snapSource.imageUrl] : []),
          pricingRules: snapSource.pricingRules || snapSource.pricingTerms || null,
          pricingMode: snapSource.pricingMode || (snapSource.pricingRules && snapSource.pricingRules.mode) || "fixed",
        }
      : null,
    itemPricingSnapshot,
    negotiationAllowed: itemPricingSnapshot ? itemPricingSnapshot.negotiable : false,
    notesThread: [],
  };

  requests.push(reqObj);
  if (dbEnabled()) { dbUpsertRequest(reqObj).catch(() => {}); }
  logAudit(req, "quote_request_created", { requestId:reqObj.id, fromPhone:reqObj.fromPhone, toPhone:reqObj.toPhone, itemCode:reqObj.itemCode, quantity:reqObj.quantity });
  res.status(201).json(reqObj);
});

// ---- Seller replies to a request (supports POST and PATCH) ----
function handleRequestReply(req, res) {
  try {
    if (!Array.isArray(requests)) {
      console.error("requests array is not defined properly");
      return res.status(500).json({ error: "Server misconfigured" });
    }

    const id = req.params.id;
    if (!id) {
      return res.status(400).json({ error: "Missing request id" });
    }

    const rIndex = requests.findIndex((x) => x && x.id === id);
    if (rIndex === -1) {
      return res.status(404).json({ error: "Request not found" });
    }

    const rq = requests[rIndex];

    const isSeller =
      req.user.role === "seller" && tpRequestPhoneMatches(req.user.phone, rq.toPhone);
    const isAdmin = req.user.role === "admin";

    if (!isSeller && !isAdmin) {
      return res.status(403).json({
        error: "Only the seller for this request (or admin) can reply.",
      });
    }

    const r = requests[rIndex];

    const {
      price,
      itemCode,
      availability,
      preOrderDate,
      preOrderNote,
      collectionPoint,
      message,
    } = req.body || {};

    const reply = {
      price: price != null ? Number(price) : null,
      itemCode: itemCode || null,
      availability: availability || null,
      preOrderDate: preOrderDate || null,
      preOrderNote: preOrderNote || null,
      collectionPoint: tpPricingCleanText(collectionPoint || "", 180) || null,
      message: message || "",
    };

    // v14.3.1: SD/DMP quotes cannot exceed the seller's own advertised discount price.
    const maxQuote = tpPricingMaxQuoteForRequest(rq);
    if (reply.price != null && maxQuote > 0 && Number(reply.price) > maxQuote) {
      return res.status(400).json({ error: `This request is discount-locked. Quote cannot be higher than K${maxQuote}.` });
    }

    const updated = {
      ...r,
      reply,
      status: "answered",
      repliedAt: nowIso(),
    };

    requests[rIndex] = updated;

    if (dbEnabled()) { dbUpsertRequest(updated).catch(() => {}); }
    return res.json(updated);
  } catch (err) {
    console.error("handleRequestReply error:", err);
    return res
      .status(500)
      .json({ error: "Internal server error while saving reply" });
  }
}

app.post("/api/requests/:id/reply", requireAuth, handleRequestReply);
app.patch("/api/requests/:id/reply", requireAuth, handleRequestReply);



// v14.3.1: limited short request notes between buyer and seller (3 each)
app.post("/api/requests/:id/note", requireAuth, async (req, res) => {
  const rq = (Array.isArray(requests) ? requests : []).find((x) => String(x.id || "") === String(req.params.id || ""));
  if (!rq) return res.status(404).json({ error: "Request not found." });
  const role = String(req.user && req.user.role || "").toLowerCase();
  const isBuyer = role === "buyer" && tpRequestPhoneMatches(req.user.phone, rq.fromPhone);
  const isSeller = role === "seller" && tpRequestPhoneMatches(req.user.phone, rq.toPhone);
  const isAdmin = role === "admin";
  if (!isBuyer && !isSeller && !isAdmin) return res.status(403).json({ error: "Only the request buyer/seller can add notes." });
  const actor = isSeller ? "seller" : (isBuyer ? "buyer" : "admin");
  const text = tpPricingCleanText(req.body && req.body.text || "", 180);
  if (!text) return res.status(400).json({ error: "Enter a short note." });
  rq.notesThread = Array.isArray(rq.notesThread) ? rq.notesThread : [];
  const used = rq.notesThread.filter((n) => String(n.actor || "") === actor).length;
  if (actor !== "admin" && used >= 3) return res.status(409).json({ error: "Note limit reached. Each side can send up to 3 short notes." });
  const note = { id: uuid(), actor, phone: req.user.phone || "", text, at: nowIso() };
  rq.notesThread.push(note);
  rq.updatedAt = nowIso();
  if (dbEnabled()) { dbUpsertRequest(rq).catch(() => {}); }
  try { if (typeof createNotification === "function") createNotification(actor === "buyer" ? rq.toPhone : rq.fromPhone, { type: "request_note", title: "New request note", message: text, requestId: rq.id, itemCode: rq.itemCode }); } catch (_) {}
  res.status(201).json({ ok: true, request: rq, note });
});

// -------- Phone normalisation helper for public routes --------
function normalizePhone(phone) {
  if (!phone) return "";
  const p = String(phone).trim();
  // Simple Zambian style normalisation for demo:
  if (p.startsWith("+260")) return "0" + p.slice(4);
  if (p.startsWith("260")) return "0" + p.slice(3);
  return p;
}

// Public route: lookup seller catalogue from URL-short code later if needed
app.get("/api/public/seller-normalized/:phone", (req, res) => {
  const p = normalizePhone(req.params.phone);
  const sellerItems = items.filter((i) => normalizePhone(i.sellerPhone) === p);
  res.json(sellerItems);
});

// -------- Admin: view audit log --------
app.get("/api/admin/audit", requireAuth, (req, res) => {
  if (!isInternalStaffRole(req.user.role)) {
    return res.status(403).json({ error: "Internal staff only" });
  }

  const limit = Number(req.query.limit) || 200;
  const entries = auditLog.slice(-limit).reverse(); // newest first

  res.json({ entries });
});

// -------- Admin: users + summary --------
app.get("/api/admin/users", requireAuth, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Admin only" });

  const list = users.map((u) => ({
    id: u.id,
    phone: u.phone,
    role: u.role,
    kycLevel: getEffectiveKycLevel(ensureUserKycDefaults(u)),
    requestedKycLevel: (u.kycLevel || "basic"),
    kycStatus: (u.kycStatus || "unsubmitted"),
    kycSubmittedAt: u.kycSubmittedAt || null,
    kycReviewedAt: u.kycReviewedAt || null,
    disabled: !!u.disabled,
    staffAccount: !!u.staffAccount,
    createdBy: u.createdBy || null,
    createdAt: u.createdAt || null,
    // profile (optional)
    displayName: u.profile && (u.profile.displayName || u.profile.fullName) ? (u.profile.displayName || u.profile.fullName) : undefined,
    businessName: u.profile && u.profile.businessName ? u.profile.businessName : undefined,
  }));

  res.json({ users: list });
});

// -------- Admin: create internal staff accounts --------
// Staff accounts are created by an authenticated admin only; they are NOT auto-registered from the public sign-in page.
app.post("/api/admin/staff", requireAuth, async (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Admin only" });

  const body = req.body || {};
  const phone = normalizePhone(body.phone);
  const pin = String(body.pin || "").trim();
  const role = String(body.role || "").trim().toLowerCase();
  const displayName = String(body.displayName || body.name || "").trim();

  const allowedStaffRoles = ["risk_agent", "accounts_agent", "finance_agent", "compliance_agent"];

  if (!phone) return res.status(400).json({ error: "Staff phone number is required." });
  if (!/^\d{4}$/.test(pin)) return res.status(400).json({ error: "Staff PIN must be exactly 4 digits." });
  if (!allowedStaffRoles.includes(role)) {
    return res.status(400).json({
      error: "Invalid staff role.",
      allowedRoles: allowedStaffRoles,
    });
  }

  const existing = findUserByPhone(phone);
  if (existing) {
    return res.status(409).json({ error: "An account with this phone number already exists." });
  }

  const staffUser = {
    id: uuid(),
    phone,
    role,
    pinHash: hashPin(pin),
    kycLevel: "staff",
    kycStatus: "verified",
    disabled: false,
    staffAccount: true,
    createdAt: nowIso(),
    createdBy: req.user.phone,
    profile: displayName ? { displayName, fullName: displayName } : {},
    permissions: {
      internalAccess: true,
      createdFromAdminConsole: true,
    },
  };

  users.push(staffUser);
  if (dbEnabled()) {
    try { await dbUpsertUser(staffUser); } catch (e) { console.warn("Could not persist staff user", e.message || e); }
  }

  logAudit(req, "admin_staff_created", {
    staffPhone: phone,
    staffRole: role,
    displayName: displayName || null,
    createdBy: req.user.phone,
  });

  return res.status(201).json({
    ok: true,
    user: {
      id: staffUser.id,
      phone: staffUser.phone,
      role: staffUser.role,
      kycLevel: staffUser.kycLevel,
      kycStatus: staffUser.kycStatus,
      disabled: false,
      displayName: displayName || undefined,
      staffAccount: true,
    },
  });
});

// Update a user: toggle disabled via query param
// Example: GET /api/admin/users/0977123456?disabled=1
app.get("/api/admin/users/:phone", requireAuth, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Admin only" });

  const phone = normalizePhone(req.params.phone);
  const user = findUserByPhone(phone);

  if (!user) return res.status(404).json({ error: "User not found" });

  // Optional update: disabled flag
  if (typeof req.query.disabled !== "undefined") {
    const next = String(req.query.disabled) === "1" || String(req.query.disabled).toLowerCase() === "true";
    user.disabled = next;

    logAudit(req, "admin_user_update", { phone: user.phone, disabled: next });

    if (dbEnabled()) { dbUpsertUser(user).catch(() => {}); }
  }

  res.json({
    ok: true,
    user: {
      id: user.id,
      phone: user.phone,
      role: user.role,
      kycLevel: user.kycLevel,
      disabled: !!user.disabled,
    },
  });
});

app.get("/api/admin/summary", requireAuth, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "Admin only" });

  // Keep this route self-contained. The Issues Desk helper is scoped inside a
  // later module and cannot safely be called from the Admin Overview route.
  const txs = Array.isArray(transactions) ? transactions : [];
  const statusOf = (t) => String((t && t.status) || "").toLowerCase();
  const disputes = txs.filter((t) => !!(t && (t.disputeActive || (t.dispute && t.dispute.active))) || statusOf(t) === "disputed");
  const active = txs.filter((t) => ["pending_payment","pending","held"].includes(statusOf(t)));
  const inTransit = txs.filter((t) => ["in_transit","delivered"].includes(statusOf(t)));
  const completed = txs.filter((t) => ["released","completed"].includes(statusOf(t)));
  const totalValue = txs.reduce((sum, t) => sum + (Number(t && (t.amount || t.quoteAmount || 0)) || 0), 0);
  const heldTotal = active.reduce((sum, t) => sum + (Number(t && (t.amount || t.quoteAmount || 0)) || 0), 0);
  const releasedTotal = txs.reduce((sum, t) => {
    const amt = Number(t.amount || t.quoteAmount || 0) || 0;
    if (statusOf(t) === "released" || statusOf(t) === "completed") return sum + amt;
    return sum;
  }, 0);

  res.json({
    generatedAt: nowIso(),
    totals: {
      users: users.length,
      transactions: txs.length,
      disputes: disputes.length,
      active: active.length,
      inTransit: inTransit.length,
      completed: completed.length,
      totalValue,
      heldTotal,
      releasedTotal,
    }
  });
});


// -------- Admin: ledger + reconciliation --------
app.get("/api/admin/ledger", requireAuth, (req, res) => {
  if (!isAccountingRole(req.user.role)) return res.status(403).json({ error: "Accounting only" });

  const txId = req.query.txId ? String(req.query.txId) : null;
  const limit = Math.min(Number(req.query.limit) || 200, 2000);
  let entries = ledgerEntries;
  if (txId) entries = entries.filter((e) => String(e.txId) === txId);
  entries = entries.slice(-limit).reverse();

  res.json({ entries });
});


app.get("/api/admin/callback-config", requireAuth, (req, res) => {
  if (!isAccountingRole(req.user.role)) return res.status(403).json({ error: "Accounting only" });
  return res.json({
    ok: true,
    callbacks: {
      mtnCollectionPath: "/api/callbacks/mtn/collection",
      mtnPayoutPath: "/api/callbacks/mtn/payout",
      airtelCollectionPath: "/api/callbacks/airtel/collection",
      mtnSecretConfigured: !!MTN_CALLBACK_SECRET,
      airtelSecretConfigured: !!AIRTEL_CALLBACK_SECRET,
    }
  });
});

app.get("/api/admin/reconciliation/summary", requireAuth, (req, res) => {
  if (!isAccountingRole(req.user.role)) return res.status(403).json({ error: "Accounting only" });

  const txs = transactions.map((tx) => {
    ensureTxReconDefaults(tx);
    refreshReconciliationWorkState(tx);
    return tx;
  });
  const pendingCollection = txs.filter((t) => t.paymentStatus === "paid" && !t.collectionReconciled).length;
  const pendingPayout = txs.filter((t) => String((t.disbursement && t.disbursement.status) || "").toLowerCase() === "successful" && !t.payoutReconciled).length;

  const money = txs.reduce((acc, t) => {
    const amt = Number(t.amount || 0) || 0;
    if (t.paymentStatus === "paid") acc.collectionsPaid += amt;
    if (t.disbursement && t.disbursement.status === "successful") acc.payoutsSuccessful += amt;
    if (t.status === "refunded") acc.refunded += amt;
    return acc;
  }, { collectionsPaid: 0, payoutsSuccessful: 0, refunded: 0 });

  res.json({
    totals: {
      ledgerEntries: ledgerEntries.length,
      transactions: txs.length,
      pendingCollectionReconciliation: pendingCollection,
      pendingPayoutReconciliation: pendingPayout,
      assignedReconciliation: txs.filter((t) => !!t.reconciliationWork.assignedTo).length,
      openReconciliationExceptions: txs.reduce((sum, t) => sum + openReconciliationExceptions(t).length, 0),
      fullyReconciled: txs.filter((t) => t.reconciliationWork.status === "completed").length,
      ...money,
    },
    recentUnreconciled: txs
      .filter((t) => !["completed","awaiting_payment"].includes(String(t.reconciliationWork && t.reconciliationWork.status || "pending")))
      .slice(-30)
      .reverse()
      .map((t) => ({
        id: t.id,
        status: t.status,
        paymentStatus: t.paymentStatus,
        amount: t.amount,
        fromPhone: t.fromPhone,
        toPhone: t.toPhone,
        collectionReconciled: !!t.collectionReconciled,
        payoutReconciled: !!t.payoutReconciled,
        reconUpdatedAt: t.reconUpdatedAt || null,
        reconciliationStatus: t.reconciliationWork && t.reconciliationWork.status || "pending",
        waitingTargets: t.reconciliationWork && t.reconciliationWork.waitingTargets || [],
        terminalPath: t.reconciliationWork && t.reconciliationWork.terminalPath || null,
      })),
  });
});

app.post("/api/admin/reconciliation/:txId/assign", requireAuth, (req, res) => {
  if (!isAccountsReconciliationRole(req.user.role)) return res.status(403).json({ error: "Accounts reconciliation access required" });
  const tx = transactions.find((row) => String(row.id) === String(req.params.txId || ""));
  if (!tx) return res.status(404).json({ error: "Transaction not found" });
  ensureTxReconDefaults(tx);
  const work = tx.reconciliationWork;
  const actor = String(req.user.phone || "");
  if (work.assignedTo && String(work.assignedTo) !== actor && String(req.user.role || "").toLowerCase() !== "admin") {
    return res.status(409).json({ error: `This reconciliation record is already assigned to ${work.assignedTo}.` });
  }
  work.assignedTo = actor;
  work.assignedAt = work.assignedAt || nowIso();
  refreshReconciliationWorkState(tx, actor);
  reconciliationWorkEvent(tx, req, "assigned", "Accounts reconciliation record assigned.");
  logAudit(req, "reconciliation_assigned", { txId: tx.id, assignedTo: work.assignedTo });
  if (dbEnabled()) dbUpsertTransaction(tx).catch(() => {});
  return res.json({ ok: true, txId: tx.id, reconciliationWork: work });
});

app.post("/api/admin/reconciliation/:txId/release", requireAuth, (req, res) => {
  if (!isAccountsReconciliationRole(req.user.role)) return res.status(403).json({ error: "Accounts reconciliation access required" });
  const tx = transactions.find((row) => String(row.id) === String(req.params.txId || ""));
  if (!tx) return res.status(404).json({ error: "Transaction not found" });
  ensureTxReconDefaults(tx);
  const work = tx.reconciliationWork;
  const actor = String(req.user.phone || "");
  if (work.assignedTo && String(work.assignedTo) !== actor && String(req.user.role || "").toLowerCase() !== "admin") {
    return res.status(409).json({ error: `Only ${work.assignedTo} or an Admin can release this record.` });
  }
  const previousOwner = work.assignedTo;
  work.assignedTo = null;
  work.assignedAt = null;
  refreshReconciliationWorkState(tx, actor);
  reconciliationWorkEvent(tx, req, "released", `Assignment released${previousOwner ? ` from ${previousOwner}` : ""}.`);
  logAudit(req, "reconciliation_released", { txId: tx.id, previousOwner });
  if (dbEnabled()) dbUpsertTransaction(tx).catch(() => {});
  return res.json({ ok: true, txId: tx.id, reconciliationWork: work });
});

app.post("/api/admin/reconciliation/:txId/exception", requireAuth, (req, res) => {
  if (!isAccountsReconciliationRole(req.user.role)) return res.status(403).json({ error: "Accounts reconciliation access required" });
  const tx = transactions.find((row) => String(row.id) === String(req.params.txId || ""));
  if (!tx) return res.status(404).json({ error: "Transaction not found" });
  ensureTxReconDefaults(tx);
  const ownershipError = requireReconciliationOwnership(req, tx);
  if (ownershipError) return res.status(409).json({ error: ownershipError });
  const body = req.body || {};
  const target = String(body.target || "").toLowerCase();
  const category = String(body.category || "other").toLowerCase();
  const note = String(body.note || "").trim();
  const categories = ["reference_missing","amount_mismatch","duplicate","partner_status_mismatch","beneficiary_mismatch","other"];
  if (!["collection","payout","refund"].includes(target)) return res.status(400).json({ error: "Select collection, payout, or refund." });
  if (!categories.includes(category)) return res.status(400).json({ error: "Select a valid discrepancy category." });
  if (note.length < 8) return res.status(400).json({ error: "Explain the discrepancy in at least 8 characters." });
  const hasObservedAmount = body.observedAmount !== null && body.observedAmount !== undefined && String(body.observedAmount).trim() !== "" && Number.isFinite(Number(body.observedAmount));
  const row = {
    id: `REC-EXC-${uuid()}`,
    target,
    category,
    note,
    partnerReference: String(body.partnerReference || "").trim() || null,
    observedAmount: hasObservedAmount ? Number(body.observedAmount) : null,
    statementSource: String(body.statementSource || "").trim().toLowerCase() || null,
    statementDate: String(body.statementDate || "").trim() || null,
    status: "open",
    openedAt: nowIso(),
    openedBy: req.user.phone,
    resolvedAt: null,
    resolvedBy: null,
    resolutionNote: null,
  };
  tx.reconciliationWork.exceptions.push(row);
  refreshReconciliationWorkState(tx, req.user.phone);
  tx.reconNotes.push({ at: row.openedAt, by: req.user.phone, target, status: "exception_opened", note, partnerReference: row.partnerReference, observedAmount: row.observedAmount });
  reconciliationWorkEvent(tx, req, "exception_opened", note, { target, category, exceptionId: row.id });
  recordLedger(req, tx, "reconciliation_exception_opened", { dedupe: false, notes: note, meta: { target, category, exceptionId: row.id } });
  logAudit(req, "reconciliation_exception_opened", { txId: tx.id, target, category, exceptionId: row.id, note });
  if (dbEnabled()) dbUpsertTransaction(tx).catch(() => {});
  return res.json({ ok: true, txId: tx.id, exception: row, reconciliationWork: tx.reconciliationWork });
});

app.post("/api/admin/reconciliation/:txId/exception/:exceptionId/resolve", requireAuth, (req, res) => {
  if (!isAccountsReconciliationRole(req.user.role)) return res.status(403).json({ error: "Accounts reconciliation access required" });
  const tx = transactions.find((row) => String(row.id) === String(req.params.txId || ""));
  if (!tx) return res.status(404).json({ error: "Transaction not found" });
  ensureTxReconDefaults(tx);
  const ownershipError = requireReconciliationOwnership(req, tx);
  if (ownershipError) return res.status(409).json({ error: ownershipError });
  const row = tx.reconciliationWork.exceptions.find((item) => String(item.id) === String(req.params.exceptionId || ""));
  if (!row) return res.status(404).json({ error: "Reconciliation discrepancy not found" });
  if (String(row.status) === "resolved") return res.status(409).json({ error: "This discrepancy is already resolved." });
  const note = String((req.body && req.body.note) || "").trim();
  if (note.length < 8) return res.status(400).json({ error: "Add a resolution note of at least 8 characters." });
  row.status = "resolved";
  row.resolvedAt = nowIso();
  row.resolvedBy = req.user.phone;
  row.resolutionNote = note;
  refreshReconciliationWorkState(tx, req.user.phone);
  tx.reconNotes.push({ at: row.resolvedAt, by: req.user.phone, target: row.target, status: "exception_resolved", note, exceptionId: row.id });
  reconciliationWorkEvent(tx, req, "exception_resolved", note, { target: row.target, category: row.category, exceptionId: row.id });
  recordLedger(req, tx, "reconciliation_exception_resolved", { dedupe: false, notes: note, meta: { target: row.target, category: row.category, exceptionId: row.id } });
  logAudit(req, "reconciliation_exception_resolved", { txId: tx.id, exceptionId: row.id, target: row.target, note });
  if (dbEnabled()) dbUpsertTransaction(tx).catch(() => {});
  return res.json({ ok: true, txId: tx.id, exception: row, reconciliationWork: tx.reconciliationWork });
});

app.post("/api/admin/reconciliation/:txId/mark", requireAuth, (req, res) => {
  if (!isAccountsReconciliationRole(req.user.role)) return res.status(403).json({ error: "Accounts reconciliation access required" });

  const tx = transactions.find((t) => String(t.id) === String(req.params.txId || ""));
  if (!tx) return res.status(404).json({ error: "Transaction not found" });
  ensureTxReconDefaults(tx);
  const ownershipError = requireReconciliationOwnership(req, tx);
  if (ownershipError) return res.status(409).json({ error: ownershipError });

  const body = req.body || {};
  const target = String(body.target || "").toLowerCase(); // collection | payout | refund | both
  const status = String(body.status || "reconciled").toLowerCase(); // reconciled | unreconciled
  const note = body.note ? String(body.note) : "";
  const partnerReference = String(body.partnerReference || "").trim();
  const statementSource = String(body.statementSource || "").trim().toLowerCase();
  const statementDate = String(body.statementDate || "").trim();
  const hasObservedAmount = body.observedAmount !== null && body.observedAmount !== undefined && String(body.observedAmount).trim() !== "";
  const observedAmount = hasObservedAmount ? Number(body.observedAmount) : NaN;

  const val = status === "reconciled";

  if (!["collection","payout","refund","both"].includes(target)) {
    return res.status(400).json({ error: "target must be collection, payout, refund, or both" });
  }
  if (!["reconciled","unreconciled"].includes(status)) {
    return res.status(400).json({ error: "status must be reconciled or unreconciled" });
  }
  const currentlyReconciled = target === "collection" ? !!tx.collectionReconciled : target === "payout" ? !!tx.payoutReconciled : target === "refund" ? !!tx.refundReconciled : false;
  if (target !== "both" && status === "reconciled" && currentlyReconciled) return res.status(409).json({ error: `The ${target} line is already reconciled. Reopen it before recording another match.` });
  if (target !== "both" && status === "unreconciled" && !currentlyReconciled) return res.status(409).json({ error: `The ${target} line is already open for reconciliation.` });
  if (!note.trim()) return res.status(400).json({ error: "Add a reconciliation note or partner statement reference." });
  if (target === "both" && String(req.user.role) !== "admin") {
    return res.status(403).json({ error: "Collection and payout must be reconciled separately by Accounts." });
  }
  if (status === "reconciled" && (target === "collection" || target === "both") && String(tx.paymentStatus || "").toLowerCase() !== "paid") {
    return res.status(409).json({ error: "Collection cannot be reconciled until the partner confirms payment as paid." });
  }
  if (status === "reconciled" && (target === "payout" || target === "both") && String((tx.disbursement && tx.disbursement.status) || "").toLowerCase() !== "successful") {
    return res.status(409).json({ error: "Payout cannot be reconciled until the partner confirms it as successful." });
  }
  const refundAction = financialActions.find(row => String(row.txId) === String(tx.id) &&
    ['refund','partial_refund','reversal'].includes(String(row.type)) &&
    ['awaiting_reconciliation','reconciled'].includes(String(row.status))) || null;
  const actionTypesByTarget = {
    collection:['collection'], payout:['payout','payout_retry'], refund:['refund','partial_refund','reversal']
  };
  const linkedFinanceActions = target === 'both' ? [] : financialActions.filter(row =>
    String(row.txId) === String(tx.id) &&
    (actionTypesByTarget[target] || []).includes(String(row.type)) &&
    ['awaiting_reconciliation','reconciled'].includes(String(row.status))
  );
  if (status === "reconciled" && target === "refund" && (!refundAction || String(tx.refundExecution && tx.refundExecution.status || '').toLowerCase() !== 'successful')) {
    return res.status(409).json({ error: "Refund cannot be reconciled until the licensed partner confirms it as successful." });
  }
  if (status === "reconciled" && openReconciliationExceptions(tx, target).length) {
    return res.status(409).json({ error: `Resolve the open ${target} discrepancy before recording a match.` });
  }
  if (status === "reconciled" && String(req.user.role || "").toLowerCase() !== "admin") {
    if (!partnerReference) return res.status(400).json({ error: "Add the partner statement or transaction reference used for this match." });
    const allowedStatementSources = ['mtn_momo','airtel_money','bank_statement','settlement_report','other'];
    if (!allowedStatementSources.includes(statementSource)) return res.status(400).json({ error: "Select the statement source used for this match." });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(statementDate)) return res.status(400).json({ error: "Add the statement date used for this match." });
    if (!Number.isFinite(observedAmount)) return res.status(400).json({ error: "Add the amount observed on the partner statement." });
    const expectedAmount = target === "refund" && refundAction ? Number(refundAction.amount || 0) : Number(tx.amount || 0);
    if (Math.abs(observedAmount - expectedAmount) > 0.01) {
      return res.status(409).json({ error: `Observed amount ${observedAmount.toFixed(2)} does not match expected amount ${expectedAmount.toFixed(2)}. Record a discrepancy instead.` });
    }
  }

  if (target === "collection" || target === "both") tx.collectionReconciled = val;
  if (target === "payout" || target === "both") tx.payoutReconciled = val;
  if (target === "refund") {
    tx.refundReconciled = val;
    if (val) {
      if (tx.dispute) { tx.dispute.status = 'refunded'; tx.dispute.resolvedAt = nowIso(); }
      if (tx.caseReview) tx.caseReview.status = 'resolved';
      markPartnerProcessing(tx,{refundStatus:'reconciled'});
    } else {
      if (tx.dispute) tx.dispute.status = 'refund_executed_pending_reconciliation';
      if (tx.caseReview) tx.caseReview.status = 'refund_executed_pending_reconciliation';
      markPartnerProcessing(tx,{refundStatus:'successful_pending_reconciliation'});
    }
  }
  linkedFinanceActions.forEach((action) => {
    action.status = val ? 'reconciled' : 'awaiting_reconciliation';
    action.reconciliationStatus = val ? 'reconciled' : 'pending';
    action.reconciliation = {
      status:val ? 'reconciled' : 'reopened', at:nowIso(), byPhone:req.user.phone, byRole:req.user.role,
      note, partnerReference:partnerReference || null,
      statementSource:statementSource || null, statementDate:statementDate || null,
      observedAmount:Number.isFinite(observedAmount) ? observedAmount : null
    };
    financeActionEvent(action,action.status,req.user,val ? `Accounts reconciled the confirmed ${target}.` : `Accounts reopened the ${target} reconciliation.`,{txId:tx.id,target});
    persistFinancialAction(action);
  });
  if (target === 'collection') markPartnerProcessing(tx,{collectionReconciliationStatus:val ? 'reconciled' : 'pending'});
  if (target === 'payout') markPartnerProcessing(tx,{payoutReconciliationStatus:val ? 'reconciled' : 'pending'});
  tx.reconUpdatedAt = nowIso();
  const caseClosure = target === 'refund'
    ? syncRefundCaseAfterAccountsReconciliation(tx, req, val, note, tx.reconUpdatedAt)
    : null;
  if (note) tx.reconNotes.push({ at: tx.reconUpdatedAt, by: req.user.phone, target, status, note, partnerReference:partnerReference || null, statementSource:statementSource || null, statementDate:statementDate || null, observedAmount:Number.isFinite(observedAmount) ? observedAmount : null });
  const work = tx.reconciliationWork;
  if (val) {
    const expectedAmount = target === 'refund' && refundAction ? Number(refundAction.amount || 0) : Number(tx.amount || 0);
    work.matches.push({
      id:`REC-MATCH-${uuid()}`, target, status:'matched', expectedAmount,
      observedAmount:Number.isFinite(observedAmount) ? observedAmount : null,
      variance:Number.isFinite(observedAmount) ? Number((observedAmount - expectedAmount).toFixed(2)) : null,
      partnerReference:partnerReference || null, statementSource:statementSource || null,
      statementDate:statementDate || null, note, matchedAt:tx.reconUpdatedAt,
      matchedBy:req.user.phone, matchedByRole:req.user.role, reopenedAt:null, reopenedBy:null, reopenNote:null
    });
  } else {
    const previousMatch = work.matches.slice().reverse().find(row => String(row.target) === target && String(row.status) === 'matched');
    if (previousMatch) {
      previousMatch.status = 'reopened'; previousMatch.reopenedAt = tx.reconUpdatedAt;
      previousMatch.reopenedBy = req.user.phone; previousMatch.reopenNote = note;
    }
  }
  const previousWorkStatus = work.status;
  const workState = refreshReconciliationWorkState(tx, req.user.phone);
  reconciliationWorkEvent(tx, req, status === "reconciled" ? "match_recorded" : "match_reopened", note, {
    target,
    partnerReference: partnerReference || null,
    statementSource: statementSource || null,
    statementDate: statementDate || null,
    observedAmount: Number.isFinite(observedAmount) ? observedAmount : null,
  });
  if (workState.complete && previousWorkStatus !== 'completed') {
    reconciliationWorkEvent(tx, req, 'reconciliation_completed', 'All applicable partner-confirmed money lines are reconciled.', {targets:workState.targets});
  }

  recordLedger(req, tx, "reconciliation_marked", {
    dedupe: false,
    notes: note || `Marked ${target} as ${status}`,
    meta: { target, status, partnerReference:partnerReference || null, statementSource:statementSource || null, statementDate:statementDate || null, observedAmount:Number.isFinite(observedAmount) ? observedAmount : null }
  });

  logAudit(req, "reconciliation_marked", {
    txId: tx.id, target, status, note, partnerReference:partnerReference || null, statementSource:statementSource || null, statementDate:statementDate || null, observedAmount:Number.isFinite(observedAmount) ? observedAmount : null,
    collectionReconciled: tx.collectionReconciled,
    payoutReconciled: tx.payoutReconciled,
    refundReconciled: tx.refundReconciled,
    reconciliationStatus: tx.reconciliationWork.status,
  });

  if (dbEnabled()) { dbUpsertTransaction(tx).catch(() => {}); }
  return res.json({
    ok: true,
    txId: tx.id,
    collectionReconciled: tx.collectionReconciled,
    payoutReconciled: tx.payoutReconciled,
    refundReconciled: tx.refundReconciled,
    reconUpdatedAt: tx.reconUpdatedAt,
    reconNotes: tx.reconNotes,
    reconciliationWork: tx.reconciliationWork,
    caseClosure,
  });
});



// -------- Start server --------

// ---- JSON error handler (so frontend doesn't get HTML/doctype) ----
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: err.message || 'Server error' });
});

/**
 * Boot order matters on Railway:
 * - Start HTTP listener immediately so Railway can hit /health.
 * - Initialize DB in the background; API routes are gated until dbReady=true.
 */
/* ===== Step 6+7: Compliance pack + Issues Desk foundation (Partner Demo v1 controls) ===== */
(function(){
  // ---- Compliance docs + incidents (Step 6, included here so this file is self-contained) ----
  const complianceDocs = [
    {
      id: 'terms',
      title: 'TutoPay Terms of Use',
      version: '1.0-partner-demo',
      updatedAt: '2026-06-02T00:00:00.000Z',
      path: '/api/public/compliance/docs/terms',
      body: 'TutoPay provides a non-custodial marketplace transaction workflow. TutoPay manages transaction records, evidence capture, confirmations, issue handling and dispute workflow. Customer funds are processed, settled, refunded and reversed by licensed PSP, mobile-money or banking partners. Users must provide accurate information, avoid prohibited goods, cooperate with KYC and dispute checks, and accept that TutoPay may pause or refuse transactions for fraud, risk, compliance, legal or operational reasons.'
    },
    {
      id: 'privacy',
      title: 'TutoPay Privacy Notice',
      version: '1.0-partner-demo',
      updatedAt: '2026-06-02T00:00:00.000Z',
      path: '/api/public/compliance/docs/privacy',
      body: 'TutoPay collects account details, contact details, transaction records, catalogue records, KYC information, device/session metadata and dispute evidence to operate the platform, verify users, prevent fraud, support investigations, resolve complaints, maintain audit trails and meet legal or partner obligations. Access is restricted to authorised staff according to role and purpose.'
    },
    {
      id: 'kyc-limits',
      title: 'KYC/CDD & Transaction Limits Policy',
      version: '1.0-partner-demo',
      updatedAt: '2026-06-02T00:00:00.000Z',
      path: '/api/public/compliance/docs/kyc-limits',
      body: 'TutoPay applies account limits according to verification level and risk. Unverified users remain on basic limits. Higher activity may require NRC, selfie, business details, supporting documents, manual review or partner verification. TutoPay may restrict accounts, pause releases or escalate cases when identity, transaction behaviour or evidence indicates increased risk.'
    },
    {
      id: 'aml-cft',
      title: 'AML/CFT Controls Summary',
      version: '1.0-partner-demo',
      updatedAt: '2026-06-02T00:00:00.000Z',
      path: '/api/public/compliance/docs/aml-cft',
      body: 'TutoPay monitors transaction patterns, repeat disputes, unusual amounts, suspicious behaviour, prohibited goods indicators and failed verification attempts. Cases may be escalated to compliance staff, restricted, documented in the incident register, or referred to the licensed payment partner for additional action under the partner\'s AML/CFT obligations.'
    },
    {
      id: 'disputes',
      title: 'Disputes, Refunds & Complaints SOP',
      version: '1.0-partner-demo',
      updatedAt: '2026-06-02T00:00:00.000Z',
      path: '/api/public/compliance/docs/disputes',
      body: 'Complaints are linked to transaction records and routed to the Issues Desk. Staff review timelines, uploaded evidence, delivery/collection records, buyer and seller statements, risk indicators and policy codes before recommending release, refund, reversal request or escalation. Maker-checker controls apply to sensitive outcomes, and all staff actions are logged.'
    },
    {
      id: 'data-retention',
      title: 'Data Retention & Evidence Handling Policy',
      version: '1.0-partner-demo',
      updatedAt: '2026-06-02T00:00:00.000Z',
      path: '/api/public/compliance/docs/data-retention',
      body: 'TutoPay retains transaction records, audit logs, KYC submissions, evidence files and incident records for compliance, dispute resolution, fraud prevention, reconciliation and legal purposes. Access to sensitive evidence is limited to authorised staff and should be protected through authenticated or expiring access mechanisms in production.'
    },
    {
      id: 'incident-response',
      title: 'Incident Response Policy',
      version: '1.0-partner-demo',
      updatedAt: '2026-06-02T00:00:00.000Z',
      path: '/api/public/compliance/docs/incident-response',
      body: 'Operational, fraud, security, reconciliation and partner-callback incidents are recorded in the compliance incident register. Incidents are classified by severity, assigned to responsible staff, investigated, documented, escalated when necessary and closed with an audit trail.'
    },
    {
      id: 'psp-settlement',
      title: 'PSP Settlement & Reconciliation SOP',
      version: '1.0-partner-demo',
      updatedAt: '2026-06-02T00:00:00.000Z',
      path: '/api/public/compliance/docs/psp-settlement',
      body: 'TutoPay does not custody customer funds. Collections, payouts, reversals, refunds and settlement occur on licensed partner rails. TutoPay records partner references, callback statuses, workflow events, release/refund decisions and reconciliation flags so every transaction can be matched against partner statements and operational evidence.'
    }
  ];
  const complianceIncidents = globalThis.__tpComplianceIncidents || (globalThis.__tpComplianceIncidents = []);

  function ensureComplianceWork(record){
    record.complianceWork = record.complianceWork && typeof record.complianceWork === 'object' ? record.complianceWork : {};
    const work = record.complianceWork;
    work.assignedTo = work.assignedTo || null;
    work.assignedAt = work.assignedAt || null;
    work.history = Array.isArray(work.history) ? work.history : [];
    return work;
  }
  function complianceTarget(kind, id){
    const type = String(kind || '').toLowerCase();
    const key = String(id || '').trim();
    if (type === 'user') return { type, record:findUserByPhone(key) || null, id:key };
    if (type === 'incident') return { type, record:complianceIncidents.find(row => String(row.id) === key) || null, id:key };
    return { type, record:null, id:key };
  }
  async function saveComplianceTarget(target){
    if (target.type === 'user' && target.record && dbEnabled()) {
      try { await dbUpsertUser(target.record); } catch (_) {}
    }
    if (target.type === 'incident' && target.record && dbEnabled()) {
      try { await dbInsertIncident(target.record); } catch (_) {}
    }
  }
  function appendComplianceWorkHistory(work, req, event, note, extra={}){
    const row = { id:uuid(), event, note:String(note || '').trim(), at:nowIso(), byPhone:req.user.phone, byRole:req.user.role, ...extra };
    work.history.push(row);
    if (work.history.length > 200) work.history.splice(0, work.history.length - 200);
    return row;
  }

  function _complianceCounts() {
    const pendingKyc = users.filter(u => u && u.role !== 'admin' && (u.kycStatus === 'pending' || u.kycStatus === 'under_review')).length;
    const disputes = issuesTxs().filter(t => !!t.disputeActive || String(t.status||'').toLowerCase()==='disputed').length;
    return {
      users: users.length,
      transactions: issuesTxs().length,
      disputes,
      pendingKyc,
      ledgerEntries: ledgerEntries.length,
      incidentReports: complianceIncidents.length,
      auditEntries: auditLog.length
    };
  }

  function _readinessFlag(ok, label, detail, action, category, weight){
    return { ok: !!ok, label, detail: String(detail || ''), action: String(action || ''), category: category || 'general', weight: Number(weight || 1) || 1 };
  }
  function _envSet(name){ return !!String(process.env[name] || '').trim(); }
  function _envAny(names){ return names.some(_envSet); }
  function _maskedEnvStatus(name){ return _envSet(name) ? 'configured' : 'missing'; }
  function _kycBreakdown(){
    const out = { unsubmitted:0, pending:0, under_review:0, verified:0, rejected:0, needs_more_info:0, other:0 };
    users.forEach(u => {
      const s = String((u && u.kycStatus) || 'unsubmitted').toLowerCase();
      if (Object.prototype.hasOwnProperty.call(out, s)) out[s] += 1;
      else out.other += 1;
    });
    return out;
  }
  function _staffBreakdown(){
    const out = { admin:0, risk_agent:0, accounts_agent:0, finance_agent:0, compliance_agent:0, other_staff:0 };
    users.forEach(u => {
      const r = String((u && u.role) || '').toLowerCase();
      if (Object.prototype.hasOwnProperty.call(out, r)) out[r] += 1;
      else if (isInternalStaffRole(r)) out.other_staff += 1;
    });
    return out;
  }
  function _readinessScore(controls){
    const total = controls.reduce((s,c)=>s + (Number(c.weight)||1), 0) || 1;
    const got = controls.reduce((s,c)=>s + (c.ok ? (Number(c.weight)||1) : 0), 0);
    return Math.round((got / total) * 100);
  }
  function _complianceOverview() {
    const counts = _complianceCounts();
    const txs = issuesTxs().map(ensureTxReconDefaults);
    const pendingCollection = txs.filter((t) => t.paymentStatus === 'paid' && !t.collectionReconciled).length;
    const pendingPayout = txs.filter((t) => (t.status === 'completed' || (t.disbursement && t.disbursement.status === 'successful')) && !t.payoutReconciled).length;
    const openIncidents = complianceIncidents.filter(i => String(i.status || 'open').toLowerCase() !== 'closed').length;
    const openDisputes = txs.filter(t => !!t.disputeActive || String(t.status||'').toLowerCase()==='disputed').length;
    const paymentsConfigured = PAYMENTS_MODE === 'demo' || _envAny(['MTN_COLLECTION_SUB_KEY','AIRTEL_CLIENT_ID']);
    const payoutConfigured = PAYMENTS_MODE === 'demo' || _envAny(['MTN_DISBURSEMENT_SUB_KEY']);
    const cloudinaryConfigured = _envAny(['CLOUDINARY_URL']) || (_envSet('CLOUDINARY_CLOUD_NAME') && _envSet('CLOUDINARY_API_KEY') && _envSet('CLOUDINARY_API_SECRET'));
    const callbackSecretConfigured = !!(process.env.MTN_CALLBACK_SECRET || process.env.CALLBACK_SHARED_SECRET || process.env.AIRTEL_CALLBACK_SECRET);
    const staff = _staffBreakdown();
    const kyc = _kycBreakdown();

    const controls = [
      _readinessFlag(DEMO_MODE === false, 'Demo mode disabled', `DEMO_MODE=${DEMO_MODE}`, 'Set DEMO_MODE=false for partner-facing demonstrations.', 'environment', 2),
      _readinessFlag(String(APP_STAGE||'').toLowerCase().includes('partner'), 'Partner-demo stage set', `APP_STAGE=${APP_STAGE || 'unset'}`, 'Set APP_STAGE=partner_demo to identify controlled demo deployments.', 'environment', 1),
      _readinessFlag(dbReady && (dbEnabled() || !STRICT_DB_MODE), 'Database/startup readiness', `dbReady=${dbReady}, dbEnabled=${dbEnabled()}, strict=${STRICT_DB_MODE}`, 'Use Postgres DATABASE_URL and STRICT_DB_MODE=true before live money movement.', 'infrastructure', 2),
      _readinessFlag(!!PUBLIC_API_BASE && /^https:/.test(String(PUBLIC_API_BASE)), 'HTTPS public API base', `PUBLIC_API_BASE=${PUBLIC_API_BASE || 'unset'}`, 'Use an HTTPS API base for callbacks and partner integrations.', 'infrastructure', 1),
      _readinessFlag(callbackSecretConfigured, 'Callback shared secret configured', `MTN=${_maskedEnvStatus('MTN_CALLBACK_SECRET')}, Airtel=${_maskedEnvStatus('AIRTEL_CALLBACK_SECRET')}`, 'Configure provider callback secrets and share only with PSP partners.', 'payments', 2),
      _readinessFlag(paymentsConfigured, 'Collection rail configuration', `PAYMENTS_MODE=${PAYMENTS_MODE}`, 'Configure MTN/Airtel collection credentials or keep clearly marked sandbox mode.', 'payments', 2),
      _readinessFlag(payoutConfigured, 'Payout/disbursement configuration', `PAYMENTS_MODE=${PAYMENTS_MODE}`, 'Configure disbursement credentials or document PSP-led settlement procedure.', 'payments', 2),
      _readinessFlag(cloudinaryConfigured, 'Persistent evidence/image storage', cloudinaryConfigured ? 'Cloudinary configured' : 'Cloudinary not configured', 'Configure durable private storage for catalogue, KYC and evidence files.', 'data', 1),
      _readinessFlag(complianceDocs.length >= 8, 'Compliance policy pack available', `${complianceDocs.length} policy documents`, 'Keep policy versions current and export them for PSP/BoZ packs.', 'compliance', 2),
      _readinessFlag(staff.admin >= 1 && staff.risk_agent >= 1 && staff.compliance_agent >= 1 && (staff.accounts_agent + staff.finance_agent) >= 1, 'Segregated staff roles', `Admin=${staff.admin}, Risk=${staff.risk_agent}, Compliance=${staff.compliance_agent}, Accounts/Finance=${staff.accounts_agent + staff.finance_agent}`, 'Create at least one Risk, Compliance and Accounts/Finance staff account.', 'governance', 2),
      _readinessFlag(auditLog.length >= 0, 'Audit trail active', `${auditLog.length} audit events`, 'Continue to capture staff actions, approvals and account changes.', 'governance', 1),
      _readinessFlag(ledgerEntries.length >= 0, 'Ledger/reconciliation trail active', `${ledgerEntries.length} ledger events`, 'Use reconciliation exports and match against PSP statements during pilot.', 'finance', 2),
      _readinessFlag(pendingCollection === 0 && pendingPayout === 0, 'No unreconciled money events', `${pendingCollection} pending collection checks, ${pendingPayout} pending payout checks`, 'Accounts/Finance should reconcile outstanding items before partner reviews.', 'finance', 1),
      _readinessFlag(openIncidents === 0, 'No open compliance incidents', `${openIncidents} open incidents`, 'Close or document incident action plans before external demos.', 'operations', 1),
      _readinessFlag(openDisputes === 0, 'No open disputes', `${openDisputes} open disputes`, 'Resolve or clearly document active cases before PSP/BoZ reviews.', 'risk', 1),
    ];
    const score = _readinessScore(controls);

    const gaps = controls
      .filter(c => !c.ok)
      .map(c => ({ label:c.label, category:c.category, detail:c.detail, action:c.action, weight:c.weight }))
      .sort((a,b)=> (b.weight||1)-(a.weight||1));

    return {
      readinessScore: score,
      readinessBand: score >= 85 ? 'Strong partner-demo readiness' : (score >= 70 ? 'Moderate readiness' : (score >= 50 ? 'Early readiness' : 'Needs major cleanup')),
      generatedAt: nowIso(),
      stage: APP_STAGE,
      paymentsMode: PAYMENTS_MODE,
      demoMode: DEMO_MODE,
      database: { ready: dbReady, enabled: dbEnabled(), strict: STRICT_DB_MODE },
      counts: Object.assign({}, counts, { pendingCollectionReconciliation: pendingCollection, pendingPayoutReconciliation: pendingPayout, openComplianceIncidents: openIncidents, openDisputes }),
      kycBreakdown: kyc,
      staffBreakdown: staff,
      controls,
      gaps,
      policyDocs: complianceDocs.map(d => ({ id:d.id, title:d.title, version:d.version, path:d.path, updatedAt:d.updatedAt })),
      envSnapshot: {
        appStage: APP_STAGE || '',
        paymentMode: PAYMENTS_MODE,
        publicSignup: ALLOW_PUBLIC_SIGNUP,
        mtnCollection: _envAny(['MTN_COLLECTION_SUB_KEY','MTN_COLLECTION_APIUSER','MTN_COLLECTION_APIKEY']),
        mtnDisbursement: _envAny(['MTN_DISBURSEMENT_SUB_KEY','MTN_DISBURSEMENT_APIUSER','MTN_DISBURSEMENT_APIKEY']),
        airtelCollection: _envAny(['AIRTEL_CLIENT_ID','AIRTEL_CLIENT_SECRET']),
        callbackSecrets: callbackSecretConfigured,
        cloudinary: cloudinaryConfigured,
      },
      recency: {
        lastAuditAt: auditLog.length ? auditLog[auditLog.length-1].timestamp : null,
        lastLedgerAt: ledgerEntries.length ? ledgerEntries[ledgerEntries.length-1].timestamp : null,
      }
    };
  }

  app.get('/api/public/compliance/docs', (req,res)=> {
    res.json({ ok:true, docs: complianceDocs.map(d => ({ id:d.id, title:d.title, version:d.version, path:d.path, updatedAt:d.updatedAt })) });
  });
  app.get('/api/public/compliance/docs/:docId', (req,res)=> {
    const doc = complianceDocs.find(d => d.id === String(req.params.docId||'').trim());
    if (!doc) return res.status(404).json({ error:'Doc not found' });
    res.json({ ok:true, doc });
  });
  app.get('/api/admin/compliance/overview', requireAuth, (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    res.json(_complianceOverview());
  });
  app.get('/api/admin/compliance/incidents', requireAuth, (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const limit = Math.max(1, Math.min(500, Number(req.query.limit)||100));
    res.json({ ok:true, incidents: complianceIncidents.slice(-limit).reverse() });
  });
  app.post('/api/admin/compliance/incidents', requireAuth, async (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const title = String((req.body||{}).title || '').trim();
    if (!title) return res.status(400).json({ error:'title is required' });
    const entry = {
      id: uuid(),
      title,
      category: String((req.body||{}).category || 'operations').trim() || 'operations',
      severity: String((req.body||{}).severity || 'medium').trim().toLowerCase(),
      description: String((req.body||{}).description || '').trim(),
      status: 'open',
      createdAt: nowIso(),
      createdBy: req.user.phone,
      createdRole: req.user.role,
    };
    complianceIncidents.push(entry);
    if (complianceIncidents.length > 1000) complianceIncidents.splice(0, complianceIncidents.length - 1000);
    try { await dbInsertIncident(entry); } catch(e){}
    logAudit(req, 'compliance_incident_create', { incidentId: entry.id, title: entry.title, severity: entry.severity });
    res.json({ ok:true, incident: entry });
  });

  app.post('/api/admin/compliance/incidents/:incidentId/status', requireAuth, async (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const id = String(req.params.incidentId || '').trim();
    const incident = complianceIncidents.find(i => String(i.id) === id);
    if (!incident) return res.status(404).json({ error:'Incident not found' });
    const status = String((req.body||{}).status || '').trim().toLowerCase();
    const allowed = ['open','in_review','monitoring','closed'];
    if (!allowed.includes(status)) return res.status(400).json({ error:'Invalid status' });
    incident.status = status;
    incident.updatedAt = nowIso();
    incident.updatedBy = req.user.phone;
    if ((req.body||{}).note) {
      incident.notes = incident.notes || [];
      incident.notes.push({ at: incident.updatedAt, by: req.user.phone, note: String((req.body||{}).note).trim() });
    }
    try { await dbInsertIncident(incident); } catch (_) {}
    logAudit(req, 'compliance_incident_status_update', { incidentId: id, status });
    res.json({ ok:true, incident });
  });

  app.get('/api/admin/compliance/users', requireAuth, (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const status = String(req.query.status || '').trim().toLowerCase();
    const role = String(req.query.role || '').trim().toLowerCase();
    const q = String(req.query.q || '').trim().toLowerCase();
    const limit = Math.max(1, Math.min(500, Number(req.query.limit)||100));
    let rows = users.filter(u => u && u.role !== 'admin');
    if (status) rows = rows.filter(u => String(u.kycStatus || 'unsubmitted').toLowerCase() === status);
    if (role) rows = rows.filter(u => String(u.role || '').toLowerCase() === role);
    if (q) rows = rows.filter(u => `${u.phone||''} ${u.name||''} ${u.businessName||''} ${u.role||''} ${u.kycStatus||''}`.toLowerCase().includes(q));
    rows = rows.slice(-limit).reverse().map(u => {
      const profile = u.profile && typeof u.profile === 'object' ? u.profile : {};
      const kyc = u.kycProfile && typeof u.kycProfile === 'object' ? u.kycProfile : {};
      const attachmentList = kycAttachmentEntriesFromProfile(kyc);
      const normalId = String(kyc.idNumber || '').replace(/[^a-z0-9]/gi, '').toLowerCase();
      const normalBusiness = String(kyc.businessName || profile.businessName || u.businessName || '').replace(/[^a-z0-9]/gi, '').toLowerCase();
      const duplicateIdentityMatches = normalId ? users.filter(other => {
        if (!other || String(other.phone) === String(u.phone)) return false;
        const otherId = String(other.kycProfile && other.kycProfile.idNumber || '').replace(/[^a-z0-9]/gi, '').toLowerCase();
        return !!otherId && otherId === normalId;
      }).map(other => ({ phone:other.phone, role:other.role })) : [];
      const duplicateBusinessMatches = normalBusiness ? users.filter(other => {
        if (!other || String(other.phone) === String(u.phone)) return false;
        const otherProfile = other.profile && typeof other.profile === 'object' ? other.profile : {};
        const otherKyc = other.kycProfile && typeof other.kycProfile === 'object' ? other.kycProfile : {};
        const otherBusiness = String(otherKyc.businessName || otherProfile.businessName || other.businessName || '').replace(/[^a-z0-9]/gi, '').toLowerCase();
        return !!otherBusiness && otherBusiness === normalBusiness;
      }).map(other => ({ phone:other.phone, role:other.role })) : [];
      const userTransactions = issuesTxs().filter(tx => [tx.fromPhone,tx.buyerPhone,tx.toPhone,tx.sellerPhone].some(phone => tpAuthLocalPhone(phone) === tpAuthLocalPhone(u.phone)));
      const openCaseCount = userTransactions.filter(tx => !!tx.disputeActive || String(tx.status || '').toLowerCase() === 'disputed').length;
      return ({
      id: u.id,
      phone: u.phone,
      name: u.name || u.fullName || profile.displayName || profile.fullName || kyc.fullName || '',
      displayName: profile.displayName || u.name || u.fullName || kyc.fullName || '',
      businessName: u.businessName || profile.businessName || kyc.businessName || '',
      role: u.role,
      kycLevel: u.kycLevel || 'basic',
      kycStatus: u.kycStatus || 'unsubmitted',
      disabled: !!u.disabled,
      complianceRestricted: !!u.complianceRestricted,
      restrictionReason: u.restrictionReason || '',
      restrictedAt: u.restrictedAt || null,
      kycSubmittedAt: u.kycSubmittedAt || null,
      kycReviewedAt: u.kycReviewedAt || null,
      createdAt: u.createdAt || null,
      updatedAt: u.updatedAt || null,
      applicant: {
        fullName: kyc.fullName || profile.fullName || profile.displayName || u.name || '',
        idType: kyc.idType || '',
        idNumber: kyc.idNumber || '',
        address: kyc.address || '',
        businessName: kyc.businessName || profile.businessName || u.businessName || '',
        sellerType: kyc.sellerType || '',
        requestedKycLevel: u.kycLevel || 'basic',
      },
      hasNrc: !!(kyc.idFrontUrl || kyc.passportUrl || kyc.idNumber),
      hasSelfie: !!kyc.selfieUrl,
      hasBusinessDocs: !!kyc.businessCertUrl,
      hasAddressProof: !!kyc.proofOfAddressUrl,
      attachmentList,
      kycThread: sanitizeKycThread(u.kycThread),
      kycHistory: Array.isArray(u.kycHistory) ? u.kycHistory.slice(-30) : [],
      reviewSignals: {
        documentCount: attachmentList.length,
        duplicateIdentityMatches,
        duplicateBusinessMatches,
        totalTransactions: userTransactions.length,
        openCaseCount,
        complianceRestricted: !!u.complianceRestricted,
        restrictionReason: u.restrictionReason || '',
      },
      complianceAssessment: u.complianceAssessment || null,
      complianceRecommendation: u.complianceRecommendation || null,
      complianceConductAssessment: u.complianceConductAssessment || null,
      complianceConductHistory: Array.isArray(u.complianceConductHistory) ? u.complianceConductHistory.slice(-30) : [],
      complianceSanctionRecommendation: u.complianceSanctionRecommendation || null,
      complianceSanctionHistory: Array.isArray(u.complianceSanctionHistory) ? u.complianceSanctionHistory.slice(-30) : [],
      complianceMonitoring: u.complianceMonitoring || null,
      complianceWarning: u.complianceWarning || null,
      complianceWork: u.complianceWork || null,
      });
    });
    res.json({ ok:true, users: rows });
  });

  app.post('/api/admin/compliance/users/:phone/conduct-assessment', requireAuth, async (req,res)=> {
    if (!['compliance_agent','compliance_officer'].includes(String(req.user.role || '').toLowerCase())) {
      return res.status(403).json({ error:'Only a Compliance officer may record this assessment.' });
    }
    const user = findUserByPhone(String(req.params.phone || '').trim());
    if (!user) return res.status(404).json({ error:'User not found' });
    if (!['buyer','seller'].includes(String(user.role || '').toLowerCase())) return res.status(400).json({ error:'Standards and conduct assessments apply to buyer/seller accounts.' });
    const body = req.body || {};
    const categories = ['identityCompliance','transactionConduct','caseCooperation','evidenceResponsiveness','communicationConduct','policyAdherence'];
    const allowedResults = ['compliant','monitor','concern','insufficient_evidence'];
    const submitted = body.results && typeof body.results === 'object' ? body.results : {};
    const results = Object.fromEntries(categories.map(key => {
      const value = String(submitted[key] || '').trim().toLowerCase();
      return [key, allowedResults.includes(value) ? value : ''];
    }));
    const incomplete = categories.filter(key => !results[key]);
    if (incomplete.length) return res.status(400).json({ error:`Complete every standards category. ${incomplete.length} still missing.` });
    const overallResult = String(body.overallResult || '').trim().toLowerCase();
    if (!['compliant','monitor','concern'].includes(overallResult)) return res.status(400).json({ error:'Choose compliant, monitor, or concern as the overall result.' });
    const findings = String(body.findings || '').trim();
    if (findings.length < 8) return res.status(400).json({ error:'Record clear findings of at least 8 characters.' });
    const assessment = {
      id: uuid(),
      results,
      overallResult,
      findings,
      assessedAt: nowIso(),
      assessedByPhone: String(req.user.phone || ''),
      assessedByRole: String(req.user.role || ''),
    };
    user.complianceConductAssessment = assessment;
    user.complianceConductHistory = Array.isArray(user.complianceConductHistory) ? user.complianceConductHistory : [];
    user.complianceConductHistory.push(assessment);
    if (user.complianceConductHistory.length > 100) user.complianceConductHistory.splice(0, user.complianceConductHistory.length - 100);
    user.updatedAt = assessment.assessedAt;
    if (dbEnabled()) { try { await dbUpsertUser(user); } catch (_) {} }
    logAudit(req, 'compliance_conduct_assessment', { targetPhone:user.phone, overallResult, results });
    res.json({ ok:true, assessment });
  });

  app.post('/api/admin/compliance/users/:phone/sanction-recommendation', requireAuth, async (req,res)=> {
    if (!['compliance_agent','compliance_officer'].includes(String(req.user.role || '').toLowerCase())) {
      return res.status(403).json({ error:'Only a Compliance officer may submit this recommendation.' });
    }
    const user = findUserByPhone(String(req.params.phone || '').trim());
    if (!user) return res.status(404).json({ error:'User not found' });
    if (!['buyer','seller'].includes(String(user.role || '').toLowerCase())) return res.status(400).json({ error:'Compliance recommendations apply to buyer/seller accounts.' });
    if (!user.complianceConductAssessment || !user.complianceConductAssessment.assessedAt) return res.status(409).json({ error:'Save the structured standards and conduct assessment before sending a recommendation.' });
    if (user.complianceSanctionRecommendation && user.complianceSanctionRecommendation.status === 'awaiting_admin_decision') {
      return res.status(409).json({ error:'This user already has a recommendation awaiting an Admin decision.' });
    }
    const outcome = String((req.body||{}).outcome || '').trim().toLowerCase();
    const allowed = ['no_action','enhanced_monitoring','formal_warning','temporary_restriction','clear_restriction'];
    if (!allowed.includes(outcome)) return res.status(400).json({ error:'Choose a valid Compliance recommendation.' });
    if (outcome === 'clear_restriction' && !user.complianceRestricted) return res.status(409).json({ error:'This account is not currently restricted.' });
    const reason = String((req.body||{}).reason || '').trim();
    if (reason.length < 8) return res.status(400).json({ error:'Give Admin a clear recommendation reason of at least 8 characters.' });
    const recommendation = {
      id: uuid(),
      outcome,
      reason,
      assessmentId: user.complianceConductAssessment.id || null,
      at: nowIso(),
      byPhone: String(req.user.phone || ''),
      byRole: String(req.user.role || ''),
      status: 'awaiting_admin_decision',
    };
    user.complianceSanctionRecommendation = recommendation;
    user.complianceSanctionHistory = Array.isArray(user.complianceSanctionHistory) ? user.complianceSanctionHistory : [];
    user.complianceSanctionHistory.push({ event:'recommended', ...recommendation });
    if (user.complianceSanctionHistory.length > 100) user.complianceSanctionHistory.splice(0, user.complianceSanctionHistory.length - 100);
    user.updatedAt = recommendation.at;
    if (dbEnabled()) { try { await dbUpsertUser(user); } catch (_) {} }
    logAudit(req, 'compliance_sanction_recommendation', { targetPhone:user.phone, recommendationId:recommendation.id, outcome });
    res.json({ ok:true, recommendation });
  });

  app.post('/api/admin/compliance/users/:phone/sanction-decision', requireAuth, async (req,res)=> {
    if (String(req.user.role || '').toLowerCase() !== 'admin') return res.status(403).json({ error:'Only Admin may make the final Compliance action decision.' });
    const user = findUserByPhone(String(req.params.phone || '').trim());
    if (!user) return res.status(404).json({ error:'User not found' });
    const recommendation = user.complianceSanctionRecommendation;
    if (!recommendation || recommendation.status !== 'awaiting_admin_decision') return res.status(409).json({ error:'There is no pending Compliance recommendation for this user.' });
    const decision = String((req.body||{}).decision || '').trim().toLowerCase();
    if (!['approve','reject'].includes(decision)) return res.status(400).json({ error:'Choose approve or reject.' });
    const note = String((req.body||{}).note || '').trim();
    if (note.length < 3) return res.status(400).json({ error:'Record the Admin decision reason.' });
    const decidedAt = nowIso();
    recommendation.status = decision === 'approve' ? 'approved' : 'rejected';
    recommendation.decidedAt = decidedAt;
    recommendation.decidedByPhone = String(req.user.phone || '');
    recommendation.decidedByRole = String(req.user.role || '');
    recommendation.decisionNote = note;
    if (decision === 'approve') {
      if (recommendation.outcome === 'temporary_restriction') {
        user.complianceRestricted = true;
        user.restrictionReason = recommendation.reason;
        user.restrictedAt = decidedAt;
        user.restrictedBy = String(req.user.phone || '');
        user.restrictionType = 'temporary_pending_admin_review';
      } else if (recommendation.outcome === 'clear_restriction') {
        user.complianceRestricted = false;
        user.restrictionReason = '';
        user.restrictedAt = null;
        user.restrictedBy = '';
        user.restrictionType = '';
      } else if (recommendation.outcome === 'enhanced_monitoring') {
        user.complianceMonitoring = { active:true, reason:recommendation.reason, approvedAt:decidedAt, approvedBy:String(req.user.phone || '') };
      } else if (recommendation.outcome === 'formal_warning') {
        user.complianceWarning = { active:true, reason:recommendation.reason, approvedAt:decidedAt, approvedBy:String(req.user.phone || '') };
      }
    }
    user.complianceSanctionHistory = Array.isArray(user.complianceSanctionHistory) ? user.complianceSanctionHistory : [];
    user.complianceSanctionHistory.push({
      event: decision === 'approve' ? 'admin_approved' : 'admin_rejected',
      recommendationId: recommendation.id,
      outcome: recommendation.outcome,
      note,
      at: decidedAt,
      byPhone: String(req.user.phone || ''),
      byRole: String(req.user.role || ''),
    });
    if (user.complianceSanctionHistory.length > 100) user.complianceSanctionHistory.splice(0, user.complianceSanctionHistory.length - 100);
    user.updatedAt = decidedAt;
    if (dbEnabled()) { try { await dbUpsertUser(user); } catch (_) {} }
    logAudit(req, 'compliance_sanction_decision', { targetPhone:user.phone, recommendationId:recommendation.id, outcome:recommendation.outcome, decision });
    res.json({
      ok:true,
      decision,
      recommendation,
      user:{
        phone:user.phone,
        complianceRestricted:!!user.complianceRestricted,
        restrictionReason:user.restrictionReason || '',
        complianceMonitoring:user.complianceMonitoring || null,
        complianceWarning:user.complianceWarning || null,
      },
    });
  });

  app.post('/api/admin/compliance/users/:phone/restrict', requireAuth, async (req,res)=> {
    if (String(req.user.role || '').toLowerCase() !== 'admin') return res.status(403).json({ error:'Only Admin may make a final account restriction decision. Compliance must submit a recommendation.' });
    const phone = String(req.params.phone || '').trim();
    const user = findUserByPhone(phone);
    if (!user) return res.status(404).json({ error:'User not found' });
    if (user.role === 'admin') return res.status(400).json({ error:'Admin accounts cannot be restricted here' });
    const restricted = !!(req.body||{}).restricted;
    const reason = String((req.body||{}).reason || '').trim();
    user.complianceRestricted = restricted;
    user.restrictionReason = restricted ? reason : '';
    user.restrictedAt = restricted ? nowIso() : null;
    user.restrictedBy = restricted ? req.user.phone : '';
    user.updatedAt = nowIso();
    try { if (dbEnabled()) await dbUpsertUser(user); } catch(e){}
    logAudit(req, 'compliance_user_restriction', { phone:user.phone, restricted, reason });
    res.json({ ok:true, user:{ phone:user.phone, role:user.role, complianceRestricted:!!user.complianceRestricted, restrictionReason:user.restrictionReason||'' } });
  });

  app.post('/api/admin/compliance/work/:kind/:id/assignment', requireAuth, async (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const target = complianceTarget(req.params.kind, req.params.id);
    if (!target.record) return res.status(404).json({ error:'Compliance work item not found' });
    const work = ensureComplianceWork(target.record);
    const actor = String(req.user.phone || '');
    const admin = String(req.user.role || '').toLowerCase() === 'admin';
    const action = String((req.body||{}).action || 'assign').toLowerCase();
    if (action === 'assign') {
      if (work.assignedTo && String(work.assignedTo) !== actor && !admin) return res.status(409).json({ error:`This item is already assigned to ${work.assignedTo}.` });
      if (String(work.assignedTo || '') !== actor) {
        work.assignedTo = actor;
        work.assignedAt = nowIso();
        appendComplianceWorkHistory(work, req, 'assigned', `Compliance work assigned to ${actor}.`);
      }
    } else if (action === 'release') {
      if (!work.assignedTo) return res.status(409).json({ error:'This item is already unassigned.' });
      if (String(work.assignedTo) !== actor && !admin) return res.status(403).json({ error:`Only ${work.assignedTo} or an Admin can release this item.` });
      const note = String((req.body||{}).note || '').trim();
      if (note.length < 3) return res.status(400).json({ error:'Add a short release reason.' });
      const previousOwner = work.assignedTo;
      appendComplianceWorkHistory(work, req, 'released', note, { previousOwner });
      work.assignedTo = null;
      work.assignedAt = null;
    } else return res.status(400).json({ error:'action must be assign or release' });
    target.record.updatedAt = nowIso();
    await saveComplianceTarget(target);
    logAudit(req, 'compliance_work_assignment', { kind:target.type, id:target.id, action, assignedTo:work.assignedTo });
    res.json({ ok:true, work });
  });

  app.post('/api/admin/compliance/work/:kind/:id/note', requireAuth, async (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const target = complianceTarget(req.params.kind, req.params.id);
    if (!target.record) return res.status(404).json({ error:'Compliance work item not found' });
    const work = ensureComplianceWork(target.record);
    const actor = String(req.user.phone || '');
    const admin = String(req.user.role || '').toLowerCase() === 'admin';
    if (String(work.assignedTo || '') !== actor && !admin) return res.status(403).json({ error:'Assign this item to yourself before adding an internal note.' });
    const note = String((req.body||{}).note || '').trim();
    if (note.length < 3) return res.status(400).json({ error:'Enter an internal note.' });
    const row = appendComplianceWorkHistory(work, req, 'internal_note', note);
    target.record.updatedAt = row.at;
    await saveComplianceTarget(target);
    logAudit(req, 'compliance_work_note', { kind:target.type, id:target.id });
    res.json({ ok:true, work });
  });

  app.post('/api/admin/compliance/users/:phone/assessment', requireAuth, async (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const user = findUserByPhone(String(req.params.phone || '').trim());
    if (!user) return res.status(404).json({ error:'User not found' });
    const work = ensureComplianceWork(user);
    const actor = String(req.user.phone || '');
    const admin = String(req.user.role || '').toLowerCase() === 'admin';
    if (String(work.assignedTo || '') !== actor && !admin) return res.status(403).json({ error:'Assign this KYC item to yourself before saving an assessment.' });
    const body = req.body || {};
    const result = String(body.overallResult || '').trim().toLowerCase();
    if (!['clear','needs_information','concern'].includes(result)) return res.status(400).json({ error:'Choose clear, needs_information, or concern.' });
    const findings = String(body.findings || '').trim();
    if (findings.length < 3) return res.status(400).json({ error:'Record the assessment findings.' });
    const checkNames = [
      'identityDocumentReviewed',
      'identityDetailsMatch',
      'selfieReviewed',
      'addressReviewed',
      'businessDocumentsReviewed',
      'duplicateAccountChecked',
      'riskIndicatorsChecked',
      'screeningChecked',
    ];
    const allowedCheckResults = ['clear','concern','not_applicable','pending'];
    const submittedResults = body.results && typeof body.results === 'object' ? body.results : {};
    const results = Object.fromEntries(checkNames.map(name => {
      const requested = String(submittedResults[name] || (body[name] ? 'clear' : 'pending')).trim().toLowerCase();
      return [name, allowedCheckResults.includes(requested) ? requested : 'pending'];
    }));
    const incomplete = checkNames.filter(name => results[name] === 'pending');
    if (incomplete.length) return res.status(400).json({ error:`Complete every assessment category. ${incomplete.length} categor${incomplete.length === 1 ? 'y is' : 'ies are'} still pending.` });
    const checks = Object.fromEntries(checkNames.map(name => [name, results[name] !== 'pending']));
    const screeningReference = String(body.screeningReference || '').trim();
    user.complianceAssessment = {
      checks,
      results,
      overallResult: result,
      findings,
      screeningReference,
      assessedAt: nowIso(),
      assessedByPhone: actor,
      assessedByRole: req.user.role,
    };
    appendComplianceWorkHistory(work, req, 'kyc_assessment', findings, {
      overallResult: result,
      checksCompleted: checkNames.length - incomplete.length,
      checksAvailable: checkNames.length,
    });
    user.updatedAt = nowIso();
    if (dbEnabled()) { try { await dbUpsertUser(user); } catch (_) {} }
    logAudit(req, 'compliance_kyc_assessment', { targetPhone:user.phone, overallResult:result, checksCompleted:checkNames.length - incomplete.length });
    res.json({ ok:true, assessment:user.complianceAssessment, work });
  });

  app.post('/api/admin/compliance/users/:phone/recommend', requireAuth, async (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const user = findUserByPhone(String(req.params.phone || '').trim());
    if (!user) return res.status(404).json({ error:'User not found' });
    const work = ensureComplianceWork(user);
    const actor = String(req.user.phone || '');
    const admin = String(req.user.role || '').toLowerCase() === 'admin';
    if (String(work.assignedTo || '') !== actor && !admin) return res.status(403).json({ error:'Assign this KYC item to yourself before recording a recommendation.' });
    if (!user.complianceAssessment || !user.complianceAssessment.assessedAt) return res.status(409).json({ error:'Complete and save the structured Compliance assessment before recording a recommendation.' });
    const assessmentResults = user.complianceAssessment.results && typeof user.complianceAssessment.results === 'object' ? user.complianceAssessment.results : null;
    if (assessmentResults && Object.values(assessmentResults).some(value => String(value) === 'pending')) return res.status(409).json({ error:'Complete every assessment category before recording a recommendation.' });
    const outcome = String((req.body||{}).outcome || '').toLowerCase();
    if (!['approve','request_more','reject'].includes(outcome)) return res.status(400).json({ error:'Choose approve, request_more, or reject.' });
    const note = String((req.body||{}).note || '').trim();
    if (note.length < 3) return res.status(400).json({ error:'Add the reason for this recommendation.' });
    const level = ['basic','enhanced','full'].includes(String((req.body||{}).kycLevel || '').toLowerCase()) ? String((req.body||{}).kycLevel).toLowerCase() : String(user.kycLevel || 'basic');
    user.complianceRecommendation = { outcome, note, kycLevel:level, at:nowIso(), byPhone:req.user.phone, byRole:req.user.role, status:'awaiting_admin_decision' };
    if (['pending','needs_more_info'].includes(String(user.kycStatus || '').toLowerCase())) user.kycStatus = 'under_review';
    appendComplianceWorkHistory(work, req, 'kyc_recommendation', note, { outcome, kycLevel:level });
    user.updatedAt = nowIso();
    if (dbEnabled()) { try { await dbUpsertUser(user); } catch (_) {} }
    logAudit(req, 'compliance_kyc_recommendation', { targetPhone:user.phone, outcome, kycLevel:level });
    res.json({ ok:true, recommendation:user.complianceRecommendation, work, kycStatus:user.kycStatus });
  });

// ---- Step 8A exports (CSV) ----



function normalizeOutcome(raw){
  const v = String(raw || '').trim().toLowerCase();
  if (!v) return '';
  const map = {
    refund: 'refund',
    refunded: 'refund',
    approve_refund: 'refund',
    approved_refund: 'refund',
    admin_execute_refund: 'refund',
    recommend_refund: 'refund',
    reject: 'reject',
    rejected: 'reject',
    decline: 'reject',
    declined: 'reject',
    deny: 'reject',
    denied: 'reject',
    approve_reject: 'reject',
    approved_reject: 'reject',
    admin_execute_reject: 'reject',
    recommend_reject: 'reject',
    close: 'close',
    closed: 'close',
    close_case: 'close',
    resolved: 'close'
  };
  return map[v] || v;
}
function parseFromTo(req){
  const fromRaw = req.query.from ? String(req.query.from).trim() : '';
  const toRaw = req.query.to ? String(req.query.to).trim() : '';
  let fromD = null, toD = null;
  if (fromRaw){
    fromD = new Date(fromRaw.length===10 ? (fromRaw+'T00:00:00.000Z') : fromRaw);
    if (isNaN(fromD.getTime())) fromD = null;
  }
  if (toRaw){
    toD = new Date(toRaw.length===10 ? (toRaw+'T23:59:59.999Z') : toRaw);
    if (isNaN(toD.getTime())) toD = null;
  }
  return { fromD, toD };
}
function inRange(ts, fromD, toD){
  const ms = Date.parse(ts || "");
  if (!Number.isFinite(ms)) return false;
  if (fromD && ms < fromD.getTime()) return false;
  if (toD && ms > toD.getTime()) return false;
  return true;
}
function toMs(val){
  const ms = Date.parse(val || '');
  return Number.isFinite(ms) ? ms : 0;
}
function uniqueBy(rows, keyFn){
  const out = [];
  const seen = new Set();
  for (const row of (rows || [])){
    const key = String(keyFn(row) || '').trim();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push(row);
  }
  return out;
}
function csvEscape(v){
  return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
}
function normalizeCaseRow(x){
  const d = (x && x.data) ? x.data : (x || {});
  const docs = Array.isArray(d.docs) ? d.docs : (Array.isArray(d.evidenceDocs) ? d.evidenceDocs : []);
  return {
    caseId: d.caseId || d.case_id || x.case_id || '',
    txId: d.txId || d.tx_id || x.tx_id || '',
    status: d.status || '',
    priority: d.priority || '',
    assignedTo: d.assignedTo || d.assigned_to || '',
    assignedAt: d.assignedAt || d.assigned_at || '',
    slaHours: d.slaHours ?? d.sla_hours ?? '',
    slaDeadlineAt: d.slaDeadlineAt || d.sla_deadline_at || '',
    slaRemainingMs: d.slaRemainingMs ?? d.sla_remaining_ms ?? '',
    slaOverdue: d.slaOverdue ?? d.sla_overdue ?? '',
    buyerPhone: d.buyerPhone || d.buyer_phone || '',
    sellerPhone: d.sellerPhone || d.seller_phone || '',
    amount: d.amount ?? 0,
    currency: d.currency || '',
    reasonCode: d.reasonCode || d.reason_code || '',
    docsCount: d.docsCount ?? d.docs_count ?? docs.length ?? 0,
    executedOutcome: normalizeOutcome(d.executedOutcome || d.executed_outcome || ''),
    closedAt: d.closedAt || d.closed_at || '',
    createdAt: d.createdAt || d.created_at || x.created_at || x.updated_at || '',
    updatedAt: d.updatedAt || d.updated_at || x.updated_at || d.createdAt || d.created_at || ''
  };
}
function normalizeActionRow(a){
  const d = (a && a.data) ? a.data : (a || {});
  return {
    id: a.id || d.id || '',
    timestamp: d.timestamp || d.ts || d.createdAt || d.updatedAt || a.ts || a.timestamp || a.created_at || a.updated_at || '',
    caseId: d.caseId || d.case_id || a.case_id || a.caseId || '',
    txId: d.txId || d.tx_id || a.tx_id || a.txId || '',
    actionType: d.actionType || d.action_type || a.action_type || a.actionType || '',
    policyCode: d.policyCode || d.policy_code || a.policy_code || a.policyCode || '',
    nextStatus: d.nextStatus || d.next_status || a.next_status || a.nextStatus || '',
    actorPhone: d.actorPhone || d.actor_phone || d.byPhone || d.by_phone || a.actor_phone || a.by_phone || '',
    actorRole: d.actorRole || d.actor_role || d.byRole || d.by_role || a.actor_role || a.by_role || '',
    note: d.note || d.summary || ''
  };
}
function normalizeIncidentRow(x){
  const d = (x && x.data) ? x.data : (x || {});
  return {
    id: d.id || x.id || '',
    ts: d.ts || d.timestamp || d.createdAt || x.ts || x.timestamp || '',
    category: d.category || '',
    severity: d.severity || '',
    title: d.title || d.eventType || d.type || '',
    summary: d.summary || d.note || d.message || '',
    linkedCaseId: d.caseId || d.case_id || '',
    linkedTxId: d.txId || d.tx_id || ''
  };
}

app.get('/api/admin/export/issues.csv', requireAuth, requireIssuesDesk, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).send('Admin only');

  const { fromD, toD } = parseFromTo(req);
  const statusQ = String(req.query.status || '').trim().toLowerCase();
  const assignedQ = String(req.query.assignedTo || '').trim();
  const priorityQ = String(req.query.priority || '').trim().toLowerCase();
  const outcomeQ = normalizeOutcome(req.query.outcome);

  let rows = [];
  try{
    const merged = [];
    if (_pgPool){
      const r = await _pgPool.query(`
        SELECT case_id, tx_id, updated_at, data
        FROM tutopay_issue_cases
        ORDER BY updated_at DESC
        LIMIT 5000
      `);
      merged.push(...(r.rows || []).map(normalizeCaseRow));
    }
    merged.push(...issueCaseList().map(normalizeCaseRow));

    rows = uniqueBy(merged, r => r.caseId || `${r.txId}|${r.updatedAt}`)
      .filter(r => {
        if (!inRange(r.updatedAt || r.createdAt, fromD, toD)) return false;
        if (statusQ && String(r.status||'').toLowerCase() !== statusQ) return false;
        if (assignedQ && String(r.assignedTo||'') !== assignedQ) return false;
        if (priorityQ && String(r.priority||'').toLowerCase() !== priorityQ) return false;
        if (outcomeQ && normalizeOutcome(r.executedOutcome||'') !== outcomeQ) return false;
        return true;
      })
      .sort((a,b)=> toMs(b.updatedAt||b.createdAt)-toMs(a.updatedAt||a.createdAt));
  }catch(e){
    console.error('[export issues] failed', e);
    return res.status(500).json({ error: 'Export issues failed' });
  }

  const header = ['caseId','txId','status','priority','assignedTo','assignedAt','slaHours','slaDeadlineAt','slaRemainingMs','slaOverdue','createdAt','updatedAt','buyerPhone','sellerPhone','amount','currency','reasonCode','docsCount','executedOutcome','closedAt'].join(',');
  const csv = [header].concat(rows.map(r => [
    r.caseId, r.txId, r.status, r.priority, r.assignedTo||'', r.assignedAt||'',
    r.slaHours||'', r.slaDeadlineAt||'', (r.slaRemainingMs ?? ''), (r.slaOverdue ?? ''),
    r.createdAt||'', r.updatedAt||'',
    r.buyerPhone||'', r.sellerPhone||'', r.amount||0, r.currency||'',
    (r.reasonCode||'').replace(/,/g,' '), r.docsCount||0,
    r.executedOutcome||'', r.closedAt||''
  ].map(csvEscape).join(','))).join('\n');

  res.setHeader('Content-Type','text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="tutopay-issues.csv"');
  res.end(csv);
});


app.get('/api/admin/export/issues-actions.csv', requireAuth, requireIssuesDesk, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).send('Admin only');

  const { fromD, toD } = parseFromTo(req);
  const caseIdQ = String(req.query.caseId || '').trim();
  const actorQ = String(req.query.actorPhone || req.query.assignedTo || '').trim();

  let rows = [];
  try{
    const merged = [];
    if (_pgPool){
      const r = await _pgPool.query(`
        SELECT id, ts, case_id, tx_id, action_type, policy_code, data
        FROM tutopay_issue_actions
        ORDER BY ts DESC
        LIMIT 20000
      `);
      merged.push(...(r.rows || []).map(normalizeActionRow));
    }
    merged.push(...((issueActions||[]).slice()).map(normalizeActionRow));

    rows = uniqueBy(merged, a => a.id || `${a.caseId}|${a.txId}|${a.timestamp}|${a.actionType}|${a.note}`)
      .filter(a => {
        const ts = a.timestamp || a.createdAt;
        if (!inRange(ts, fromD, toD)) return false;
        if (caseIdQ && String(a.caseId||'') !== caseIdQ) return false;
        if (actorQ && String(a.actorPhone||'') !== actorQ) return false;
        return true;
      })
      .sort((a,b)=> toMs(b.timestamp)-toMs(a.timestamp));
  }catch(e){
    console.error('[export actions] failed', e);
    return res.status(500).json({ error: 'Export actions failed' });
  }

  const header = ['id','caseId','txId','timestamp','actionType','policyCode','nextStatus','actorPhone','actorRole','note'].join(',');
  const csv = [header].concat(rows.map(a => [
    a.id||'', a.caseId||'', a.txId||'', a.timestamp||'',
    a.actionType||'', a.policyCode||'', a.nextStatus||'',
    a.actorPhone||'', a.actorRole||'', (a.note||'').replace(/\s+/g,' ').trim()
  ].map(csvEscape).join(','))).join('\n');

  res.setHeader('Content-Type','text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="tutopay-issues-actions.csv"');
  res.end(csv);
});


app.get('/api/admin/export/incidents.csv', requireAuth, requireIssuesDesk, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).send('Admin only');

  const { fromD, toD } = parseFromTo(req);
  const severityQ = String(req.query.severity || '').trim().toLowerCase();
  const categoryQ = String(req.query.category || '').trim().toLowerCase();
  const incidentsArr = globalThis.__tpComplianceIncidents || [];
  const complianceIncidents = globalThis.__tpComplianceIncidents || [];

  let rows = [];
  try{
    const merged = [];
    if (_pgPool){
      const r = await _pgPool.query(`
        SELECT id, ts, data
        FROM tutopay_incidents
        ORDER BY ts DESC
        LIMIT 20000
      `);
      merged.push(...(r.rows || []).map(normalizeIncidentRow));
    }
    merged.push(...(incidentsArr.slice()).map(normalizeIncidentRow));
    merged.push(...(complianceIncidents.slice()).map(normalizeIncidentRow));

    rows = uniqueBy(merged, x => x.id || `${x.ts}|${x.category}|${x.title}|${x.linkedTxId}`)
      .filter(x => {
        if (!inRange(x.ts, fromD, toD)) return false;
        if (severityQ && String(x.severity||'').toLowerCase() !== severityQ) return false;
        if (categoryQ && String(x.category||'').toLowerCase() !== categoryQ) return false;
        return true;
      })
      .sort((a,b)=> toMs(b.ts)-toMs(a.ts));
  }catch(e){
    console.error('[export incidents] failed', e);
    return res.status(500).json({ error: 'Export incidents failed' });
  }

  const header = ['id','ts','category','severity','title','summary','linkedCaseId','linkedTxId'].join(',');
  const csv = [header].concat(rows.map(x => [
    x.id||'', x.ts||'', x.category||'', x.severity||'',
    (x.title||'').replace(/,/g,' '),
    (x.summary||'').replace(/\s+/g,' ').replace(/,/g,' ').trim(),
    x.linkedCaseId||'', x.linkedTxId||''
  ].map(csvEscape).join(','))).join('\n');

  res.setHeader('Content-Type','text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="tutopay-incidents.csv"');
  res.end(csv);
});

app.get('/api/admin/export/issues-approvals.csv', requireAuth, requireIssuesDesk, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).send('Admin only');

  const { fromD, toD } = parseFromTo(req);
  const outcomeQ = normalizeOutcome(req.query.outcome);
  const byPhoneQ = String(req.query.byPhone || req.query.assignedTo || '').trim();

  let rows = [];
  try{
    const merged = [];
    if (_pgPool){
      const r = await _pgPool.query(`
        SELECT ts, case_id, tx_id, action_type, policy_code, data
        FROM tutopay_issue_actions
        ORDER BY ts DESC
        LIMIT 20000
      `);
      merged.push(...(r.rows || []).map(a => {
        const n = normalizeActionRow(a);
        return {
          timestamp: n.timestamp,
          caseId: n.caseId,
          txId: n.txId,
          outcome: normalizeOutcome(n.actionType),
          policyCode: n.policyCode,
          adminPhone: n.actorPhone,
          note: n.note,
          rawActionType: n.actionType
        };
      }));
    }
    merged.push(...((issueActions||[]).slice()).map(a => {
      const n = normalizeActionRow(a);
      return {
        timestamp: n.timestamp,
        caseId: n.caseId,
        txId: n.txId,
        outcome: normalizeOutcome(n.actionType),
        policyCode: n.policyCode,
        adminPhone: n.actorPhone,
        note: n.note,
        rawActionType: n.actionType
      };
    }));

    rows = uniqueBy(merged, r => `${r.caseId}|${r.txId}|${r.timestamp}|${r.rawActionType}|${r.note}`)
      .filter(r => {
        if (!String(r.rawActionType||'').startsWith('admin_execute_')) return false;
        if (!inRange(r.timestamp, fromD, toD)) return false;
        if (outcomeQ && normalizeOutcome(r.outcome||'') !== outcomeQ) return false;
        if (byPhoneQ && String(r.adminPhone||'') !== byPhoneQ) return false;
        return true;
      })
      .sort((a,b)=> toMs(b.timestamp)-toMs(a.timestamp));
  }catch(e){
    console.error('[export approvals] failed', e);
    return res.status(500).json({ error: 'Export approvals failed' });
  }

  const header = ['timestamp','caseId','txId','outcome','policyCode','adminPhone','note'].join(',');
  const csv = [header].concat(rows.map(a => [
    a.timestamp||'', a.caseId||'', a.txId||'', a.outcome||'',
    a.policyCode||'', a.adminPhone||'', (a.note||'').replace(/\s+/g,' ').replace(/,/g,' ').trim()
  ].map(csvEscape).join(','))).join('\n');

  res.setHeader('Content-Type','text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="tutopay-issues-approvals.csv"');
  res.end(csv);
});



  app.get('/api/admin/compliance/export', requireAuth, (req,res)=> {
    if (!isComplianceRole(req.user.role)) return res.status(403).json({ error:'Compliance only' });
    const pkg = {
      exportedAt: nowIso(),
      by: req.user.phone,
      overview: _complianceOverview(),
      incidents: complianceIncidents.slice(-500),
      docs: complianceDocs,
      notes: 'Partner Demo v1.3 PSP/BoZ readiness export package (JSON)'
    };
    res.json({ ok:true, package: pkg });
  });



  /* ===== TutoPay v1.6: PSP/BoZ Partner Pack backend ===== */
  function _partnerPackAllowed(role){
    const r = String(role || '').toLowerCase();
    return r === 'admin' || isComplianceRole(r) || r === 'compliance_agent' || r === 'compliance_officer';
  }
  function _partnerPackGate(req,res,next){
    if (!req.user || !_partnerPackAllowed(req.user.role)) return res.status(403).json({ error:'Admin/Compliance only' });
    next();
  }
  function _ppMoney(v){
    const n = Number(v || 0);
    return Number.isFinite(n) ? Math.round(n * 100) / 100 : 0;
  }
  function _txLifecycleStatus(t){
    const s = String((t && t.status) || '').toLowerCase();
    if (s === 'completed' || s === 'released' || s === 'seller_paid') return 'completed';
    if (s === 'disputed' || (t && t.disputeActive)) return 'disputed';
    if (s === 'pending_payment') return 'pending_payment';
    if (s === 'pending' || s === 'held' || s === 'in_escrow' || String((t&&t.paymentStatus)||'').toLowerCase() === 'paid') return 'held_or_in_progress';
    return s || 'created';
  }
  function _partnerPackPilotMetrics(){
    const txs = (transactions || []).map(t => ensureTxReconDefaults(t || {}));
    const total = txs.length;
    const completed = txs.filter(t => _txLifecycleStatus(t) === 'completed').length;
    const disputed = txs.filter(t => _txLifecycleStatus(t) === 'disputed').length;
    const paid = txs.filter(t => String(t.paymentStatus || '').toLowerCase() === 'paid' || t.paidAt).length;
    const unreconciledCollections = txs.filter(t => (String(t.paymentStatus || '').toLowerCase() === 'paid' || t.paidAt) && !t.collectionReconciled).length;
    const unreconciledPayouts = txs.filter(t => (_txLifecycleStatus(t) === 'completed' || (t.disbursement && String(t.disbursement.status||'').toLowerCase()==='successful')) && !t.payoutReconciled).length;
    const totalValue = _ppMoney(txs.reduce((s,t)=>s+Number(t.amount||0),0));
    const completedValue = _ppMoney(txs.filter(t=>_txLifecycleStatus(t)==='completed').reduce((s,t)=>s+Number(t.amount||0),0));
    const buyerPhones = new Set(txs.map(t=>String(t.buyerPhone||t.fromPhone||'').trim()).filter(Boolean));
    const sellerPhones = new Set(txs.map(t=>String(t.sellerPhone||t.toPhone||'').trim()).filter(Boolean));
    return {
      users: {
        total: users.length,
        buyers: users.filter(u=>String(u.role||'').toLowerCase()==='buyer').length,
        sellers: users.filter(u=>String(u.role||'').toLowerCase()==='seller').length,
        activeBuyers: buyerPhones.size,
        activeSellers: sellerPhones.size,
      },
      transactions: {
        total,
        paid,
        completed,
        disputed,
        completionRate: total ? Math.round((completed/total)*100) : 0,
        disputeRate: total ? Math.round((disputed/total)*100) : 0,
        totalValue,
        completedValue,
        unreconciledCollections,
        unreconciledPayouts,
      }
    };
  }
  function _partnerPackRiskControls(){
    return [
      'Non-custodial model: licensed PSP/mobile-money/bank partner handles collection, settlement, payout, refund and reversal movement.',
      'Role separation: admin, risk, accounts/finance and compliance roles operate separately.',
      'KYC/CDD workflow: user verification levels, manual review, restrictions and limits are supported.',
      'Issues Desk: disputes are linked to transaction records with evidence, policy actions, SLA handling and maker-checker outcomes.',
      'Ledger/reconciliation: collection and payout events can be reconciled against partner statements.',
      'Audit trail: staff account creation, KYC actions, restrictions, incidents, evidence access and financial workflow actions are logged.',
      'Privacy controls: consent records, data request register, evidence access log and privacy incident register are available.',
      'Callback security: partner callbacks can be protected using shared callback secrets and idempotency handling.',
    ];
  }
  function _partnerPackPriorityGaps(overview){
    const controls = Array.isArray(overview.controls) ? overview.controls : [];
    return controls.filter(c=>!c.ok).sort((a,b)=>(Number(b.weight||1)-Number(a.weight||1))).slice(0,8).map(c=>({ label:c.label, category:c.category, detail:c.detail, action:c.action, weight:c.weight }));
  }
  function _buildPartnerPack(req){
    const overview = _complianceOverview();
    const pilot = _partnerPackPilotMetrics();
    const gaps = _partnerPackPriorityGaps(overview);
    const docs = complianceDocs.map(d=>({ id:d.id, title:d.title, version:d.version, path:d.path, updatedAt:d.updatedAt }));
    const staff = _staffBreakdown();
    const kyc = _kycBreakdown();
    const incidents = (globalThis.__tpComplianceIncidents || []).slice(-200);
    const openIncidents = incidents.filter(i=>String(i.status||'open').toLowerCase()!=='closed').length;
    return {
      ok:true,
      packageVersion:'1.6-partner-pack',
      generatedAt: nowIso(),
      generatedBy: { phone: req.user.phone, role: req.user.role },
      product: {
        name:'TutoPay',
        legalWorkingName:'TutoPay Escrow Services / SafePay Zambia',
        stage: APP_STAGE,
        model:'Non-custodial marketplace transaction workflow over licensed PSP rails',
        oneLine:'TutoPay helps buyers and sellers trade more safely by recording evidence, confirmations, disputes, release/refund decisions and reconciliation while licensed partners move funds.'
      },
      regulatoryPositioning: {
        fundsCustody:'TutoPay does not custody customer funds.',
        partnerRole:'Licensed PSP/mobile-money/bank partners process collections, settlement, payouts, refunds and reversals.',
        tutopayRole:'TutoPay manages transaction workflow, verification, evidence capture, delivery/collection confirmation, dispute handling, audit records and reconciliation references.',
        recommendedLanguage:'TutoPay operates as a non-custodial transaction workflow and trust layer using licensed payment partners for money movement.'
      },
      deployment: {
        appStage: APP_STAGE,
        demoMode: DEMO_MODE,
        paymentsMode: PAYMENTS_MODE,
        publicApiBase: PUBLIC_API_BASE,
        dbReady,
        dbEnabled: dbEnabled(),
        strictDbMode: STRICT_DB_MODE,
        cloudStorageConfigured: !!(process.env.CLOUDINARY_URL || (process.env.CLOUDINARY_CLOUD_NAME && process.env.CLOUDINARY_API_KEY && process.env.CLOUDINARY_API_SECRET)),
        callbackSecretConfigured: !!(process.env.MTN_CALLBACK_SECRET || process.env.AIRTEL_CALLBACK_SECRET || process.env.CALLBACK_SHARED_SECRET),
      },
      readiness: {
        score: overview.readinessScore,
        band: overview.readinessBand,
        counts: overview.counts,
        staff,
        kyc,
        priorityGaps: gaps,
        controls: overview.controls,
      },
      pilotEvidence: pilot,
      governanceAndControls: _partnerPackRiskControls(),
      documents: docs,
      incidents: { recent: incidents, openCount: openIncidents },
      exports: [
        { label:'Full JSON partner pack', endpoint:'/api/admin/partner-pack/export' },
        { label:'Concept note text', endpoint:'/api/admin/partner-pack/concept-note.txt' },
        { label:'PSP introduction letter text', endpoint:'/api/admin/partner-pack/psp-letter.txt' },
        { label:'Readiness checklist CSV', endpoint:'/api/admin/partner-pack/checklist.csv' }
      ],
      nextSteps: [
        'Keep the pilot controlled and documented before any real-money scale-up.',
        'Get a written PSP/merchant partnership pathway before live public launch.',
        'Use Postgres/strict DB mode and private evidence storage before production money movement.',
        'Resolve or document open disputes, incidents and unreconciled money events before partner reviews.',
        'Prepare formal AML/CFT, data protection, consumer complaints and settlement procedures for legal/PSP review.'
      ],
      note:'Generated for PSP, investor and BoZ pre-engagement discussions. Review with legal/compliance advisers before external submission.'
    };
  }
  function _conceptNoteText(pkg){
    const gaps = (pkg.readiness.priorityGaps || []).map((g,i)=>`${i+1}. ${g.label}: ${g.action}`).join('\n') || 'No major priority gaps returned by the readiness console.';
    const docs = (pkg.documents || []).map(d=>`- ${d.title} (${d.version})`).join('\n');
    return `TUTOPAY CONCEPT NOTE\nGenerated: ${pkg.generatedAt}\n\n1. Product Summary\n${pkg.product.oneLine}\n\n2. Regulatory Positioning\n${pkg.regulatoryPositioning.recommendedLanguage}\nFunds custody: ${pkg.regulatoryPositioning.fundsCustody}\nPartner role: ${pkg.regulatoryPositioning.partnerRole}\nTutoPay role: ${pkg.regulatoryPositioning.tutopayRole}\n\n3. Current Readiness\nReadiness score: ${pkg.readiness.score}%\nReadiness band: ${pkg.readiness.band}\nDeployment stage: ${pkg.deployment.appStage}\nPayments mode: ${pkg.deployment.paymentsMode}\nDatabase ready: ${pkg.deployment.dbReady}\nCallback secret configured: ${pkg.deployment.callbackSecretConfigured}\n\n4. Pilot Evidence Snapshot\nRegistered users: ${pkg.pilotEvidence.users.total}\nBuyers: ${pkg.pilotEvidence.users.buyers}\nSellers: ${pkg.pilotEvidence.users.sellers}\nTransactions: ${pkg.pilotEvidence.transactions.total}\nCompleted transactions: ${pkg.pilotEvidence.transactions.completed}\nDisputed transactions: ${pkg.pilotEvidence.transactions.disputed}\nTotal value represented: ZMW ${pkg.pilotEvidence.transactions.totalValue}\n\n5. Key Controls\n${pkg.governanceAndControls.map(x=>'- '+x).join('\n')}\n\n6. Policy Pack\n${docs}\n\n7. Priority Gaps / Action Plan\n${gaps}\n\n8. Requested Engagement\nTutoPay seeks discussion with licensed PSP/payment partners on a controlled pilot model where the partner executes money movement while TutoPay manages the marketplace workflow, verification, evidence, disputes, records and reconciliation references.\n\nNote: This concept note is generated from the live TutoPay partner-pack console and should be reviewed before external submission.\n`;
  }
  function _pspLetterText(pkg){
    return `Dear PSP Partnership Team,\n\nRE: Request for Partnership Discussion - TutoPay Non-Custodial Marketplace Transaction Workflow\n\nI am writing to request a partnership discussion regarding TutoPay, a Zambian marketplace transaction workflow platform designed to help buyers and sellers trade more safely over licensed payment rails.\n\nTutoPay's intended model is non-custodial. Customer funds would be collected, settled, refunded, reversed and/or paid out by a licensed PSP/mobile-money/banking partner. TutoPay would manage the transaction workflow around those rails, including buyer/seller records, evidence capture, collection or delivery confirmation, dispute handling, audit trails, reconciliation references and compliance escalation.\n\nCurrent readiness snapshot:\n- Readiness score: ${pkg.readiness.score}% (${pkg.readiness.band})\n- Deployment stage: ${pkg.deployment.appStage}\n- Payments mode: ${pkg.deployment.paymentsMode}\n- Registered users: ${pkg.pilotEvidence.users.total}\n- Transactions recorded: ${pkg.pilotEvidence.transactions.total}\n- Total transaction value represented: ZMW ${pkg.pilotEvidence.transactions.totalValue}\n\nTutoPay has internal consoles for admin, risk, compliance, accounts/finance reconciliation, privacy/data protection and pilot metrics. The platform also maintains policy documents covering terms, privacy, KYC/CDD, AML/CFT controls, disputes, data retention, incident response and PSP settlement/reconciliation procedures.\n\nI would appreciate an opportunity to present the workflow and discuss how TutoPay could run a controlled pilot using your licensed payment rails, settlement rules, compliance expectations and technical integration requirements.\n\nYours faithfully,\n\nMaxwell Sambo\nFounder / Promoter, TutoPay\n`;
  }

  app.get('/api/admin/partner-pack/overview', requireAuth, _partnerPackGate, (req,res)=>{
    const pkg = _buildPartnerPack(req);
    logAudit(req, 'partner_pack_overview_viewed', { readinessScore: pkg.readiness.score, stage: pkg.deployment.appStage });
    res.json({ ok:true, generatedAt:pkg.generatedAt, product:pkg.product, deployment:pkg.deployment, readiness:pkg.readiness, pilotEvidence:pkg.pilotEvidence, documents:pkg.documents, exports:pkg.exports, nextSteps:pkg.nextSteps, note:pkg.note });
  });
  app.get('/api/admin/partner-pack/export', requireAuth, _partnerPackGate, (req,res)=>{
    const pkg = _buildPartnerPack(req);
    logAudit(req, 'partner_pack_exported', { readinessScore: pkg.readiness.score, format:'json' });
    res.json(pkg);
  });
  app.get('/api/admin/partner-pack/concept-note.txt', requireAuth, _partnerPackGate, (req,res)=>{
    const pkg = _buildPartnerPack(req);
    logAudit(req, 'partner_pack_concept_note_downloaded', { readinessScore: pkg.readiness.score });
    res.setHeader('Content-Type','text/plain; charset=utf-8');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-concept-note.txt"');
    res.end(_conceptNoteText(pkg));
  });
  app.get('/api/admin/partner-pack/psp-letter.txt', requireAuth, _partnerPackGate, (req,res)=>{
    const pkg = _buildPartnerPack(req);
    logAudit(req, 'partner_pack_psp_letter_downloaded', { readinessScore: pkg.readiness.score });
    res.setHeader('Content-Type','text/plain; charset=utf-8');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-psp-introduction-letter.txt"');
    res.end(_pspLetterText(pkg));
  });
  app.get('/api/admin/partner-pack/checklist.csv', requireAuth, _partnerPackGate, (req,res)=>{
    const pkg = _buildPartnerPack(req);
    const rows = [['category','control','status','detail','action','weight']];
    (pkg.readiness.controls || []).forEach(c => rows.push([c.category||'', c.label||'', c.ok?'READY':'GAP', c.detail||'', c.action||'', c.weight||1]));
    const csv = rows.map(r=>r.map(csvEscape).join(',')).join('\n');
    logAudit(req, 'partner_pack_checklist_downloaded', { readinessScore: pkg.readiness.score });
    res.setHeader('Content-Type','text/csv');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-readiness-checklist.csv"');
    res.end(csv);
  });

  // ---- Issues Desk foundation (Step 7A) ----
  const ISSUE_POLICIES = [
    { code:'RISK-01', label:'Request More Evidence', actionType:'request_more_evidence', nextStatus:'awaiting_customer', template:'Please upload clearer proof (photos, chats, receipts, delivery evidence) within the requested timeframe.' },
    { code:'RISK-02', label:'Freeze & Investigate', actionType:'freeze_transaction', nextStatus:'in_review', template:'Transaction held pending fraud/risk checks. Parties are notified while review is in progress.' },
    { code:'RISK-03', label:'Refund Recommended', actionType:'recommend_refund', nextStatus:'awaiting_admin_approval', template:'Evidence supports refund recommendation. Escalate for authorization and payout reversal handling.' },
    { code:'RISK-04', label:'Reject Complaint Recommended', actionType:'recommend_reject', nextStatus:'awaiting_admin_approval', template:'Evidence does not support complaint claim. Prepare a structured rejection response.' },
    { code:'RISK-05', label:'Escalate to Supervisor', actionType:'escalate_supervisor', nextStatus:'escalated', template:'Case escalated due to severity, repeat pattern, or policy trigger.' },
    { code:'RISK-06', label:'Close Case', actionType:'close_case', nextStatus:'resolved', template:'Issue is resolved and case can be closed with final notes recorded.' }
    ,{ code:'ADM-01', label:'ADMIN: Authorize Refund for Finance', actionType:'admin_execute_refund', nextStatus:'awaiting_finance_execution', template:'Admin authorization: create a controlled Finance instruction. The case closes only after partner execution is confirmed.' }
    ,{ code:'ADM-02', label:'ADMIN: Approve Reject (Close)', actionType:'admin_execute_reject', nextStatus:'resolved', template:'Admin approval: reject complaint outcome (money-moving decision) + close case.' }
    ];
  const issueCaseStore = globalThis.__tpIssueCaseStore || (globalThis.__tpIssueCaseStore = new Map()); // caseId -> state/meta

  // ==========================
  // Step 8.4: SLA timers + auto escalation (BoZ ops maturity)
  // ==========================
  function pickSlaHoursFromPriority(priority){
    const p = String(priority||'').toLowerCase().trim();
    if (p === 'critical') return 12;
    if (p === 'high') return 24;
    if (p === 'medium') return 48;
    if (p === 'low') return 72;
    return 24;
  }
  function computeSlaMeta(deadlineIso){
    const now = Date.now();
    const dl = Date.parse(deadlineIso || '') || 0;
    const remainingMs = dl - now;
    return {
      slaRemainingMs: remainingMs,
      slaOverdue: remainingMs < 0,
      slaRemainingHuman: remainingMs < 0
        ? `overdue ${Math.ceil(Math.abs(remainingMs)/60000)}m`
        : `${Math.floor(remainingMs/3600000)}h ${Math.floor((remainingMs%3600000)/60000)}m`
    };
  }
  async function logSystemIssueAction(caseId, txId, actionType, note, extra){
    const entry = {
      id: uuid(),
      timestamp: nowIso(),
      caseId,
      txId,
      actionType,
      policyCode: 'SYS-SLA',
      nextStatus: (extra && extra.nextStatus) ? extra.nextStatus : undefined,
      note: note || '',
      actorPhone: 'SYSTEM',
      actorRole: 'system'
    };
    try { issueActions.push(entry); } catch(e){}
    try { await dbInsertIssueAction(entry); } catch(e){}
    return entry;
  }
  async function runSlaEscalationSweep(){
    try{
      const now = Date.now();
      for (const [caseId, st] of issueCaseStore.entries()){
        if (!st) continue;
        const status = String(st.status||'').toLowerCase();
        if (status === 'resolved' || status === 'closed') continue;

        if (!st.slaHours) st.slaHours = pickSlaHoursFromPriority(st.priority);
        if (!st.slaDeadlineAt){
          const createdMs = Date.parse(st.createdAt||'') || now;
          st.slaDeadlineAt = new Date(createdMs + (Number(st.slaHours)||24)*3600000).toISOString();
        }

        const deadline = Date.parse(st.slaDeadlineAt) || 0;
        if (!deadline) continue;

        const overdueMs = Math.max(0, now - deadline);
        const prevLevel = Number(st.slaEscalationLevel || 0);
        let nextLevel = prevLevel;
        let nextPriority = st.priority;

        if (overdueMs > 0 && prevLevel < 1){
          nextLevel = 1;
          nextPriority = 'high';
        }
        if (overdueMs > 24*3600000 && prevLevel < 2){
          nextLevel = 2;
          nextPriority = 'critical';
        }

        st.slaEscalationLevel = nextLevel;
        const meta = computeSlaMeta(st.slaDeadlineAt);
        st.slaRemainingMs = meta.slaRemainingMs;
        st.slaOverdue = meta.slaOverdue;

        if (nextLevel !== prevLevel){
          st.priority = nextPriority;
          st.escalatedAt = nowIso();
          st.tags = Array.isArray(st.tags) ? st.tags : [];
          if (!st.tags.includes('sla_escalated')) st.tags.push('sla_escalated');
          const txId = st.txId || (caseId.startsWith('CASE-') ? caseId.slice(5) : null);

          await logSystemIssueAction(caseId, txId, 'auto_escalate_overdue',
            `Auto escalated to ${nextPriority} (level ${nextLevel}) due to SLA overdue.`,
            { nextStatus: st.status }
          );
        }

        try { await dbUpsertIssueCase(st); } catch(e){}
      }
    }catch(e){}
  }

  // Run every 5 minutes (lightweight)
  setInterval(runSlaEscalationSweep, 5*60*1000);
  setTimeout(runSlaEscalationSweep, 15*1000);


  const issueActions = globalThis.__tpIssueActions || (globalThis.__tpIssueActions = []); // append-only action log

  function issuesTxs(){ return (typeof transactions !== 'undefined' && Array.isArray(transactions)) ? transactions : (globalThis.transactions||[]); }

  function isIssuesDeskRole(role) {
    return isIssuesDeskRoleGlobal(role);
  }
  
  function isAccountingRole(role) {
    const r = String(role || '').toLowerCase();
    return r === 'admin' || r === 'accounts_agent' || r === 'accounts' || r === 'finance_agent';
  }
  function requireAccounting(req,res,next){
    if (!req.user || !isAccountingRole(req.user.role)) return res.status(403).json({ error:'Accounting only' });
    return next();
  }

function requireIssuesDesk(req,res,next){
    if (!req.user || !isIssuesDeskRole(req.user.role)) return res.status(403).json({ error:'Issues Desk only' });
    return next();
  }

  function safeDate(x){
    if (!x) return null;
    const t = Date.parse(x);
    return Number.isFinite(t) ? new Date(t).toISOString() : null;
  }
  function humanDisputeStatus(tx){
    const raw = (tx && tx.dispute && tx.dispute.status) || (tx && tx.status) || 'new';
    return String(raw).toLowerCase();
  }
  function calcPriority(tx){
    let score = 0;
    const amt = Number(tx && tx.amount || 0);
    if (amt >= 5000) score += 3; else if (amt >= 1000) score += 2; else score += 1;
    if ((tx && tx.disputeDocs && tx.disputeDocs.length) === 0) score += 1;
    if (String(tx?.dispute?.reasonCode||'').toLowerCase().includes('fraud')) score += 2;
    if (score >= 6) return 'critical';
    if (score >= 4) return 'high';
    if (score >= 3) return 'medium';
    return 'low';
  }
  function ensureIssueCaseForTx(tx){
    if (!tx || !tx.id || !tx.dispute) return null;
    const caseId = `CASE-${tx.id}`;
    let st = issueCaseStore.get(caseId);
    if (!st) {
      const openedAt = safeDate(tx.dispute.openedAt) || safeDate(tx.dispute.createdAt) || safeDate(tx.updatedAt) || safeDate(tx.createdAt) || nowIso();
      const createdTs = Date.parse(openedAt) || Date.now();
      st = {
        caseId,
        txId: tx.id,
        createdAt: openedAt,
        updatedAt: openedAt,
        status: 'new',
        priority: calcPriority(tx),
        assignedTo: null,
        assignedAt: null,
        assignedRole: null,
        complaintCategory: String(tx?.dispute?.type || tx?.dispute?.reasonCode || 'general').toLowerCase(),
        severity: calcPriority(tx),
        slaHours: pickSlaHoursFromPriority(calcPriority(tx)),
        slaDeadlineAt: new Date(createdTs + 24*60*60*1000).toISOString(),
        partnerActionRequired: false,
        partnerActionType: null,
        outcomeCode: null,
        appealStatus: 'none',
        tags: [],
        sourceType: 'dispute',
        sourceRef: tx.id,
      };
      issueCaseStore.set(caseId, st);
    }
    const latestAction = [...issueActions].reverse().find(a => a.caseId === caseId);
    const disputeStatus = humanDisputeStatus(tx);
    return {
      caseId,
      txId: tx.id,
      complaintCategory: st.complaintCategory || String(tx?.dispute?.type || tx?.dispute?.reasonCode || 'general').toLowerCase(),
      severity: st.severity || st.priority || calcPriority(tx),
      sourceType: st.sourceType,
      sourceRef: st.sourceRef,
      status: latestAction?.nextStatus || st.status || 'new',
      priority: st.priority || calcPriority(tx),
      assignedTo: st.assignedTo || null,
      assignedAt: st.assignedAt || null,
      assignedRole: st.assignedRole || null,
      slaDeadlineAt: st.slaDeadlineAt || null,
      createdAt: st.createdAt,
      updatedAt: latestAction?.timestamp || st.updatedAt || st.createdAt,
      complaintOpenedAt: st.createdAt,
      disputeStatus,
      amount: Number(tx.amount || 0),
      currency: tx.currency || process.env.MOMO_CURRENCY || 'ZMW',
      buyerPhone: tx.fromPhone || null,
      sellerPhone: tx.toPhone || null,
      txStatus: tx.status || null,
      paymentStatus: tx.paymentStatus || null,
      reasonCode: tx.dispute.reasonCode || null,
      reasonText: tx.dispute.reasonText || null,
      docsCount: Array.isArray(tx.disputeDocs) ? tx.disputeDocs.length : 0,
      partnerActionRequired: !!st.partnerActionRequired,
      partnerActionType: st.partnerActionType || null,
      outcomeCode: st.outcomeCode || null,
      appealStatus: st.appealStatus || 'none',
      tags: Array.isArray(st.tags) ? st.tags : [],
      phaseDurations: buildIssuePhaseDurations(tx),
    };
  }

  function issueCaseList() {
    const out = [];
    for (const tx of issuesTxs()) {
      if (!tx || !(tx.disputeActive || tx.dispute)) continue;
      const c = ensureIssueCaseForTx(tx);
      if (c) out.push(c);
    }
    out.sort((a,b)=> (Date.parse(b.updatedAt||0)||0) - (Date.parse(a.updatedAt||0)||0));
    return out;
  }

  function getIssueCaseAndTx(caseId){
    const cid = String(caseId||'').trim();
    if (!cid) return { err:'Invalid caseId' };
    const txId = cid.startsWith('CASE-') ? cid.slice(5) : cid;
    const tx = issuesTxs().find(t => String(t.id) === String(txId));
    if (!tx || !tx.dispute) return { err:'Case not found' };
    const c = ensureIssueCaseForTx(tx);
    return { tx, c, state: issueCaseStore.get(c.caseId) };
  }

  function buildIssueTimeline(tx, caseId){
    const rows = [];
    const push = (ts, phase, source, detail, extra={}) => {
      const iso = safeDate(ts);
      if (!iso) return;
      rows.push({ id: uuid(), timestamp: iso, phase, source, detail, ...extra });
    };

    push(tx.createdAt, 'transaction_created', 'transaction', 'Escrow created');
    if (tx.paymentRequestedAt) push(tx.paymentRequestedAt, 'payment_initiated', 'transaction', 'Payment initiated');
    if (tx.paymentConfirmedAt || tx.paidAt) push(tx.paymentConfirmedAt || tx.paidAt, 'payment_confirmed', 'transaction', 'Payment confirmed');
    if (tx.sellerHeldAt || tx.heldAt) push(tx.sellerHeldAt || tx.heldAt, 'seller_hold', 'transaction', 'Seller placed hold / acknowledged');
    if (tx.inTransitAt) push(tx.inTransitAt, 'in_transit', 'transaction', 'Marked in transit');
    if (tx.deliveredAt) push(tx.deliveredAt, 'delivered', 'transaction', 'Marked delivered');
    if (tx.completedAt) push(tx.completedAt, 'completed', 'transaction', 'Buyer completed transaction');
    if (tx.dispute && (tx.dispute.openedAt || tx.dispute.createdAt)) {
      push(tx.dispute.openedAt || tx.dispute.createdAt, 'complaint_opened', 'dispute', `Complaint opened (${tx.dispute.reasonCode || 'general'})`);
    }
    if (Array.isArray(tx.disputeDocs)) {
      for (const d of tx.disputeDocs) {
        push(d.uploadedAt || d.createdAt, 'evidence_uploaded', 'evidence', d.name || d.filename || 'Evidence file', { by: d.uploadedByPhone || d.byPhone || d.by || null, fileType: d.mimetype || null, url: d.url || null });
      }
    }
    const review = tx.caseReview && typeof tx.caseReview === 'object' ? tx.caseReview : {};
    if (Array.isArray(review.requests)) {
      for (const request of review.requests) {
        const target = String(request.targetParty || 'participant').replace(/_/g, ' ');
        push(request.requestedAt, 'evidence_requested', 'case_review', `More evidence requested from ${target}: ${request.instruction || 'No instruction recorded.'}`, {
          actorPhone:request.requestedByPhone || null,
          actorRole:request.requestedByRole || null,
          requestId:request.id || null,
          requestStatus:request.status || 'open',
        });
        if (request.response) {
          push(request.response.at, 'participant_response', 'case_review', `${target} replied: ${request.response.note || 'Evidence supplied without a note.'}`, {
            actorPhone:request.response.byPhone || null,
            actorRole:request.response.byRole || target,
            requestId:request.id || null,
            evidenceCount:Array.isArray(request.evidenceIds) ? request.evidenceIds.length : 0,
          });
        }
      }
    }
    if (Array.isArray(review.actions)) {
      for (const action of review.actions) {
        push(action.at, action.action || 'staff_action', 'case_review', action.note || String(action.action || 'Case action').replace(/_/g, ' '), {
          actorPhone:action.byPhone || null,
          actorRole:action.byRole || null,
          assignedTo:action.assignedTo || null,
          previousOwner:action.previousOwner || null,
        });
      }
    }
    if (tx.refundExecution) {
      push(tx.refundExecution.startedAt || tx.refundExecution.requestedAt, 'refund_execution_started', 'finance', 'Finance submitted the authorised refund for partner execution.', { reference:tx.refundExecution.referenceId || null });
      push(tx.refundExecution.completedAt || tx.refundExecution.confirmedAt, 'refund_execution_completed', 'finance', 'Partner refund execution completed.', { reference:tx.refundExecution.referenceId || null });
    }
    for (const a of issueActions) {
      if (a.caseId !== caseId) continue;
      push(a.timestamp, a.actionType || 'case_action', 'issues_desk', a.note || a.policyLabel || a.policyCode || 'Case action', { actorPhone: a.actorPhone, actorRole: a.actorRole, policyCode: a.policyCode, nextStatus: a.nextStatus });
    }
    // Also include ledger/audit events tied to tx for richer timeline
    for (const l of ledgerEntries) {
      if (String(l.txId||'') !== String(tx.id)) continue;
      push(l.timestamp, `ledger:${l.eventType||'event'}`, 'ledger', `${l.eventType || 'Ledger'} (${l.amount || 0} ${l.currency||''})`, { actorPhone:l.actorPhone, actorRole:l.actorRole, reference:l.reference || null });
    }
    for (const a of auditLog) {
      const d = a.details || {};
      const linked = String(d.txId||d.id||'') === String(tx.id) || String(d.transactionId||'') === String(tx.id);
      if (!linked) continue;
      push(a.timestamp, `audit:${a.eventType||'event'}`, 'audit', a.eventType || 'Audit event', { actorPhone:a.userPhone, actorRole:a.userRole });
    }

    rows.sort((x,y)=> (Date.parse(x.timestamp)||0) - (Date.parse(y.timestamp)||0));
    // Add relative durations
    let prev = null;
    for (const r of rows) {
      if (prev) r.minutesSincePrev = Math.max(0, Math.round((Date.parse(r.timestamp)-Date.parse(prev.timestamp))/60000));
      prev = r;
    }
    return rows;
  }

  function buildIssuePhaseDurations(tx){
    const created = Date.parse(tx.createdAt || '') || null;
    const complaint = Date.parse(tx?.dispute?.openedAt || tx?.dispute?.createdAt || '') || null;
    const paid = Date.parse(tx.paymentConfirmedAt || tx.paidAt || '') || null;
    const held = Date.parse(tx.sellerHeldAt || tx.heldAt || '') || null;
    return {
      createdToPaidMin: created && paid ? Math.round((paid-created)/60000) : null,
      paidToHoldMin: paid && held ? Math.round((held-paid)/60000) : null,
      createdToComplaintMin: created && complaint ? Math.round((complaint-created)/60000) : null,
      paidToComplaintMin: paid && complaint ? Math.round((complaint-paid)/60000) : null,
    };
  }

  // Optional: internal endpoint to create risk agents (admin only)
  app.post('/api/admin/risk-agents', requireAuth, (req,res)=>{
    if (req.user.role !== 'admin') return res.status(403).json({ error:'Admin only' });
    const phone = String((req.body||{}).phone || '').trim();
    const pin = String((req.body||{}).pin || '').trim();
    if (!/^\d{4,8}$/.test(pin)) return res.status(400).json({ error:'PIN must be 4-8 digits' });
    if (!/^\d{9,15}$/.test(phone.replace(/\D/g,''))) return res.status(400).json({ error:'Valid phone required' });
    const normalizedPhone = phone.replace(/\D/g,'');
    let user = users.find(u => String(u.phone) === normalizedPhone);
    if (user) return res.status(400).json({ error:'User already exists with this phone' });
    user = {
      id: uuid(), phone: normalizedPhone, role:'risk_agent', pinHash: hashPin(pin),
      createdAt: nowIso(), createdBy: req.user.phone,
      kycLevel:'staff', kycStatus:'verified'
    };
    users.push(user);
    logAudit(req, 'risk_agent_create', { phone: normalizedPhone, role: 'risk_agent' });
    res.json({ ok:true, user: { id:user.id, phone:user.phone, role:user.role } });
  });

  app.get('/api/issues/policies', requireAuth, requireIssuesDesk, (req,res)=>{
    res.json({ ok:true, policies: ISSUE_POLICIES });
  });

  app.get('/api/issues/cases', requireAuth, requireIssuesDesk, (req,res)=>{
    const status = String(req.query.status || '').trim().toLowerCase();
    const priority = String(req.query.priority || '').trim().toLowerCase();
    const q = String(req.query.q || '').trim().toLowerCase();
    let rows = issueCaseList();
    if (status) rows = rows.filter(r => String(r.status||'').toLowerCase() === status);
    if (priority) rows = rows.filter(r => String(r.priority||'').toLowerCase() === priority);
    if (q) rows = rows.filter(r => [r.caseId, r.txId, r.buyerPhone, r.sellerPhone, r.reasonCode, r.reasonText].some(v => String(v||'').toLowerCase().includes(q)));
    const summary = {
      total: rows.length,
      byStatus: rows.reduce((a,r)=>{ const k=r.status||'unknown'; a[k]=(a[k]||0)+1; return a; }, {}),
      byPriority: rows.reduce((a,r)=>{ const k=r.priority||'unknown'; a[k]=(a[k]||0)+1; return a; }, {}),
      overdue: rows.filter(r => r.slaDeadlineAt && Date.parse(r.slaDeadlineAt) < Date.now() && !['resolved','closed'].includes(String(r.status||''))).length,
    };
    res.json({ ok:true, summary, cases: rows.slice(0, 500) });
  });

  app.get('/api/issues/cases/:caseId', requireAuth, requireIssuesDesk, (req,res)=>{
    const got = getIssueCaseAndTx(req.params.caseId);
    if (got.err) return res.status(404).json({ error: got.err });
    const { tx, c } = got;
    const actions = issueActions.filter(a => a.caseId === c.caseId).slice(-200).reverse();
    const evidence = Array.isArray(tx.disputeDocs) ? tx.disputeDocs.map((d, idx) => {
      const docId = d.id || `${c.caseId}-doc-${idx+1}`;
      const urlPath = d.urlPath || (d.url && String(d.url).startsWith('/uploads/') ? d.url : null) || null;
      const directUrl = d.url
        ? (String(d.url).startsWith('http') ? String(d.url) : `${PUBLIC_API_BASE}${String(d.url)}`)
        : (urlPath ? `${PUBLIC_API_BASE}${urlPath}` : null);

      // Future-proof: authenticated streaming endpoint (UI can use fetch + Authorization if desired)
      const apiUrl = `${PUBLIC_API_BASE}/api/issues/cases/${encodeURIComponent(String(c.caseId))}/evidence/${encodeURIComponent(String(docId))}`;

      return {
        id: docId,
        name: d.name || d.originalname || d.filename || `evidence-${idx+1}`,
        // Keep 'url' as direct URL so clicking "Open file" works in a new tab (no auth headers)
        url: directUrl,
        directUrl,
        apiUrl,
        uploadedAt: d.uploadedAt || d.createdAt || null,
        uploadedBy: d.uploadedByPhone || d.uploadedBy || d.byPhone || d.by || null,
        mimeType: d.mimetype || d.mimeType || null,
        size: d.size || null,
      };
    }) : [];
    res.json({ ok:true, case: c, transaction: tx, evidence, actions, policies: ISSUE_POLICIES });
  });

  app.get('/api/issues/cases/:caseId/timeline', requireAuth, requireIssuesDesk, (req,res)=>{
    const got = getIssueCaseAndTx(req.params.caseId);
    if (got.err) return res.status(404).json({ error: got.err });
    const rows = buildIssueTimeline(got.tx, got.c.caseId);
    res.json({ ok:true, caseId: got.c.caseId, txId: got.tx.id, timeline: rows });
  });

  app.post('/api/issues/cases/:caseId/assign', requireAuth, requireIssuesDesk, async (req,res)=>{
    const got = getIssueCaseAndTx(req.params.caseId);
    if (got.err) return res.status(404).json({ error: got.err });
    const st = issueCaseStore.get(got.c.caseId);
    const actorRole = String(req.user.role || '').toLowerCase();
    const requestedPhone = String((req.body||{}).toPhone || '').trim();
    const toPhone = actorRole === 'admin' && requestedPhone ? requestedPhone : String(req.user.phone || '').trim();
    if (!toPhone) return res.status(400).json({ error:'Assignment phone is required.' });
    if (st.assignedTo && String(st.assignedTo) !== toPhone && actorRole !== 'admin') {
      return res.status(409).json({ error:`This case is already assigned to ${st.assignedTo}.` });
    }
    if (String(st.assignedTo || '') === toPhone) return res.json({ ok:true, case:ensureIssueCaseForTx(got.tx), alreadyAssigned:true });
    st.assignedTo = toPhone;
    st.assignedAt = nowIso();
    st.assignedRole = toPhone === String(req.user.phone || '') ? actorRole : 'risk_agent';
    st.updatedAt = nowIso();
    got.tx.caseReview = got.tx.caseReview && typeof got.tx.caseReview === 'object' ? got.tx.caseReview : {};
    got.tx.caseReview.actions = Array.isArray(got.tx.caseReview.actions) ? got.tx.caseReview.actions : [];
    got.tx.caseReview.actions.push({ id:uuid(), action:'case_assigned', note:`Case assigned to ${toPhone}.`, at:st.assignedAt, byPhone:req.user.phone, byRole:actorRole, assignedTo:toPhone });
    got.tx.caseReview.updatedAt = st.assignedAt;
    try { await dbUpsertIssueCase(st); } catch(e){}
    try { if (dbEnabled()) await dbUpsertTransaction(got.tx); } catch(e){}
    logAudit(req, 'issues_case_assign', { caseId: got.c.caseId, txId: got.tx.id, assignedTo: toPhone });
    res.json({ ok:true, case: ensureIssueCaseForTx(got.tx) });
  });

  app.post('/api/issues/cases/:caseId/release-assignment', requireAuth, requireIssuesDesk, async (req,res)=>{
    const got = getIssueCaseAndTx(req.params.caseId);
    if (got.err) return res.status(404).json({ error:got.err });
    const st = issueCaseStore.get(got.c.caseId);
    const actorRole = String(req.user.role || '').toLowerCase();
    const note = String((req.body||{}).note || '').trim();
    if (!st || !st.assignedTo) return res.status(409).json({ error:'This case is already unassigned.' });
    if (actorRole !== 'admin' && String(st.assignedTo) !== String(req.user.phone || '')) {
      return res.status(403).json({ error:'Only the assigned Risk Agent or Admin can release this case.' });
    }
    if (note.length < 3) return res.status(400).json({ error:'Add a short reason for releasing the case.' });
    const previousOwner = String(st.assignedTo);
    const releasedAt = nowIso();
    st.assignedTo = null;
    st.assignedAt = null;
    st.assignedRole = null;
    st.updatedAt = releasedAt;
    got.tx.caseReview = got.tx.caseReview && typeof got.tx.caseReview === 'object' ? got.tx.caseReview : {};
    got.tx.caseReview.actions = Array.isArray(got.tx.caseReview.actions) ? got.tx.caseReview.actions : [];
    got.tx.caseReview.actions.push({ id:uuid(), action:'case_released', note, at:releasedAt, byPhone:req.user.phone, byRole:actorRole, previousOwner });
    got.tx.caseReview.updatedAt = releasedAt;
    try { await dbUpsertIssueCase(st); } catch(e){}
    try { if (dbEnabled()) await dbUpsertTransaction(got.tx); } catch(e){}
    logAudit(req, 'issues_case_assignment_released', { caseId:got.c.caseId, txId:got.tx.id, previousOwner, note });
    res.json({ ok:true, case:ensureIssueCaseForTx(got.tx) });
  });

  
  function applyAdminIssueOutcome(req, tx, outcome, note) {
    const now = nowIso();
    tx.dispute = tx.dispute || {};
    tx.dispute.adminDecision = {
      outcome,
      note: note || '',
      decidedAt: now,
      byPhone: req.user.phone,
    };
    // Freeze lifted once decision executed
    tx.riskHold = false;
    tx.riskHoldAt = tx.riskHoldAt || null;

    if (outcome === 'refund') {
      tx.dispute.status = 'refund_authorized';
      tx.dispute.decisionAt = now;
      tx.dispute.resolvedAt = null;
      tx.disputeActive = false;
      tx.status = 'refund_authorized';
      tx.refundReconciled = false;
      const financeAction = authorizeRefundFinancialAction(req, tx, {
        note: note || '',
        source: 'issues_desk_admin_decision',
        sourceKey: `issues-refund:${String(tx.id)}:${String((tx.dispute.adminDecision && tx.dispute.adminDecision.decidedAt) || now)}`,
      });
      tx.financeActionId = financeAction.actionId;
      markPartnerProcessing(tx, {
        outcome: 'refund',
        partnerActionRequired: true,
        refundStatus: 'authorized_pending_finance_validation',
        lastOutcomeAt: now,
      });
      recordLedger(req, tx, 'refund_authorized', { notes: 'Admin authorized refund; Finance validation and partner execution are still required', meta:{ financeActionId:financeAction.actionId } });
    } else if (outcome === 'reject') {
      tx.dispute.status = 'admin_rejected_complaint';
      tx.dispute.resolvedAt = now;
      tx.disputeActive = false;
      // Keep tx.status unchanged; complaint closed
      markPartnerProcessing(tx, {
        outcome: 'reject',
        partnerActionRequired: false,
        lastOutcomeAt: now,
      });
      recordLedger(req, tx, 'dispute_rejected', { notes: 'Admin rejected complaint via Issues Desk' });
    }
  }

app.post('/api/issues/cases/:caseId/actions', requireAuth, requireIssuesDesk, async (req,res)=>{
    const got = getIssueCaseAndTx(req.params.caseId);
    if (got.err) return res.status(404).json({ error: got.err });
    const body = req.body || {};
    const actionType = String(body.actionType || '').trim();
    const policyCode = String(body.policyCode || '').trim().toUpperCase();
    const note = String(body.note || '').trim();
    const policy = ISSUE_POLICIES.find(p => p.code === policyCode);
    if (!actionType) return res.status(400).json({ error:'actionType is required' });
    if (!policy) return res.status(400).json({ error:'Valid policyCode is required' });
    // Separation of duties: only admin can execute money-moving outcomes
    if (String(actionType).startsWith('admin_execute_') && String(req.user.role) !== 'admin') {
      return res.status(403).json({ error:'Only admin can execute approvals.' });
    }

    const allowed = new Set(ISSUE_POLICIES.map(p=>p.actionType));
    if (!allowed.has(actionType)) return res.status(400).json({ error:'Unsupported actionType' });
    const st = issueCaseStore.get(got.c.caseId);
    if (String(actionType).startsWith('admin_execute_') && st && st.recommendation && String(st.recommendation.byPhone || '') === String(req.user.phone || '')) {
      return res.status(403).json({ error:'Maker-checker control: the same staff member cannot both recommend and execute the final outcome.' });
    }
    const nextStatus = String(body.nextStatus || policy.nextStatus || st.status || 'in_review').trim().toLowerCase();
    const entry = {
      id: uuid(),
      caseId: got.c.caseId,
      txId: got.tx.id,
      actionType,
      policyCode,
      policyLabel: policy.label,
      note: note || policy.template,
      actorPhone: req.user.phone,
      actorRole: req.user.role,
      timestamp: nowIso(),
      nextStatus,
    };
    issueActions.push(entry);
    if (issueActions.length > 10000) issueActions.splice(0, issueActions.length - 10000);

    // Apply state transition before persisting
    st.status = nextStatus;
    st.updatedAt = entry.timestamp;
    st.lastActionType = actionType;
    st.lastActionAt = entry.timestamp;
    st.lastActionBy = req.user.phone;

    // Store recommendation/approval metadata for governance
    if (actionType === 'recommend_refund') {
      st.pendingAdminApproval = true;
      st.partnerActionRequired = true;
      st.partnerActionType = 'refund';
      st.outcomeCode = 'refund_recommended';
      st.recommendation = { outcome:'refund', policyCode, note: entry.note, at: entry.timestamp, byPhone: req.user.phone, byRole: req.user.role };
    } else if (actionType === 'recommend_reject') {
      st.pendingAdminApproval = true;
      st.partnerActionRequired = false;
      st.partnerActionType = null;
      st.outcomeCode = 'reject_recommended';
      st.recommendation = { outcome:'reject', policyCode, note: entry.note, at: entry.timestamp, byPhone: req.user.phone, byRole: req.user.role };
    }
    if (String(actionType).startsWith('admin_execute_')) {
      st.pendingAdminApproval = false;
      st.approval = { actionType, policyCode, note: entry.note, at: entry.timestamp, byPhone: req.user.phone, byRole: req.user.role };
      st.outcomeCode = actionType === 'admin_execute_refund' ? 'refund_authorized' : 'complaint_rejected';
      st.partnerActionRequired = actionType === 'admin_execute_refund';
      st.partnerActionType = actionType === 'admin_execute_refund' ? 'refund' : null;
    }

    try { await dbInsertIssueAction(entry); } catch(e){}
    try { await dbUpsertIssueCase(st); } catch(e){}

    if (String(actionType).startsWith('admin_execute_')) {
      const outcome = actionType === 'admin_execute_refund' ? 'refund' : (actionType === 'admin_execute_reject' ? 'reject' : null);
      if (outcome) {
        applyAdminIssueOutcome(req, got.tx, outcome, entry.note);
        if (outcome === 'refund') {
          st.authorizedOutcome = outcome;
          st.authorizedAt = entry.timestamp;
          st.executedOutcome = null;
          st.executedAt = null;
          st.closedAt = null;
          st.status = 'awaiting_finance_execution';
        } else {
          st.executedOutcome = outcome;
          st.executedAt = entry.timestamp;
          st.closedAt = entry.timestamp;
          st.status = 'resolved';
        }
      }
    }

        if (actionType === 'freeze_transaction') {
      got.tx.riskHold = true;
      got.tx.riskHoldAt = entry.timestamp;
    }
    if (actionType === 'close_case') {
      st.closedAt = entry.timestamp;
      if (got.tx.dispute && !got.tx.dispute.resolvedAt) got.tx.dispute.resolvedAt = entry.timestamp;
    }
    if (dbEnabled()) { dbUpsertTransaction(got.tx).catch(()=>{}); }

    logAudit(req, 'issues_case_action', { caseId: got.c.caseId, txId: got.tx.id, actionType, policyCode, nextStatus });
    res.json({ ok:true, action: entry, case: ensureIssueCaseForTx(got.tx) });
  });

  // --- Evidence streaming endpoint (optional, safer than public /uploads) ---
  // NOTE: Frontend currently uses directUrl in evidence.url, but this endpoint allows future auth-based viewing.
  app.get('/api/issues/cases/:caseId/evidence/:docId', requireAuth, requireIssuesDesk, (req,res)=>{
    const got = getIssueCaseAndTx(req.params.caseId);
    if (got.err) return res.status(404).json({ error: got.err });
    const tx = got.tx;
    const docId = String(req.params.docId || '').trim();
    const docs = Array.isArray(tx.disputeDocs) ? tx.disputeDocs : [];
    const doc = docs.find((d, idx) => String(d.id || `${got.c.caseId}-doc-${idx+1}`) === docId) || null;
    if (!doc) return res.status(404).json({ error: 'Evidence file not found' });

    try {
      if (globalThis.__tpLogEvidenceAccess) {
        globalThis.__tpLogEvidenceAccess(req, {
          evidenceType: 'dispute',
          source: 'issues_case_evidence',
          txId: tx.id,
          caseId: got.c.caseId,
          docId,
          docName: doc.name || doc.originalname || doc.filename || null,
          mimetype: doc.mimetype || null,
        });
      }
    } catch (_) {}

    if (doc.url && String(doc.url).startsWith('http')) {
      return res.redirect(String(doc.url));
    }

    const filename = String(doc.filename || '').trim();
    if (!filename) return res.status(404).json({ error: 'Evidence filename missing' });

    const fp = path.join(uploadDir, filename);
    if (!fs.existsSync(fp)) return res.status(404).json({ error: 'Evidence file missing on server' });

    res.setHeader('Content-Type', doc.mimetype || 'application/octet-stream');
    // Inline view for images/pdf; download for others
    const disp = (String(doc.mimetype||'').startsWith('image/') || String(doc.mimetype||'').includes('pdf')) ? 'inline' : 'attachment';
    res.setHeader('Content-Disposition', `${disp}; filename="${(doc.originalname||doc.name||filename).replace(/"/g,'')}"`);
    return res.sendFile(fp);
  });

  // --- Admin approval helpers (so the UI can show explicit Approve/Reject buttons) ---
  function requireAdmin(req,res,next){
    if (!req.user || String(req.user.role) !== 'admin') return res.status(403).json({ error:'Admin only' });
    return next();
  }

  // List pending admin approvals
  app.get('/api/issues/approvals', requireAuth, requireAdmin, (req,res)=>{
    const rows = issueCaseList().filter(r => !!r.pendingAdminApproval || String(r.status||'') === 'awaiting_admin_approval');
    res.json({ ok:true, total: rows.length, cases: rows.slice(0, 500) });
  });

  // Approve the RA recommendation and execute outcome (refund/reject)
  app.post('/api/issues/cases/:caseId/admin/approve', requireAuth, requireAdmin, async (req,res)=>{
    const got = getIssueCaseAndTx(req.params.caseId);
    if (got.err) return res.status(404).json({ error: got.err });
    const st = issueCaseStore.get(got.c.caseId) || got.c;
    const note = String((req.body||{}).note || '').trim();

    const rec = st && st.recommendation ? st.recommendation : null;
    if (!rec || !rec.outcome) return res.status(400).json({ error:'No recommendation found to approve' });

    const outcome = String(rec.outcome).toLowerCase();
    if (String(rec.byPhone || '') === String(req.user.phone || '')) {
      return res.status(403).json({ error:'Maker-checker control: the recommending officer cannot approve the same case.' });
    }
    const actionType = outcome === 'refund' ? 'admin_execute_refund' : (outcome === 'reject' ? 'admin_execute_reject' : '');
    const policyCode = outcome === 'refund' ? 'ADM-01' : (outcome === 'reject' ? 'ADM-02' : '');
    if (!actionType) return res.status(400).json({ error:'Unsupported recommendation outcome' });

    // Reuse the same internal action recorder logic by simulating an action entry
    const entry = {
      id: uuid(),
      timestamp: nowIso(),
      caseId: got.c.caseId,
      txId: got.tx.id,
      actionType,
      policyCode,
      nextStatus: outcome === 'refund' ? 'awaiting_finance_execution' : 'resolved',
      note: note || `Admin approved RA recommendation: ${outcome}`,
      byPhone: req.user.phone,
      byRole: req.user.role,
    };
    issueActions.push(entry);

    st.pendingAdminApproval = false;
    st.approval = { actionType, policyCode, note: entry.note, at: entry.timestamp, byPhone: req.user.phone, byRole: req.user.role };
    st.partnerActionRequired = outcome === 'refund';
    st.partnerActionType = outcome === 'refund' ? 'refund' : null;
    st.outcomeCode = outcome === 'refund' ? 'refund_authorized' : 'complaint_rejected';
    if (outcome === 'refund') {
      st.authorizedOutcome = outcome;
      st.authorizedAt = entry.timestamp;
      st.executedOutcome = null;
      st.executedAt = null;
      st.closedAt = null;
      st.status = 'awaiting_finance_execution';
    } else {
      st.executedOutcome = outcome;
      st.executedAt = entry.timestamp;
      st.closedAt = entry.timestamp;
      st.status = 'resolved';
    }
    st.updatedAt = entry.timestamp;

    applyAdminIssueOutcome(req, got.tx, outcome, entry.note);

    try { await dbInsertIssueAction(entry); } catch(e){}
    try { await dbUpsertIssueCase(st); } catch(e){}
    if (dbEnabled()) { dbUpsertTransaction(got.tx).catch(()=>{}); }

    logAudit(req, 'issues_admin_approved', { caseId: got.c.caseId, txId: got.tx.id, outcome });
    return res.json({ ok:true, action: entry, case: ensureIssueCaseForTx(got.tx) });
  });

  // Reject the RA recommendation (send back to RA review)
  app.post('/api/issues/cases/:caseId/admin/reject', requireAuth, requireAdmin, async (req,res)=>{
    const got = getIssueCaseAndTx(req.params.caseId);
    if (got.err) return res.status(404).json({ error: got.err });
    const st = issueCaseStore.get(got.c.caseId) || got.c;
    const note = String((req.body||{}).note || '').trim();

    const entry = {
      id: uuid(),
      timestamp: nowIso(),
      caseId: got.c.caseId,
      txId: got.tx.id,
      actionType: 'admin_reject_recommendation',
      policyCode: 'ADM-00',
      nextStatus: 'in_review',
      note: note || 'Admin rejected recommendation; return to RA for further review.',
      byPhone: req.user.phone,
      byRole: req.user.role,
    };
    issueActions.push(entry);

    st.pendingAdminApproval = false;
    st.approvalRejected = { note: entry.note, at: entry.timestamp, byPhone: req.user.phone, byRole: req.user.role };
    st.outcomeCode = 'recommendation_rejected';
    st.status = 'in_review';
    st.updatedAt = entry.timestamp;

    try { await dbInsertIssueAction(entry); } catch(e){}
    try { await dbUpsertIssueCase(st); } catch(e){}

    logAudit(req, 'issues_admin_rejected', { caseId: got.c.caseId, txId: got.tx.id });
    return res.json({ ok:true, action: entry, case: ensureIssueCaseForTx(got.tx) });
  });


})();

/* ===== TutoPay Service Engine v2: streams, schedules, lifecycle and reliability ===== */
(function TP_SERVICE_ENGINE_V2(){
  if (globalThis.__tpServiceEngineV2Loaded) return;
  globalThis.__tpServiceEngineV2Loaded = true;

  const availability = new Map();
  const bookings = [];
  const streams = [];
  const reviews = [];
  let loaded = false;
  let loadingPromise = null;
  let loadedFromDb = false;
  let dbReady = false;

  const MAX_ACTIVE_PER_STREAM = 3;
  const ENQUIRY_RESPONSE_MS = 24 * 60 * 60 * 1000;
  const AGREEMENT_SLOT_RESERVATION_MS = 10 * 60 * 1000;
  const PAYMENT_WINDOW_MS = 30 * 60 * 1000;
  const PAYMENT_START_GRACE_MS = 5 * 60 * 1000;
  // A service may legitimately run a little beyond its estimate, but it must not
  // remain in a live 'in progress' countdown forever. After the estimate, allow
  // a bounded grace period (20% of duration, min 15 min, max 60 min), then move
  // the booking into an explicit completion-overdue state that requires action.
  const SERVICE_COMPLETION_GRACE_MIN_MS = 15 * 60 * 1000;
  const SERVICE_COMPLETION_GRACE_MAX_MS = 60 * 60 * 1000;
  // Scheduled-start validity is shared by both parties. Once the agreed start
  // time is reached, buyer readiness + provider start must both happen inside
  // this bounded window. The old agreed time is invalid after the deadline.
  const SERVICE_START_GRACE_MIN_MS = 15 * 60 * 1000;
  const SERVICE_START_GRACE_MAX_MS = 60 * 60 * 1000;
  const SERVICE_PROVIDER_MIN_RESPONSE_MS = 5 * 60 * 1000;
  const DELIVERY_REVIEW_MS = 24 * 60 * 60 * 1000;
  const DEFAULT_SCORE_POINTS = 20;
  const SERVICE_SCORE_MAX = 50;
  const PENDING = 'pending_provider';

  const clean = (v,n=240) => String(v == null ? '' : v).trim().slice(0,n);
  const lower = v => clean(v).toLowerCase();
  const clamp = (v,min,max) => Math.max(min,Math.min(max,Number(v)||0));
  const iso = ms => new Date(ms).toISOString();

  // Service schedules are business-local to Zambia (UTC+02:00) unless the
  // incoming timestamp already carries an explicit timezone/offset. This keeps
  // Railway/UTC and the user's browser from interpreting the same agreed clock
  // time differently.
  const SERVICE_TIME_OFFSET = /^[+-](?:0\d|1\d|2[0-3]):[0-5]\d$/.test(String(process.env.TUTOPAY_SERVICE_TIME_OFFSET || '+02:00').trim())
    ? String(process.env.TUTOPAY_SERVICE_TIME_OFFSET || '+02:00').trim()
    : '+02:00';
  const SERVICE_NAIVE_DT_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;
  const SERVICE_HAS_ZONE_RE = /(?:Z|[+-]\d{2}:?\d{2})$/i;
  function serviceDateMs(value){
    const raw = clean(value,80);
    if(!raw) return NaN;
    let candidate = raw.replace(' ','T');
    if(SERVICE_NAIVE_DT_RE.test(raw) && !SERVICE_HAS_ZONE_RE.test(raw)) candidate += SERVICE_TIME_OFFSET;
    const ms = Date.parse(candidate);
    return Number.isFinite(ms) ? ms : NaN;
  }
  function normalizeServiceDate(value){
    const ms = serviceDateMs(value);
    return Number.isFinite(ms) ? iso(ms) : '';
  }

  // A service stream represents one real staff member/resource. Staff mobile
  // numbers are private identity keys used only to stop the same person being
  // duplicated into multiple independently-bookable streams.
  function normalizeStaffPhone(raw){
    let digits = String(raw || '').replace(/\D/g,'');
    if(digits.startsWith('260') && digits.length === 12) digits = '0' + digits.slice(3);
    else if(digits.length === 9) digits = '0' + digits;
    if(!/^0\d{9}$/.test(digits)) return '';
    return digits;
  }
  function staffIdentityKey(raw){
    const phone = normalizeStaffPhone(raw);
    return phone ? `phone:${phone}` : '';
  }
  function maskStaffPhone(raw){
    const p = normalizeStaffPhone(raw);
    return p ? `${p.slice(0,3)}****${p.slice(-3)}` : '';
  }
  function streamIdentityComplete(s){
    return !!(s && (s.isDefault || staffIdentityKey(s.staffPhone)));
  }
  function duplicateStaffStream(providerPhone,staffPhone,ignoreId){
    const key = staffIdentityKey(staffPhone);
    if(!key) return null;
    return streams.find(s => String(s.providerPhone) === String(providerPhone) &&
      String(s.id) !== String(ignoreId || '') &&
      (s.staffIdentityKey === key || staffIdentityKey(s.staffPhone) === key)) || null;
  }
  const itemByCode = code => (items || []).find(x => String(x.code || x.id) === String(code || ''));
  const isService = item => item && lower(item.listingType) === 'service';
  const userByPhone = phone => typeof findUserByPhone === 'function' ? findUserByPhone(String(phone||'')) : null;
  const profileFor = phone => {
    const user = userByPhone(phone);
    return user&&tp76CanUse(user,'service_provider')?tp76Profile(user,'service_provider'):normalizePublicProfile(user && user.profile ? user.profile : {}, phone);
  };
  const providerKind = phone => profileFor(phone).serviceProviderKind === 'company' ? 'company' : 'individual';
  const multiStreamEnabled = phone => !!profileFor(phone).serviceMultiStreamEnabled;
  const serviceMinutes = item => {
    const direct = Number(item && item.estimatedDurationMinutes);
    if (Number.isFinite(direct) && direct >= 15) return Math.max(15, Math.min(43200, Math.round(direct)));
    const hours = Number(item && item.estimatedDurationHours);
    if (Number.isFinite(hours) && hours > 0) return Math.max(15, Math.min(43200, Math.round(hours * 60)));
    const text = String(item && item.estimatedDuration || '').toLowerCase();
    const parsed = Number(text.match(/\d+(?:\.\d+)?/)?.[0]);
    if (Number.isFinite(parsed) && parsed > 0) {
      if (/min/.test(text)) return Math.max(15, Math.min(43200, Math.round(parsed)));
      if (/day/.test(text)) return Math.max(15, Math.min(43200, Math.round(parsed * 1440)));
      return Math.max(15, Math.min(43200, Math.round(parsed * 60)));
    }
    return 60;
  };
  const serviceHours = item => serviceMinutes(item) / 60;
  const modeForMinutes = minutes => minutes <= 300 ? 'instant' : (minutes <= 1440 ? 'time_bound' : 'scheduled');
  const availabilityMode = item => modeForMinutes(serviceMinutes(item));
  function normalizeLocationPin(raw, source){
    if(!raw || typeof raw !== 'object'||raw.lat==null||raw.lng==null||String(raw.lat).trim()===''||String(raw.lng).trim()==='') return null;
    const lat=Number(raw.lat),lng=Number(raw.lng),accuracy=raw.accuracy==null?null:Number(raw.accuracy);
    if(!Number.isFinite(lat)||!Number.isFinite(lng)||lat < -90||lat > 90||lng < -180||lng > 180)return null;
    return {lat,lng,accuracy:Number.isFinite(accuracy)?Math.max(0,Math.round(accuracy)):null,capturedAt:clean(raw.capturedAt,80)||nowIso(),source:clean(source||raw.source,40)||'gps'};
  }
  const hasLocationPin = raw => !!normalizeLocationPin(raw);
  const providerLocationPin = item => normalizeLocationPin(item&&item.serviceLocationPin,'provider_gps');
  function serviceFulfilmentCapabilities(item){
    if(!isService(item)) return [];
    const delivery=lower(item.deliveryMode), operating=lower(item.operatingMode), out=[];
    const mobile=['mobile','stationary_mobile'].includes(operating);
    const stationary=['stationary','stationary_mobile'].includes(operating);
    if(delivery==='remote') out.push('remote');
    if(delivery==='on_site' && mobile) out.push('provider_to_client');
    if(delivery==='provider_location' && stationary && hasLocationPin(item.serviceLocationPin)) out.push('client_to_provider');
    if(delivery==='hybrid'){
      if(mobile) out.push('provider_to_client');
      if(stationary && hasLocationPin(item.serviceLocationPin)) out.push('client_to_provider');
    }
    return [...new Set(out)];
  }
  const fulfilmentLocationFor=(item,b,method)=> method==='provider_to_client' ? String(b&&b.location||'') : method==='client_to_provider' ? String(item&&item.serviceArea||'') : method==='remote' ? 'Remote / online' : '';
  const fulfilmentPinFor=(item,b,method)=> method==='provider_to_client' ? normalizeLocationPin(b&&b.clientLocationPin,'client_gps') : method==='client_to_provider' ? providerLocationPin(item) : null;
  globalThis.__tpServiceFulfilmentCapabilitiesForItem = item => serviceFulfilmentCapabilities(item);
  const providerOwns = (req,item) => item && tpRequestPhoneMatches(item.sellerPhone, req.user.phone) && (req.user.role === 'seller' || req.user.accountRole === 'service_provider');
  const bookingHistory = b => Array.isArray(b.history) ? b.history : (b.history=[]);
  const streamHistory = s => Array.isArray(s.history) ? s.history : (s.history=[]);

  async function ensureDb(){
    if (!dbEnabled() || !_pgPool) return false;
    if (dbReady) return true;
    await _pgPool.query(`CREATE TABLE IF NOT EXISTS tutopay_service_booking_records (
      id TEXT PRIMARY KEY, kind TEXT NOT NULL, item_code TEXT, provider_phone TEXT, buyer_phone TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), data JSONB NOT NULL
    ); CREATE INDEX IF NOT EXISTS tp_service_booking_kind_idx ON tutopay_service_booking_records(kind);
    CREATE INDEX IF NOT EXISTS tp_service_booking_item_idx ON tutopay_service_booking_records(item_code);
    CREATE INDEX IF NOT EXISTS tp_service_booking_provider_idx ON tutopay_service_booking_records(provider_phone);`);
    dbReady = true;
    return true;
  }
  async function persist(kind,obj){
    if (!dbEnabled() || !_pgPool || !obj) return;
    await ensureDb();
    await _pgPool.query(`INSERT INTO tutopay_service_booking_records
      (id,kind,item_code,provider_phone,buyer_phone,data,updated_at)
      VALUES($1,$2,$3,$4,$5,$6::jsonb,NOW())
      ON CONFLICT(id) DO UPDATE SET kind=EXCLUDED.kind,item_code=EXCLUDED.item_code,
      provider_phone=EXCLUDED.provider_phone,buyer_phone=EXCLUDED.buyer_phone,
      data=EXCLUDED.data,updated_at=NOW()`,
      [String(obj.id),kind,obj.itemCode||null,obj.providerPhone||null,obj.buyerPhone||null,JSON.stringify(obj)]);
  }
  async function load(){
    // The engine is registered before Railway PostgreSQL initialization. A
    // pre-DB memory-mode call must NOT permanently skip persisted bookings.
    if (loaded && (!dbEnabled() || loadedFromDb)) return;
    if (loadingPromise) return loadingPromise;
    loadingPromise=(async()=>{
    if (!dbEnabled() || !_pgPool) { loaded=true; return; }
    await ensureDb();
    const out = await _pgPool.query('SELECT kind,data FROM tutopay_service_booking_records ORDER BY updated_at ASC');
    for (const row of out.rows || []) {
      const obj = row.data || {};
      if (row.kind === 'availability' && obj.itemCode) availability.set(String(obj.itemCode),obj);
      if (row.kind === 'booking' && obj.id && !bookings.some(b=>String(b.id)===String(obj.id))) bookings.push(obj);
      if (row.kind === 'stream' && obj.id && !streams.some(b=>String(b.id)===String(obj.id))) streams.push(obj);
      if (row.kind === 'review' && obj.id && !reviews.some(b=>String(b.id)===String(obj.id))) reviews.push(obj);
    }
    // Backfill a review record for any genuine reliability suspension that
    // existed before the review-governance module was introduced.
    for(const stream of streams){if(stream&&stream.suspended)ensureServiceProviderReview(stream,null,'migration_existing_suspension');}
    loadedFromDb = true;
    loaded = true;
    })();
    try{await loadingPromise;}finally{loadingPromise=null;}
  }

  function defaultStreamId(phone){ return `stream:self:${String(phone||'').replace(/[^0-9A-Za-z_-]/g,'')}`; }
  function ensureDefaultStream(phone){
    const p = String(phone||'');
    let s = streams.find(x => String(x.id) === defaultStreamId(p));
    if (s) {
      const defaultPhone = normalizeStaffPhone(p) || clean(p,30);
      if(!s.staffPhone){s.staffPhone=defaultPhone;s.staffIdentityKey=staffIdentityKey(defaultPhone)||`account:${p}`;persist('stream',s).catch(()=>{});}
      return s;
    }
    const prof = profileFor(p);
    const defaultPhone = normalizeStaffPhone(p) || clean(p,30);
    s = {
      id:defaultStreamId(p), streamNumber:'ST-01', providerPhone:p, name:prof.displayName || prof.businessName || 'Primary provider',
      roleLabel: providerKind(p)==='company' ? 'Primary service stream' : 'Service provider',
      avatarUrl: prof.selfieUrl || prof.selfieDataUrl || prof.logoUrl || prof.logoDataUrl || '',
      staffPhone:defaultPhone, staffIdentityKey:staffIdentityKey(defaultPhone)||`account:${p}`,
      active:true, suspended:false, concurrentCapacity:1, scorePoints:DEFAULT_SCORE_POINTS,
      completedBookings:0, defaultCount:0, recentOutcomes:[], createdAt:nowIso(), updatedAt:nowIso(),
      isDefault:true, history:[{at:nowIso(),actor:'system',action:'default_stream_created'}]
    };
    streams.push(s); persist('stream',s).catch(()=>{}); return s;
  }
  function providerStreams(phone,{includeInactive=false}={}){
    const p=String(phone||''); ensureDefaultStream(p);
    return streams.filter(s=>String(s.providerPhone)===p && (includeInactive || ((s.isDefault||multiStreamEnabled(p)) && s.active!==false && !s.suspended)));
  }
  function tp74Number(s){if(!s)return null;if(s.streamNumber)return s.streamNumber;const own=streams.filter(x=>tpRequestPhoneMatches(x.providerPhone,s.providerPhone)).sort((a,b)=>Number(!!b.isDefault)-Number(!!a.isDefault)||String(a.createdAt||'').localeCompare(String(b.createdAt||''))||String(a.id).localeCompare(String(b.id)));return 'ST-'+String(own.findIndex(x=>String(x.id)===String(s.id))+1).padStart(2,'0');}
  function tp74Label(s){return s?tp74Number(s)+' · '+s.name:'';}
  function tp74QueueLimit(phone){return multiStreamEnabled(phone)?Math.max(3,providerStreams(phone).length*3):3;}
  function streamById(id){ return streams.find(s=>String(s.id)===String(id||'')); }
  function eligibleStreams(item,{includeInactive=false}={}){
    if(!isService(item)) return [];
    const all=providerStreams(item.sellerPhone,{includeInactive});
    const ids=Array.isArray(item.serviceStreamIds)?item.serviceStreamIds.map(String):[];
    if(!ids.length) return all;
    const chosen=all.filter(s=>ids.includes(String(s.id)));
    return chosen; // An explicitly assigned listing must not silently borrow a different stream.
  }
  function streamScore(s){
    const points=clamp(s && s.scorePoints != null?s.scorePoints:DEFAULT_SCORE_POINTS,0,SERVICE_SCORE_MAX);
    return {points:Number(points.toFixed(2)),stars:Number((points/10).toFixed(1)),provisional:Number(s&&s.completedBookings||0)<5};
  }
  function providerReliability(phone){
    const ss=providerStreams(phone,{includeInactive:true}).filter(s=>s.active!==false || Number(s.completedBookings||0)>0);
    if(!ss.length) return {points:DEFAULT_SCORE_POINTS,stars:2,provisional:true,completedBookings:0,streamCount:0};
    let weight=0,total=0,completed=0;
    for(const s of ss){ const w=Math.max(1,Number(s.completedBookings||0)); total+=streamScore(s).points*w; weight+=w; completed+=Number(s.completedBookings||0); }
    const points=weight?total/weight:DEFAULT_SCORE_POINTS;
    return {points:Number(points.toFixed(2)),stars:Number((points/10).toFixed(1)),provisional:completed<5,completedBookings:completed,streamCount:ss.filter(s=>s.active!==false&&!s.suspended).length};
  }
  function providerGateState(phone){
    const all=providerStreams(phone,{includeInactive:true}).filter(s=>s.isDefault||multiStreamEnabled(phone));
    const activeHealthy=all.filter(s=>s.active!==false&&!s.suspended&&streamScore(s).points>0&&streamIdentityComplete(s));
    if(activeHealthy.length)return {status:'ok',reason:'',healthyStreams:activeHealthy.length,totalStreams:all.length};
    const activeIdentityMissing=all.filter(s=>s.active!==false&&!s.suspended&&streamScore(s).points>0&&!streamIdentityComplete(s));
    if(activeIdentityMissing.length){
      return {status:'setup_required',reason:'Complete the private staff identity for at least one active service stream before accepting bookings.',healthyStreams:0,totalStreams:all.length};
    }
    const resumableHealthy=all.filter(s=>s.active===false&&!s.suspended&&streamScore(s).points>0&&streamIdentityComplete(s));
    if(resumableHealthy.length){
      return {status:'no_active_streams',reason:'No service staff stream is active right now. Resume an available stream before accepting bookings.',healthyStreams:0,totalStreams:all.length};
    }
    const formallySuspended=all.filter(s=>s.suspended||streamScore(s).points<=0);
    if(formallySuspended.length){
      const reason=formallySuspended.map(s=>s.suspensionReason).filter(Boolean)[0]||'Service-provider privileges are suspended pending review.';
      return {status:'suspended',reason,healthyStreams:0,totalStreams:all.length,suspendedStreamIds:formallySuspended.map(s=>s.id)};
    }
    return {status:'no_active_streams',reason:'No active service staff stream is currently available. Add or resume a staff stream.',healthyStreams:0,totalStreams:all.length};
  }
  function providerSuspended(phone){ return providerGateState(phone).status==='suspended'; }
  function reviewOpenStatus(r){return ['system_suspension','appeal_submitted','under_review'].includes(lower(r&&r.status));}
  function openReviewForStream(streamId){return reviews.find(r=>String(r.streamId||'')===String(streamId||'')&&reviewOpenStatus(r));}
  function ensureServiceProviderReview(stream,booking,trigger){
    if(!stream)return null;
    let r=openReviewForStream(stream.id);
    const score=streamScore(stream);
    if(!r){
      r={id:uuid(),providerPhone:stream.providerPhone,streamId:stream.id,streamName:stream.name||'Service stream',status:'system_suspension',trigger:trigger||'automatic_reliability_suspension',reason:stream.suspensionReason||'Reliability suspension threshold reached.',scorePoints:score.points,stars:score.stars,defaultCount:Number(stream.defaultCount||0),bookingId:booking&&booking.id||null,createdAt:nowIso(),updatedAt:nowIso(),history:[]};
      reviews.push(r);
    } else {
      r.reason=stream.suspensionReason||r.reason;r.scorePoints=score.points;r.stars=score.stars;r.defaultCount=Number(stream.defaultCount||0);r.bookingId=booking&&booking.id||r.bookingId;r.updatedAt=nowIso();
    }
    r.history=Array.isArray(r.history)?r.history:[];
    r.history.push({at:r.updatedAt,actor:'system',action:'suspension_recorded',reason:r.reason,bookingId:r.bookingId||null,scorePoints:r.scorePoints});
    persist('review',r).catch(()=>{});
    return r;
  }
  globalThis.__tpServiceProviderCanList = phone => {
    const gate=providerGateState(phone);
    return gate.status==='suspended' ? {ok:false,error:`Service-provider privileges are suspended: ${gate.reason} Request an account review before taking new bookings.`} : {ok:true};
  };
  globalThis.__tpServiceReliabilityForProvider = providerReliability;

  const queueTime = b => Number.isFinite(Date.parse(b&&b.createdAt)) ? Date.parse(b.createdAt) : Number.MAX_SAFE_INTEGER;
  const queueStableCompare=(a,b)=>Number(a.queueSequence||Number.MAX_SAFE_INTEGER)-Number(b.queueSequence||Number.MAX_SAFE_INTEGER)||queueTime(a)-queueTime(b)||String(a.id||'').localeCompare(String(b.id||''));
  function ensureProviderQueueSequences(phone){
    bookings.filter(b=>tpRequestPhoneMatches(b.providerPhone,phone)).sort((a,b)=>queueTime(a)-queueTime(b)||String(a.id||'').localeCompare(String(b.id||''))).forEach((b,i)=>{
      if(Number(b.queueSequence)!==i+1){b.queueSequence=i+1;persist('booking',b).catch(()=>{});}
    });
  }
  function nextProviderQueueSequence(phone){ensureProviderQueueSequences(phone);return bookings.filter(b=>tpRequestPhoneMatches(b.providerPhone,phone)).reduce((m,b)=>Math.max(m,Number(b.queueSequence||0)),0)+1;}
  function pendingQueue(phone){ensureProviderQueueSequences(phone);return bookings.filter(b=>tpRequestPhoneMatches(b.providerPhone,phone)&&lower(b.status)===PENDING).sort(queueStableCompare);}
  function queuePosition(b){const q=pendingQueue(b.providerPhone);const i=q.findIndex(x=>String(x.id)===String(b.id));return i>=0?i+1:null;}

  const slotBlockingStatuses=new Set(['agreement_ready','payment_pending','booked','awaiting_client_start','awaiting_provider_start','in_progress','completion_overdue','provider_delivered','awaiting_rating','ready_for_release']);
  const committedStatuses=new Set(['booked','awaiting_client_start','awaiting_provider_start','in_progress','completion_overdue','provider_delivered','awaiting_rating','ready_for_release']);
  function bookingStartMs(b){
    if(['in_progress','completion_overdue'].includes(lower(b.status)) && b.actualStartedAt) return Date.parse(b.actualStartedAt);
    return serviceDateMs(b.proposedStartAt||b.neededAt||'');
  }
  function bookingDurationMinutes(b){const direct=Number(b&&b.durationMinutes);if(Number.isFinite(direct)&&direct>=15)return Math.max(15,Math.min(43200,Math.round(direct)));const hours=Number(b&&b.durationHours);return Number.isFinite(hours)&&hours>0?Math.max(15,Math.min(43200,Math.round(hours*60))):60;}
  function bookingDurationMs(b){return bookingDurationMinutes(b)*60000;}
  function completionGraceMs(b){return Math.round(bookingDurationMs(b)*.30);}
  function requestedBookingDurationMinutes(b){
    const direct=Number(b&&b.requestedDurationMinutes);
    if(Number.isFinite(direct)&&direct>=15)return Math.max(15,Math.min(43200,Math.round(direct)));
    const rq=(requests||[]).find(x=>String(x.id||'')===String(b&&b.requestId||''));
    const fromRequest=Number(rq&&rq.serviceRequest&&rq.serviceRequest.requestedDurationMinutes||rq&&rq.itemSnapshot&&rq.itemSnapshot.estimatedDurationMinutes||rq&&rq.serviceRequest&&rq.serviceRequest.durationMinutes);
    if(Number.isFinite(fromRequest)&&fromRequest>=15)return Math.max(15,Math.min(43200,Math.round(fromRequest)));
    const item=itemByCode(b&&b.itemCode);
    return Math.max(15,Math.min(43200,Math.round(serviceMinutes(item)||bookingDurationMinutes(b)||60)));
  }
  function initialStartAdjustmentPolicy(b,startAt){
    const requestedMs=serviceDateMs(b&&b.neededAt||'');
    const proposedMs=serviceDateMs(startAt||b&&b.proposedStartAt||b&&b.neededAt||'');
    const baselineDurationMinutes=requestedBookingDurationMinutes(b);
    const maxAdjustmentMinutes=Math.max(1,Math.min(60,Math.floor(baselineDurationMinutes*.20)));
    const limitMs=maxAdjustmentMinutes*60000;
    const adjustmentMinutes=Number.isFinite(requestedMs)&&Number.isFinite(proposedMs)?Math.round((proposedMs-requestedMs)/60000):null;
    return {
      requestedStartAt:b&&b.neededAt||null,
      proposedStartAt:startAt||b&&b.proposedStartAt||null,
      baselineDurationMinutes,
      maxAdjustmentMinutes,
      adjustmentMinutes,
      minStartAt:Number.isFinite(requestedMs)?iso(requestedMs-limitMs):null,
      maxStartAt:Number.isFinite(requestedMs)?iso(requestedMs+limitMs):null,
      withinLimit:Number.isFinite(requestedMs)&&Number.isFinite(proposedMs)?Math.abs(proposedMs-requestedMs)<=limitMs+1000:false
    };
  }
  function bookingEndMs(b){
    const start=bookingStartMs(b); if(!Number.isFinite(start)) return NaN;
    const st=lower(b.status), turnaround=Math.max(0,Number(b.turnaroundMinutes||0))*60000;
    if(['provider_delivered','awaiting_rating','ready_for_release','completed'].includes(st) && b.providerDeliveredAt){
      return Date.parse(b.providerDeliveredAt) + turnaround;
    }
    if(['in_progress','completion_overdue'].includes(st) && b.actualStartedAt){
      const hard=Date.parse(b.overrun70?.hardAt||'');return (Number.isFinite(hard)?hard:Date.parse(b.actualStartedAt)+bookingDurationMs(b)+completionGraceMs(b))+turnaround;
    }
    return start + bookingDurationMs(b) + completionGraceMs(b) + turnaround;
  }
  function overlaps(aStart,aEnd,bStart,bEnd){return Number.isFinite(aStart)&&Number.isFinite(aEnd)&&Number.isFinite(bStart)&&Number.isFinite(bEnd)&&aStart<bEnd&&bStart<aEnd;}
  function activeSlotReservation(b){
    if((b.paymentVerificationRequired||b.servicePaymentReviewRequired)&&['agreement_ready','payment_pending'].includes(lower(b.status)))return true;
    if(lower(b.status)!=='agreement_ready') return true;
    return !!b.reservationExpiresAt && Date.parse(b.reservationExpiresAt)>Date.now();
  }
  function streamOverlapCount(streamId,startAt,durationMinutes,turnaroundMinutes,ignoreBookingId){
    const start=serviceDateMs(startAt||''); if(!Number.isFinite(start)) return 999;
    const mins=Math.max(15,Math.min(43200,Math.round(Number(durationMinutes||60))));
    const end=start+Math.round(mins*60000*1.30)+Math.max(0,Number(turnaroundMinutes||0))*60000;
    return bookings.filter(b=>String(b.streamId||'')===String(streamId||'')&&String(b.id)!==String(ignoreBookingId||'')&&slotBlockingStatuses.has(lower(b.status))&&activeSlotReservation(b)&&overlaps(start,end,bookingStartMs(b),bookingEndMs(b))).length;
  }
  function streamCanTake(s,startAt,durationMinutes,turnaroundMinutes,ignoreBookingId){
    if(!s||s.active===false||s.suspended||streamScore(s).points<=0)return {ok:false,reason:'Stream is paused or suspended.'};
    if(!streamIdentityComplete(s))return {ok:false,reason:'Set this staff member’s private mobile number before assigning bookings to this stream.'};
    const activeCount=bookings.filter(b=>String(b.streamId||'')===String(s.id)&&String(b.id)!==String(ignoreBookingId||'')&&committedStatuses.has(lower(b.status))).length;
    if(activeCount>=MAX_ACTIVE_PER_STREAM)return {ok:false,reason:`This stream already has ${MAX_ACTIVE_PER_STREAM} active paid bookings.`};
    const cap=1; // One real staff resource cannot perform simultaneous services.
    const overlap=streamOverlapCount(s.id,startAt,durationMinutes,turnaroundMinutes,ignoreBookingId);
    if(overlap>=cap)return {ok:false,reason:'This stream already has an overlapping booking.'};
    return {ok:true,overlap,capacity:cap};
  }
  function selectStreamForBooking(item,b,requestedStreamId){
    const eligible=eligibleStreams(item);
    const check=s=>streamCanTake(s,b.proposedStartAt||b.neededAt,bookingDurationMinutes(b),b.turnaroundMinutes,b.id);
    if(requestedStreamId){const s=eligible.find(x=>String(x.id)===String(requestedStreamId));if(!s)return {error:'The assigned stream is no longer available for this listing.'};const result=check(s);return result.ok?{stream:s}:{error:result.reason};}
    // Deterministic automatic assignment. Never switch an existing accepted booking implicitly.
    const proposalCount=s=>bookings.filter(x=>x!==b&&String(x.streamId)===String(s.id)&&lower(x.status)==='awaiting_buyer'&&overlaps(bookingStartMs(b),bookingEndMs(b),bookingStartMs(x),bookingEndMs(x))).length;
    const sorted=eligible.slice().sort((a,z)=>proposalCount(a)-proposalCount(z)||committedForStream(a.id).length-committedForStream(z.id).length||String(a.id).localeCompare(String(z.id)));
    for(const s of sorted){if(check(s).ok)return {stream:s};}
    return {error:sorted.length===1?check(sorted[0]).reason:'No eligible service stream is available for the proposed time.'};
  }

  function scoreEvent(b,code,points,detail){
    b.scoreEvents=Array.isArray(b.scoreEvents)?b.scoreEvents:[];
    if(b.scoreEvents.some(e=>e.code===code))return;
    b.scoreEvents.push({code,points,detail,at:nowIso()});
  }
  function scoreBooking(b,rating){
    const s=streamById(b.streamId)||ensureDefaultStream(b.providerPhone);
    let raw=0;
    const scheduled=serviceDateMs(b.proposedStartAt||b.neededAt||'');
    const ready=Date.parse(b.clientReadyAt||'');
    const actual=Date.parse(b.actualStartedAt||'');
    const baseline=Math.max(Number.isFinite(scheduled)?scheduled:0,Number.isFinite(ready)?ready:0);
    const durationMs=bookingDurationMs(b);
    if(b.providerDefaultedAt){ raw-=2; scoreEvent(b,'provider_default',-2,'Provider failed to start within the permitted grace period.'); }
    else if(Number.isFinite(actual)&&baseline){
      const delay=Math.max(0,actual-baseline), ratio=durationMs?delay/durationMs:0;
      if(delay<=2*60000){raw+=.5;scoreEvent(b,'punctual_start',.5,'Provider started on time.');}
      else if(ratio<=.10){raw-=.5;scoreEvent(b,'minor_start_delay',-.5,'Provider started slightly late.');}
      else if(ratio<=.20){raw-=1;scoreEvent(b,'significant_start_delay',-1,'Provider had a significant start delay.');}
      else {raw-=2;scoreEvent(b,'start_default_threshold',-2,'Provider exceeded the start-delay default threshold.');}
    }
    if(Number(b.providerPostponements||0)>0){raw-=Math.min(1.5,Number(b.providerPostponements||0));scoreEvent(b,'provider_postponement',-Math.min(1.5,Number(b.providerPostponements||0)),'Provider-initiated postponement.');}
    const delivered=Date.parse(b.providerDeliveredAt||'');
    if(Number.isFinite(actual)&&Number.isFinite(delivered)&&durationMs>0){
      const ratio=(delivered-actual)/durationMs;
      if(ratio<=1.10){raw+=.5;scoreEvent(b,'duration_on_target',.5,'Service delivered within the expected duration tolerance.');}
      else if(ratio<=1.20){raw-=.5;scoreEvent(b,'duration_over_10',-.5,'Service exceeded estimated duration by 10–20%.');}
      else if(ratio<=1.50){raw-=1;scoreEvent(b,'duration_over_20',-1,'Service exceeded estimated duration by 20–50%.');}
      else {raw-=1.5;scoreEvent(b,'duration_over_50',-1.5,'Service exceeded estimated duration by more than 50%.');}
    }
    const quality=clamp(rating&&rating.quality,1,5), professionalism=clamp(rating&&rating.professionalism||quality,1,5);
    const q=(quality*.75)+(professionalism*.25);
    const qDelta=q>=4.5?1:q>=3.5?.5:q>=2.5?0:q>=1.5?-.5:-1.5;
    raw+=qDelta;scoreEvent(b,'client_quality',qDelta,`Client service rating ${q.toFixed(2)}/5 (quality ${quality}/5; professionalism ${professionalism}/5).`);
    const prior=Array.isArray(s.recentOutcomes)?s.recentOutcomes.slice(-4):[];
    if(prior.length===4&&prior.every(x=>x.good)&&!b.providerDefaultedAt&&q>=4){raw+=.5;scoreEvent(b,'consistency_bonus',.5,'Five-booking consistency bonus.');}
    const net=clamp(raw,-2,2);
    const before=streamScore(s).points;
    s.scorePoints=clamp(before+net,0,SERVICE_SCORE_MAX);
    s.completedBookings=Number(s.completedBookings||0)+1;
    s.recentOutcomes=Array.isArray(s.recentOutcomes)?s.recentOutcomes:[];
    s.recentOutcomes.push({bookingId:b.id,at:nowIso(),delta:net,good:net>=0&&q>=4,providerDefault:!!b.providerDefaultedAt});
    s.recentOutcomes=s.recentOutcomes.slice(-10);
    if(b.providerDefaultedAt)s.defaultCount=Number(s.defaultCount||0)+1;
    const defaultsLast5=s.recentOutcomes.slice(-5).filter(x=>x.providerDefault).length;
    const defaultsLast10=s.recentOutcomes.filter(x=>x.providerDefault).length;
    s.warning=defaultsLast5>=2?'Repeated provider defaults require review.':'';
    if(s.scorePoints<=0||defaultsLast10>=3){s.suspended=true;s.suspendedAt=s.suspendedAt||nowIso();s.suspensionReason=s.scorePoints<=0?'Reliability score reached zero.':'Three serious provider defaults in the last ten scored bookings.';ensureServiceProviderReview(s,b,'automatic_reliability_suspension');}
    s.updatedAt=nowIso();streamHistory(s).push({at:s.updatedAt,actor:'system',action:'reliability_scored',bookingId:b.id,delta:net,scoreBefore:before,scoreAfter:s.scorePoints});
    persist('stream',s).catch(()=>{});
    b.reliabilityAdjustment=net;b.reliabilityScoreBefore=before;b.reliabilityScoreAfter=s.scorePoints;b.reliabilityScoredAt=nowIso();
    return {delta:net,stream:streamScore(s),events:b.scoreEvents||[],suspended:!!s.suspended,warning:s.warning||''};
  }
  function applyProviderDefaultPenalty(b){
    if(b.defaultPenaltyAppliedAt)return;
    const s=streamById(b.streamId)||ensureDefaultStream(b.providerPhone);
    const before=streamScore(s).points;
    s.scorePoints=clamp(before-2,0,SERVICE_SCORE_MAX);s.defaultCount=Number(s.defaultCount||0)+1;
    s.recentOutcomes=Array.isArray(s.recentOutcomes)?s.recentOutcomes:[];s.recentOutcomes.push({bookingId:b.id,at:nowIso(),delta:-2,good:false,providerDefault:true});s.recentOutcomes=s.recentOutcomes.slice(-10);
    const defaultsLast5=s.recentOutcomes.slice(-5).filter(x=>x.providerDefault).length,defaultsLast10=s.recentOutcomes.filter(x=>x.providerDefault).length;
    if(defaultsLast5>=2)s.warning='Repeated provider defaults require review.';
    if(s.scorePoints<=0||defaultsLast10>=3){s.suspended=true;s.suspendedAt=s.suspendedAt||nowIso();s.suspensionReason=s.scorePoints<=0?'Reliability score reached zero.':'Three serious provider defaults in the last ten bookings.';ensureServiceProviderReview(s,b,'automatic_reliability_suspension');}
    s.updatedAt=nowIso();streamHistory(s).push({at:s.updatedAt,actor:'system',action:'provider_default_penalty',bookingId:b.id,delta:-2,scoreBefore:before,scoreAfter:s.scorePoints});persist('stream',s).catch(()=>{});
    b.defaultPenaltyAppliedAt=nowIso();b.reliabilityAdjustment=-2;b.reliabilityScoreBefore=before;b.reliabilityScoreAfter=s.scorePoints;scoreEvent(b,'provider_default',-2,'Provider failed to start within the permitted grace period.');
  }

  function txFor(b){return (transactions||[]).find(tx=>String(tx.id)===String(b.transactionId||''));}
  function syncTx(b){
    const tx=txFor(b);if(!tx)return null;
    // v0.67: keep lifecycle aliases consistent with the Classic booking.
    if(b.serviceWorkflowStatus!=null)b.serviceWorkflowStatus=lower(b.status);
    if(b.workflowStatus!=null)b.workflowStatus=lower(b.status);
    tx.serviceBookingId=b.id;tx.serviceFulfilmentStatus=lower(b.status);tx.servicePaymentReviewRequired=!!b.servicePaymentReviewRequired;tx.servicePaymentVerificationRequired=!!b.paymentVerificationRequired;tx.serviceStreamId=b.streamId||null;tx.serviceStreamName=b.streamName||null;
    tx.serviceStartAt=b.proposedStartAt||b.neededAt||null;tx.serviceDurationMinutes=bookingDurationMinutes(b);tx.serviceDurationHours=bookingDurationMinutes(b)/60;tx.serviceTurnaroundMinutes=Math.max(0,Number(b.turnaroundMinutes||0));
    tx.serviceAvailabilityMode=b.availabilityMode||modeForMinutes(bookingDurationMinutes(b));tx.serviceFulfilmentMethod=b.fulfilmentMethod||null;tx.serviceFulfilmentLocation=b.fulfilmentLocation||null;tx.serviceFulfilmentSelectedBy=b.fulfilmentSelectedBy||null;tx.serviceFulfilmentAgreedAt=b.fulfilmentAgreedAt||null;
    tx.serviceClientReadyAt=b.clientReadyAt||null;tx.serviceStartGraceEndsAt=b.startGraceEndsAt||null;tx.serviceStartWindowExpiredAt=b.startWindowExpiredAt||null;tx.serviceStartExpiryReason=b.startExpiryReason||null;tx.serviceBuyerRescheduleRequestedAt=b.buyerRescheduleRequestedAt||null;tx.serviceProposedRescheduleAt=b.proposedRescheduleAt||null;tx.serviceRescheduleProposedBy=b.rescheduleProposedBy||null;tx.serviceProviderStartDeadline=b.providerStartDeadline||null;tx.serviceStartedAt=b.actualStartedAt||null;
    tx.serviceExpectedCompletionAt=b.expectedCompletionAt||null;tx.serviceCompletionEligibleAt=b.completionEligibleAt||null;tx.serviceCompletionGraceEndsAt=b.completionGraceEndsAt||null;tx.serviceCompletionOverdueAt=b.completionOverdueAt||null;tx.serviceProviderDeliveredAt=b.providerDeliveredAt||null;tx.serviceFulfilmentPin=normalizeLocationPin(b.fulfilmentPin,'agreement_pin');
    tx.serviceBuyerReviewDueAt=b.buyerReviewDueAt||null;tx.serviceClientCompletedAt=b.clientCompletedAt||null;tx.serviceClientRatingSubmittedAt=b.clientRatingSubmittedAt||null;
    tx.serviceOverrun70=b.overrun70?JSON.parse(JSON.stringify(b.overrun70)):null;tx.serviceProviderDefaultedAt=b.providerDefaultedAt||null;tx.updatedAt=b.updatedAt||nowIso();
    if(dbEnabled())dbUpsertTransaction(tx).catch(()=>{});return tx;
  }

  function migrateBooking(b){
    if(!b||!b.status)return;
    let changed=false;
    for(const field of ['neededAt','proposedStartAt','proposedRescheduleAt','previousStartAt']){
      if(!b[field]) continue;
      const normalized=normalizeServiceDate(b[field]);
      if(normalized && normalized!==b[field]){b[field]=normalized;changed=true;}
    }
    if(b.status==='confirmed'){b.status='agreement_ready';changed=true;}
    if(b.status==='completed'&&!b.settledAt){
      const tx=txFor(b);
      b.status=tx&&['completed','released','settled'].includes(lower(tx.status))?'completed':'provider_delivered';
      if(b.status==='completed')b.settledAt=tx.completedAt||b.updatedAt||nowIso();
      b.providerDeliveredAt=b.providerDeliveredAt||b.serviceCompletedAt||b.updatedAt||nowIso();
      changed=true;
    }
    if(b.serviceStartedAt&&!b.actualStartedAt){b.actualStartedAt=b.serviceStartedAt;changed=true;}
    if(!b.durationMinutes){b.durationMinutes=Math.max(15,Math.round(Number(b.durationHours||serviceHours(itemByCode(b.itemCode))||1)*60));changed=true;}
    if(!b.durationHours){b.durationHours=b.durationMinutes/60;changed=true;}
    if(!b.requestedDurationMinutes){b.requestedDurationMinutes=requestedBookingDurationMinutes(b);changed=true;}
    if(b.proposedStartAt){
      const p=initialStartAdjustmentPolicy(b,b.proposedStartAt);
      if(b.startAdjustmentMinutes!==p.adjustmentMinutes){b.startAdjustmentMinutes=p.adjustmentMinutes;changed=true;}
      if(b.startAdjustmentLimitMinutes!==p.maxAdjustmentMinutes){b.startAdjustmentLimitMinutes=p.maxAdjustmentMinutes;changed=true;}
      const scheduledMs=serviceDateMs(b.proposedStartAt||b.neededAt||'');
      if(!b.actualStartedAt&&!b.startGraceEndsAt&&Number.isFinite(scheduledMs)){b.startGraceEndsAt=iso(scheduledMs+startGraceMs(b));changed=true;}
    }
    if(!b.turnaroundMinutes)b.turnaroundMinutes=Number(itemByCode(b.itemCode)?.turnaroundMinutes||0);
    const fulfilmentItem=itemByCode(b.itemCode);
    const agreementTx=txFor(b);
    const lockedFulfilment=!!b.paidAt||lower(agreementTx?.paymentStatus)==='paid'||['booked','awaiting_client_start','awaiting_provider_start','in_progress','completion_overdue','service_stale','service_resolution_review','provider_delivered','awaiting_rating','ready_for_release','completed','start_window_expired','provider_defaulted'].includes(lower(b.status));
    if(!b.availabilityMode){b.availabilityMode=availabilityMode(fulfilmentItem);changed=true;}
    if(lockedFulfilment){
      // Paid agreements must not be rewritten when their catalogue listing is corrected later.
      if(!b.fulfilmentMethod&&agreementTx?.serviceFulfilmentMethod){b.fulfilmentMethod=agreementTx.serviceFulfilmentMethod;changed=true;}
      if(!b.fulfilmentLocation&&agreementTx?.serviceFulfilmentLocation){b.fulfilmentLocation=agreementTx.serviceFulfilmentLocation;changed=true;}
      if(!b.fulfilmentPin&&agreementTx?.serviceFulfilmentPin){b.fulfilmentPin=agreementTx.serviceFulfilmentPin;changed=true;}
      if(!Array.isArray(b.allowedFulfilmentMethods)){b.allowedFulfilmentMethods=Array.isArray(agreementTx?.serviceAgreement?.allowedFulfilmentMethods)?agreementTx.serviceAgreement.allowedFulfilmentMethods.slice():b.fulfilmentMethod?[b.fulfilmentMethod]:[];changed=true;}
    }else{
      const allowed=serviceFulfilmentCapabilities(fulfilmentItem);
      if(!Array.isArray(b.allowedFulfilmentMethods)||JSON.stringify(b.allowedFulfilmentMethods)!==JSON.stringify(allowed)){b.allowedFulfilmentMethods=allowed;changed=true;}
      if(b.fulfilmentMethod&&!allowed.includes(lower(b.fulfilmentMethod))){b.fulfilmentMethod=null;b.fulfilmentLocation=null;b.fulfilmentPin=null;b.fulfilmentSelectedBy=null;b.fulfilmentAgreedAt=null;changed=true;}
      if(!b.fulfilmentMethod&&allowed.length===1){b.fulfilmentMethod=allowed[0];b.fulfilmentSelectedBy='system';b.fulfilmentAgreedAt=b.fulfilmentAgreedAt||b.agreedAt||nowIso();b.fulfilmentLocation=fulfilmentLocationFor(fulfilmentItem,b,b.fulfilmentMethod);b.fulfilmentPin=fulfilmentPinFor(fulfilmentItem,b,b.fulfilmentMethod);changed=true;}
      if(b.fulfilmentMethod&&!b.fulfilmentLocation){b.fulfilmentLocation=fulfilmentLocationFor(fulfilmentItem,b,b.fulfilmentMethod);changed=true;}
    }
    if(lower(b.status)===PENDING&&b.streamId){b.streamId=null;b.streamName=null;changed=true;}if(!b.streamId&&lower(b.status)!==PENDING){const d=ensureDefaultStream(b.providerPhone);b.streamId=d.id;b.streamName=d.name;changed=true;}
    if(changed){syncTx(b);persist('booking',b).catch(()=>{});}
  }
  function startGraceMs(b){return clamp(bookingDurationMs(b)*.20,SERVICE_START_GRACE_MIN_MS,SERVICE_START_GRACE_MAX_MS);}
  function startWindowDeadlineMs(b){
    const explicit=Date.parse(b&&b.startGraceEndsAt||'');
    if(Number.isFinite(explicit))return explicit;
    const scheduled=serviceDateMs(b&&b.proposedStartAt||b&&b.neededAt||'');
    return Number.isFinite(scheduled)?scheduled+startGraceMs(b):NaN;
  }
  function terminalServiceCaseOutcome(tx){
    if(!tx)return null;
    const ts=lower(tx.status), d=tx.dispute&&typeof tx.dispute==='object'?tx.dispute:{}, r=tx.caseReview&&typeof tx.caseReview==='object'?tx.caseReview:{};
    const ds=lower(d.status), decision=lower(r.decision&&r.decision.outcome || d.adminDecision&&d.adminDecision.outcome || '');
    if(['refunded','partially_refunded'].includes(ts)||['refunded','auto_refunded','seller_agreed_refund'].includes(ds)||decision==='refund')return 'refund';
    if(['cancelled','canceled'].includes(ts))return 'cancelled';
    return null;
  }
  // v0.70: bounded delivery, immutable original agreement, negotiated extensions.
  const OV70_HOUR=3600000, OV70_STALE=72*OV70_HOUR;
  const ov71SandboxEnabled=()=>PAYMENTS_MODE==='mtn_sandbox'&&/^https:\/\/sandbox\.momodeveloper\.mtn\.com\/?$/i.test(String(process.env.MOMO_BASE_URL||''))&&!!dbEnabled();
  const ov71SandboxFor=tx=>ov71SandboxEnabled()&&lower(tx?.paymentProvider)==='mtn_momo';
  const ov71DemoFor=tx=>PAYMENTS_MODE==='demo'&&lower(tx?.paymentProvider)==='demo';
  const ov71Busy=new Set();
  const ov71CheckTimes=new Map();
  function ov71Summary(o){
    const rows=[...(o.extensions||[]),...(o.pending?[o.pending]:[])];
    const confirmed=rows.filter(q=>q.collection?.status==='successful');
    const collected=ov70Money(confirmed.reduce((n,q)=>n+Number(q.collection.amount||0),0));
    const simulated=ov70Money(rows.filter(q=>q.status==='approved'&&q.simulatedCollection).reduce((n,q)=>n+Number(q.charge||0),0));
    return {originalPrice:o.originalPrice,sandboxCollected:collected,demoCollected:simulated,unappliedSandbox:ov70Money(confirmed.filter(q=>q.status!=='approved').reduce((n,q)=>n+Number(q.collection.amount||0),0)),credit:o.discount,proposedProviderGross:ov70Money(o.originalPrice+o.extraCharge-o.discount),unverified:rows.some(q=>['pending','unknown','mismatch'].includes(q.collection?.status)),collections:rows.filter(q=>q.collection).map(q=>({proposalId:q.id,...q.collection,extensionStatus:q.status}))};
  }
  const ov70Active=['in_progress','completion_overdue','service_stale'];
  const ov70Closed=['cancelled','canceled','refunded','partially_refunded','completed','released','settled','failed','refund_authorized','disputed'];
  const ov70Money=n=>Math.round((Number(n)+Number.EPSILON)*100)/100;
  function ov70Paid(b,tx){return !!(tx&&lower(tx.paymentStatus)==='paid'&&!ov70Closed.includes(lower(tx.status))&&!tx.disputeActive&&!b.disputeActive&&!b.paymentVerificationRequired&&!b.servicePaymentReviewRequired&&!tx.servicePaymentReviewRequired&&!tx.servicePaymentVerificationRequired&&String(b.transactionId)===String(tx.id)&&tpRequestPhoneMatches(b.buyerPhone,tx.fromPhone)&&tpRequestPhoneMatches(b.providerPhone,tx.toPhone)&&String(b.itemCode)===String(tx.itemCode)&&Number(b.agreedPrice)>0&&Math.abs(Number(b.agreedPrice)-Number(tx.amount))<.009&&transactions.filter(t=>String(t.serviceBookingId||t.requestedServiceBookingId||'')===String(b.id)&&(lower(t.paymentStatus)==='paid'||t.paidAt||(!['failed','unpaid'].includes(lower(t.paymentStatus))&&(t.serviceCollectionInFlight||t.paymentRef||['pending','processing','initiated','unknown'].includes(lower(t.paymentStatus)))))).length===1);}
  function ov70Event(b,action,at=Date.now(),extra={}){bookingHistory(b).push({at:iso(at),actor:'system',action,...extra});b.updatedAt=nowIso();}
  function ov70Notice(b,key,title,message,at=Date.now()){
    const o=b.overrun70;if(!o)return;o.notices=o.notices||[];
    if(!o.notices.some(n=>n.key===key))o.notices.push({key,title,message,at:iso(at)});
  }
  function ov70Init(b,now,legacy=false){
    const start=Date.parse(b.actualStartedAt||'');if(!Number.isFinite(start))return null;
    const duration=bookingDurationMs(b),estimate=start+duration,hard=estimate+Math.round(duration*.30);
    const o=b.overrun70={version:1,originalDurationMs:duration,originalPrice:ov70Money(b.agreedPrice),initialEstimateAt:iso(estimate),hardAt:iso(hard),segmentStartAt:iso(start),elapsedBeforeMs:0,extensions:[],notices:[],cycle:0,staleAt:null,resolveBy:null,pending:null,discount:0,extraCharge:0};
    b.expectedCompletionAt=iso(estimate);b.completionEligibleAt=iso(start+Math.round(duration*.70));b.completionGraceEndsAt=iso(hard);
    if(legacy&&now>=hard)o.legacyMigrationAt=iso(now);
    ov70Event(b,'overrun_policy_initialized',now,{legacy});return o;
  }
  function ov70Elapsed(o,now){const start=Date.parse(o.segmentStartAt),end=Date.parse(o.hardAt);return Math.max(0,Number(o.elapsedBeforeMs)||0)+Math.max(0,Math.min(now,end)-start);}
  function ov70Refer(b,tx,reason,now=Date.now()){
    const o=b.overrun70;if(!o||tx.disputeActive)return;
    if(o.pending){o.pending.status='closed_for_review';o.extensions.push(o.pending);o.pending=null;}
    o.reviewReason=reason;o.reviewAt=iso(now);o.reviewDueAt=iso(now+24*OV70_HOUR);b.status='service_resolution_review';
    // Existing Issues Desk can discover report_admin cases. Never invoke its auto-refund branch.
    tx.dispute={id:uuid(),type:'report_admin',openedBy:'system',reasonCode:reason,reasonText:`Service review required. Original K${o.originalPrice.toFixed(2)}; additional authorized K${o.extraCharge.toFixed(2)}; agreed discount K${o.discount.toFixed(2)}. Confirm evidence and partner settlement/refund instructions; do not assume non-delivery.`,status:'pending_admin_review',openedAt:iso(now),sellerDecision:null,autoRefundAfter:null,previousTxStatus:tx.status};
    tx.disputeActive=true;tx.status='disputed';
    ov70Notice(b,`review:${o.cycle}`,'Service referred for review','The protected payment requires staff review. No automatic refund or release has been executed.',now);
    ov70Event(b,'service_resolution_referred',now,{reason});
  }
  function ov70Tick(b,tx,now){
    if(ov71Busy.has(b.id)||!ov70Active.includes(lower(b.status))||!ov70Paid(b,tx)||!Number.isFinite(Date.parse(b.actualStartedAt||'')))return false;
    let changed=false;let o=b.overrun70;
    if(!o){o=ov70Init(b,now,true);changed=true;}
    const hard=Date.parse(o.hardAt),estimate=Date.parse(o.initialEstimateAt),cycle=o.cycle;
    if(!Number.isFinite(hard)||!Number.isFinite(estimate))return changed;
    if(o.pending&&now>=Date.parse(o.pending.expiresAt)){
      if(o.pending.collection&&['pending','unknown','mismatch','successful'].includes(o.pending.collection.status)){ov70Refer(b,tx,'extension_collection_expired_needs_review',now);return true;}
      o.pending.status='expired';o.extensions.push(o.pending);o.pending=null;ov70Event(b,'service_extension_expired',now);changed=true;
    }
    if(cycle===0&&now>=estimate&&!o.graceNotifiedAt){
      o.graceNotifiedAt=iso(estimate);ov70Notice(b,'grace','Service estimate exceeded','The 30% free grace period has started. Complete or arrange an extension.',estimate);ov70Event(b,'service_grace_started',estimate);changed=true;
    }
    if(now<hard){if(cycle===0&&now>=estimate&&b.status!=='completion_overdue'){b.status='completion_overdue';changed=true;}return changed;}
    if(!o.staleAt){const stale=o.legacyMigrationAt?Date.parse(o.legacyMigrationAt):hard;o.staleAt=iso(stale);o.resolveBy=iso(stale+OV70_STALE);o.frozenElapsedMs=ov70Elapsed(o,hard);b.status='service_stale';b.completionOverdueAt=b.completionOverdueAt||iso(hard);ov70Notice(b,`stale:${cycle}`,'Service timer stopped','Complete, agree an extension, or raise an issue. Unresolved payments will be referred for review after 72 hours.',stale);ov70Event(b,'service_timer_frozen',stale);changed=true;}
    const stale=Date.parse(o.staleAt),due=Date.parse(o.resolveBy);
    for(const hr of [24,48,70])if(now>=stale+hr*OV70_HOUR&&now<due&&!(o.notices||[]).some(n=>n.key===`reminder:${cycle}:${hr}`)){ov70Notice(b,`reminder:${cycle}:${hr}`,'Stale service reminder',`${72-hr} hours remain before staff resolution review.`,stale+hr*OV70_HOUR);changed=true;}
    if(now>=due){ov70Refer(b,tx,'service_stale_72h',now);changed=true;}
    if(changed)b.updatedAt=nowIso();return changed;
  }
  function ov70Capacity(b,from,to){
    const stream=streamById(b.streamId);if(!stream||stream.active===false||stream.suspended)return false;
    const cap=Math.max(1,Math.min(20,Number(stream.concurrentCapacity||1)));
    const end=to+Math.max(0,Number(b.turnaroundMinutes||0))*60000;
    const intervals=bookings.filter(x=>x!==b&&String(x.streamId)===String(b.streamId)&&slotBlockingStatuses.has(lower(x.status))&&activeSlotReservation(x)).map(x=>[bookingStartMs(x),bookingEndMs(x)]).filter(([a,z])=>overlaps(from,end,a,z));
    // Peak concurrent overlap rather than counting disjoint future reservations.
    const times=[from,...intervals.map(([a])=>Math.max(a,from))];return times.every(t=>intervals.filter(([a,z])=>a<=t&&z>t).length<cap);
  }
  function ov70Action(b,tx,action,body,actor,now=Date.now()){
    const o=b.overrun70;if(!o||!ov70Paid(b,tx)||!ov70Active.includes(lower(b.status)))throw Error('This service is not eligible for extensions.');
    if(o.resolveBy&&now>=Date.parse(o.resolveBy))throw Error('The resolution window has expired.');
    const hard=Date.parse(o.hardAt),estimate=Date.parse(o.initialEstimateAt);
    if(action==='extension_propose'){
      if(now<(o.cycle===0?estimate:hard))throw Error('Extensions are available once the agreed duration expires.');
      if(o.pending)throw Error('Resolve the existing extension proposal first.');
      const kind=lower(body.kind),minutes=Number(body.minutes),reason=clean(body.reason,300);
      if(!['plus','minus','neutral'].includes(kind)||!Number.isInteger(minutes)||minutes<1||!reason)throw Error('Choose a whole number of minutes and explain the reason.');
      if((kind==='plus'&&actor!=='buyer')||(kind==='minus'&&actor!=='provider'))throw Error('Only the client can request +; only the provider can request −.');
      const accepted=o.extensions.filter(x=>x.status==='approved'),used=accepted.reduce((n,x)=>n+x.minutes,0);
      if(accepted.length>=2||used+minutes>o.originalDurationMs/60000)throw Error('Extension limit reached: two extensions, at most the original duration in total.');
      const from=Math.max(now,hard),to=from+minutes*60000;if(!ov70Capacity(b,from,to))throw Error('Extension conflicts with another booking or unavailable provider capacity. Choose less time.');
      const basis=o.originalPrice*minutes/(o.originalDurationMs/60000);
      const q={id:uuid(),kind,minutes,reason,actor,status:'proposed',charge:kind==='plus'?ov70Money(basis*.5):0,discount:kind==='minus'?ov70Money(basis*.2):0,proposedAt:iso(now),expiresAt:iso(Math.min(now+30*60000,o.resolveBy?Date.parse(o.resolveBy):Infinity))};
      o.pending=q;ov70Notice(b,`proposal:${q.id}`,'Service extension proposed',`${kind==='plus'?'Client additional work':kind==='minus'?'Provider delay':'Neutral extension'} · ${minutes} minutes. The other party must review the terms.`,now);ov70Event(b,'service_extension_proposed',now,{proposalId:q.id,kind,actor,minutes});return;
    }
    const q=o.pending;if(!q||String(body.proposalId||'')!==String(q.id)||now>=Date.parse(q.expiresAt))throw Error('The extension proposal has expired or changed.');
    if(q.status!=='proposed')throw Error('This extension has been accepted; use the payment controls or request review.');
    if(action==='extension_cancel'){
      if(actor!==q.actor)throw Error('Only the proposing party can withdraw this proposal.');q.status='withdrawn';o.extensions.push(q);o.pending=null;ov70Event(b,'service_extension_withdrawn',now,{proposalId:q.id});return;
    }
    if(actor===q.actor)throw Error('The other party must respond to this proposal.');
    if(action==='extension_decline'){q.status='declined';o.extensions.push(q);o.pending=null;ov70Notice(b,`declined:${q.id}`,'Extension declined','The original deadline still applies.',now);ov70Event(b,'service_extension_declined',now,{proposalId:q.id});return;}
    if(action!=='extension_accept')throw Error('Unknown extension action.');
    const from=Math.max(now,hard),to=from+q.minutes*60000;if(!ov70Capacity(b,from,to))throw Error('Availability has changed; this extension now conflicts with another booking.');
    if(q.kind==='plus'&&q.charge>0&&!ov71DemoFor(tx)){
      if(!ov71SandboxFor(tx))throw Error('Additional collection is available only with the configured MTN sandbox and persistent database.');
      q.status='awaiting_payment';q.acceptedBy=actor;q.acceptedAt=iso(now);q.expiresAt=iso(Math.min(now+30*60000,o.resolveBy?Date.parse(o.resolveBy):Infinity));
      ov70Notice(b,`payment:${q.id}`,'Extension accepted · payment required','The client must confirm an additional MTN sandbox collection before the extension can begin.',now);ov70Event(b,'extension_awaiting_sandbox_payment',now,{proposalId:q.id,charge:q.charge});return;
    }
    q.acceptedBy=actor;q.acceptedAt=iso(now);q.simulatedCollection=q.kind==='plus'&&q.charge>0&&ov71DemoFor(tx);
    ov71Activate(b,tx,q,now);
  }
  function ov71Activate(b,tx,q,now){
    const o=b.overrun70,hard=Date.parse(o.hardAt),from=Math.max(now,hard),to=from+q.minutes*60000,actor=q.acceptedBy;
    if(o.pending!==q||!ov70Paid(b,tx)||!ov70Active.includes(lower(b.status))||now>=Date.parse(q.expiresAt)||o.resolveBy&&now>=Date.parse(o.resolveBy)||!ov70Capacity(b,from,to))throw Error('Service window changed; extension requires review.');
    if(q.kind==='plus'&&q.charge>0&&!q.simulatedCollection&&q.collection?.status!=='successful')throw Error('Additional payment has not been verified.');
    q.status='approved';q.startsAt=iso(from);q.endsAt=iso(to);
    // When already frozen, restart from now, preserving elapsed service only.
    if(now>=hard){o.elapsedBeforeMs=ov70Elapsed(o,hard);o.segmentStartAt=iso(now);}
    o.hardAt=iso(to);o.cycle++;o.staleAt=null;o.resolveBy=null;o.frozenElapsedMs=null;o.legacyMigrationAt=null;o.discount=ov70Money(o.discount+q.discount);o.extraCharge=ov70Money(o.extraCharge+q.charge);o.extensions.push(q);o.pending=null;b.status='in_progress';b.completionGraceEndsAt=o.hardAt;
    if(q.charge||q.discount)o.settlementReviewRequired=true;
    ov70Notice(b,`accepted:${q.id}`,'Extension agreed',`${q.minutes} minutes authorized. ${q.simulatedCollection?'Additional payment is simulated only. ':q.collection?.status==='successful'?'MTN sandbox collection verified. ':''}${q.discount?'Client discount recorded for settlement review. ':''}No further automatic grace period applies.`,now);ov70Event(b,'service_extension_approved',now,{proposalId:q.id,charge:q.charge,discount:q.discount,acceptedBy:actor,proposedBy:q.actor});
  }
  // A top-up has its own durable reference, never changes the original transaction amount/reference,
  // and never activates from a callback or browser assertion. Only the MTN GET result can authorize it.
  async function ov71Save(b,tx){b.updatedAt=nowIso();await persist('booking',b);syncTx(b);if(dbEnabled())await dbUpsertTransaction(tx);}
  async function ov71Pay(b,tx,body,actor){
    const o=b.overrun70,q=o?.pending,now=Date.now();
    if(actor!=='buyer'||!q||q.id!==String(body.proposalId||'')||q.status!=='awaiting_payment'||q.kind!=='plus'||q.collection||!ov71SandboxFor(tx)||!ov70Paid(b,tx)||!ov70Active.includes(lower(b.status))||now>=Date.parse(q.expiresAt)||o.resolveBy&&now>=Date.parse(o.resolveBy))throw Error('No eligible additional sandbox payment; check the existing payment instead.');
    const from=Math.max(now,Date.parse(o.hardAt));if(!ov70Capacity(b,from,from+q.minutes*60000))throw Error('The extension slot is no longer available. Do not pay.');
    if(ov71Busy.has(b.id))throw Error('Payment is already being processed.');
    ov71Busy.add(b.id);
    const c=q.collection={reference:crypto.randomUUID(),externalId:q.id,amount:q.charge,currency:String(process.env.MOMO_CURRENCY||'ZMW'),payer:momoNormalizeMsisdn(b.buyerPhone),status:'unknown',createdAt:iso(now),provider:'mtn_sandbox'};
    o.settlementReviewRequired=true; // block ordinary money movement while an extra collection may exist
    try{
      // Persist reference first. On a network failure never initiate another collection automatically.
      await ov71Save(b,tx);
      recordLedger(null,tx,'extension_collection_initiated',{reference:c.reference,amount:c.amount,currency:c.currency,provider:'mtn_momo',meta:{bookingId:b.id,proposalId:q.id}});
      try{await momoRequestToPay({referenceId:c.reference,amount:c.amount,currency:c.currency,msisdn:c.payer,externalId:c.externalId,payerMessage:'TutoPay sandbox service extension',payeeNote:'Service extension '+q.id});c.status='pending';}catch(err){c.status='unknown';c.lastError='Submission not confirmed; re-check the existing reference. Do not submit a second payment.';}
      await ov71Save(b,tx);
    }finally{ov71Busy.delete(b.id);}
    await ov71Check(b,tx,q,true);
  }
  async function ov71Check(b,tx,q,force=false){
    const c=q?.collection,o=b.overrun70;
    if(!c||!['pending','unknown'].includes(c.status)||!ov71SandboxFor(tx)||ov71Busy.has(b.id))return;
    const now=Date.now();if(!force&&now-(ov71CheckTimes.get(c.reference)||0)<15000)return;
    if(force&&now-(ov71CheckTimes.get(c.reference)||0)<3000)return;
    ov71CheckTimes.set(c.reference,now);ov71Busy.add(b.id);
    try{
      let raw;try{raw=await momoGetRequestToPayStatus(c.reference);}catch(err){return;}
      const status=String(raw?.status||'').toUpperCase();if(status==='PENDING'&&c.status==='pending')return;c.checkedAt=nowIso();
      if(status==='SUCCESSFUL'){
        const matches=String(raw.externalId||'')===c.externalId&&String(raw.currency||'').toUpperCase()===c.currency.toUpperCase()&&Number.isFinite(Number(raw.amount))&&Math.abs(Number(raw.amount)-c.amount)<.009&&(!raw.payer?.partyId||momoNormalizeMsisdn(raw.payer.partyId)===c.payer);
        if(!matches){c.status='mismatch';c.lastError='Sandbox returned mismatching collection terms; staff must verify.';if(!tx.disputeActive&&ov70Paid(b,tx))ov70Refer(b,tx,'extension_collection_mismatch');}
        else{
          c.status='successful';c.confirmedAt=nowIso();c.financialTransactionId=String(raw.financialTransactionId||'');delete c.lastError;
          recordLedger(null,tx,'extension_collection_confirmed',{reference:c.reference,amount:c.amount,currency:c.currency,provider:'mtn_momo',meta:{bookingId:b.id,proposalId:q.id,partnerFinancialId:c.financialTransactionId}});
          try{ov71Activate(b,tx,q,Date.now());}catch(err){q.collectionNeedsReview=true;ov70Notice(b,`unapplied:${q.id}`,'Sandbox payment confirmed after service window changed','Additional collection requires staff reconciliation. No extension was activated.');if(!tx.disputeActive&&ov70Paid(b,tx))ov70Refer(b,tx,'extension_paid_but_window_unavailable');}
        }
      }else if(['FAILED','REJECTED'].includes(status)){
        c.status='failed';c.failedAt=nowIso();recordLedger(null,tx,'extension_collection_failed',{reference:c.reference,amount:c.amount,currency:c.currency,provider:'mtn_momo',meta:{bookingId:b.id,proposalId:q.id}});
        if(o.pending===q){q.status='payment_failed';o.extensions.push(q);o.pending=null;ov70Notice(b,`payment_failed:${q.id}`,'Extension payment failed','The extension did not start. You may propose another extension if time and capacity allow.');}
        if(!o.reviewReason&&!o.discount&&!o.extraCharge&&!ov71Summary(o).unverified&&!ov71Summary(o).sandboxCollected)o.settlementReviewRequired=false;
      }else if(status==='PENDING'){c.status='pending';delete c.lastError;}
      else return;
      await ov71Save(b,tx);
    }finally{ov71Busy.delete(b.id);}
  }
  async function ov71Sweep(){
    if(!ov71SandboxEnabled())return;
    const candidates=[];for(const b of bookings){const tx=txFor(b),o=b.overrun70;if(!tx||!o||!ov71SandboxFor(tx))continue;for(const q of [...(o.extensions||[]),...(o.pending?[o.pending]:[])])if(['pending','unknown'].includes(q.collection?.status)&&!ov71Busy.has(b.id))candidates.push({b,tx,q});}
    candidates.sort((a,z)=>(ov71CheckTimes.get(a.q.collection.reference)||0)-(ov71CheckTimes.get(z.q.collection.reference)||0));
    for(const {b,tx,q} of candidates.slice(0,3))try{await ov71Check(b,tx,q);}catch(err){console.error('[v071] extension verification',err.message);}
  }
  globalThis.__tp71ExtensionSweep=ov71Sweep;
  globalThis.__tp71ExtensionSummary=ov71Summary;
  function prune(){
    if(dbEnabled()&&!loadedFromDb)return;
    if(typeof globalThis.__tp65Reconcile==='function')globalThis.__tp65Reconcile(bookings);
    const now=Date.now();
    for(const b of bookings){
      migrateBooking(b);const st=lower(b.status);const tx=txFor(b);
      const terminalOutcome=terminalServiceCaseOutcome(tx);
      if(tx&&terminalOutcome&&lower(b.status)!=='case_resolved'&&lower(b.status)!=='completed'){
        b.status='case_resolved';b.caseResolvedAt=tx.dispute&&tx.dispute.resolvedAt||nowIso();b.caseOutcome=terminalOutcome;b.reservationExpiresAt=null;b.paymentDueAt=null;b.updatedAt=b.caseResolvedAt;bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'service_agreement_terminated_by_case',outcome:terminalOutcome});syncTx(b);updateLinkedRequest(b,'case_resolved');persist('booking',b).catch(()=>{});continue;
      }
      if(!globalThis.__tp65Reconcile&&st==='agreement_ready'&&b.reservationExpiresAt&&Date.parse(b.reservationExpiresAt)<=now){b.reservationExpiresAt=null;b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'slot_reservation_expired'});persist('booking',b).catch(()=>{});}
      if(!globalThis.__tp65Reconcile&&tx&&lower(b.status)==='payment_pending'&&String(tx.paymentStatus||'').toLowerCase()!=='paid'){
        const startMs=Date.parse(b.proposedStartAt||b.neededAt||''), startMissed=Number.isFinite(startMs)&&now>=startMs+PAYMENT_START_GRACE_MS;
        const paymentExpired=!!(b.paymentDueAt&&Date.parse(b.paymentDueAt)<=now);
        if(startMissed){
          b.status='reschedule_required_payment';b.paymentExpiredAt=nowIso();b.paymentMissedStartAt=iso(startMs);b.updatedAt=b.paymentExpiredAt;b.transactionId=null;b.reservationExpiresAt=null;bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'service_start_missed_before_payment',transactionId:tx.id});tx.serviceFulfilmentStatus='reschedule_required_payment';tx.servicePaymentWindowExpiredAt=b.paymentExpiredAt;tx.updatedAt=b.updatedAt;updateLinkedRequest(b,'payment_reschedule_required');if(dbEnabled())dbUpsertTransaction(tx).catch(()=>{});persist('booking',b).catch(()=>{});
        } else if(paymentExpired){
          b.status='agreement_ready';b.paymentExpiredAt=nowIso();b.updatedAt=b.paymentExpiredAt;b.transactionId=null;bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'protected_payment_window_expired',transactionId:tx.id});tx.serviceFulfilmentStatus='payment_window_expired';tx.servicePaymentWindowExpiredAt=b.paymentExpiredAt;tx.updatedAt=b.updatedAt;if(dbEnabled())dbUpsertTransaction(tx).catch(()=>{});persist('booking',b).catch(()=>{});
        }
      }
      if(tx&&String(tx.paymentStatus||'').toLowerCase()==='paid'&&['payment_pending','agreement_ready'].includes(lower(b.status))){
        b.status='booked';b.paymentDueAt=null;b.paidAt=tx.paidAt||nowIso();b.bookedAt=b.paidAt;b.reservationExpiresAt=null;b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'partner_payment_confirmed'});syncTx(b);persist('booking',b).catch(()=>{});
      }
      // v0.67: repair the transaction projection for already-paid Classic bookings.
      if(tx&&lower(tx.paymentStatus)==='paid'&&!['cancelled','canceled','refunded','partially_refunded','failed'].includes(lower(tx.status))&&['booked','awaiting_client_start','awaiting_provider_start','in_progress','completion_overdue','service_stale','service_resolution_review','provider_delivered','awaiting_rating','ready_for_release','start_window_expired','reschedule_pending_client','reschedule_pending_provider','completed'].includes(lower(b.status))){
        const projected=lower(b.status);
        if(lower(tx.serviceFulfilmentStatus)!==projected||tx.serviceStartAt!==(b.proposedStartAt||b.neededAt||null)||tx.serviceStartedAt!==(b.actualStartedAt||null)||tx.serviceCompletionEligibleAt!==(b.completionEligibleAt||null)||tx.serviceExpectedCompletionAt!==(b.expectedCompletionAt||null)||tx.serviceStartGraceEndsAt!==(b.startGraceEndsAt||null)||tx.serviceClientRatingSubmittedAt!==(b.clientRatingSubmittedAt||null)||tx.servicePaymentReviewRequired!==!!b.servicePaymentReviewRequired||tx.servicePaymentVerificationRequired!==!!b.paymentVerificationRequired)syncTx(b);
      }
      {
        const currentStartState=lower(b.status);
        if(['booked','awaiting_client_start','awaiting_provider_start'].includes(currentStartState)&&!b.actualStartedAt&&tx&&lower(tx.paymentStatus)==='paid'&&!b.servicePaymentReviewRequired&&!b.paymentVerificationRequired&&!b.disputeActive&&!tx.disputeActive&&!['disputed','cancelled','canceled','refunded','partially_refunded','completed','released','settled','failed'].includes(lower(tx.status))){
          const scheduledMs=serviceDateMs(b.proposedStartAt||b.neededAt||'');
          const deadlineMs=startWindowDeadlineMs(b);
          if(!b.startGraceEndsAt&&Number.isFinite(deadlineMs))b.startGraceEndsAt=iso(deadlineMs);
          if(Number.isFinite(scheduledMs)&&scheduledMs<=now){
            if(Number.isFinite(deadlineMs)&&now>=deadlineMs){
              const clientReadyMs=Date.parse(b.clientReadyAt||'');
              const clientReady=Number.isFinite(clientReadyMs);
              b.status='start_window_expired';
              b.startWindowExpiredAt=b.startWindowExpiredAt||iso(deadlineMs);
              b.startExpiryReason=clientReady?'provider_not_started':'client_not_ready';
              b.updatedAt=nowIso();
              if(clientReady&&!b.providerDefaultedAt&&deadlineMs-clientReadyMs>=SERVICE_PROVIDER_MIN_RESPONSE_MS){
                b.providerDefaultedAt=iso(deadlineMs);
                applyProviderDefaultPenalty(b);
              }
              bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'service_start_window_expired',reason:b.startExpiryReason,scheduledStartAt:iso(scheduledMs),graceEndedAt:iso(deadlineMs)});
              syncTx(b);updateLinkedRequest(b,'start_window_expired');persist('booking',b).catch(()=>{});
            }else if(currentStartState==='booked'){
              b.status='awaiting_client_start';b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'scheduled_start_reached',graceEndsAt:Number.isFinite(deadlineMs)?iso(deadlineMs):null});syncTx(b);persist('booking',b).catch(()=>{});
            }
          }
        }
      }
      if(ov70Tick(b,tx,now)){syncTx(b);persist('booking',b).catch(e=>console.error('[v070] deadline persistence',e.message));}
      if(lower(b.status)==='service_resolution_review'&&b.overrun70?.reviewReason&&ov70Paid(b,tx)&&!tx.dispute){ov70Refer(b,tx,b.overrun70.reviewReason,Date.parse(b.overrun70.reviewAt)||now);syncTx(b);persist('booking',b).catch(e=>console.error('[v070] review recovery',e.message));}
      if(b.overrun70&&ov70Paid(b,tx)){
        const state70=lower(b.status),buyerDue=Date.parse(b.buyerReviewDueAt||''),settlementDue=Date.parse(b.clientCompletedAt||'')+OV70_STALE;
        if(state70==='provider_delivered'&&Number.isFinite(buyerDue)&&now>=buyerDue){ov70Refer(b,tx,'service_client_review_expired',now);syncTx(b);persist('booking',b).catch(e=>console.error('[v070] review persistence',e.message));}
        else if(['awaiting_rating','ready_for_release'].includes(state70)&&Number.isFinite(settlementDue)&&now>=settlementDue){ov70Refer(b,tx,'service_settlement_response_expired',now);syncTx(b);persist('booking',b).catch(e=>console.error('[v070] review persistence',e.message));}
      }
      if(tx&&['completed','released'].includes(lower(tx.status))&&lower(b.status)==='ready_for_release'){
        b.status='completed';b.settledAt=tx.completedAt||nowIso();b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'partner_release_completed'});syncTx(b);persist('booking',b).catch(()=>{});
      }
    }
    let promoted=true;
    while(promoted){promoted=false;const providers=[...new Set(bookings.filter(b=>lower(b.status)===PENDING).map(b=>String(b.providerPhone||'')))];
      for(const phone of providers){const q=pendingQueue(phone);for(const b of q.slice(0,tp74QueueLimit(phone))){
        if(!b.reviewWindowStartedAt){b.reviewWindowStartedAt=nowIso();b.responseDueAt=iso(Date.now()+ENQUIRY_RESPONSE_MS);b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'entered_provider_review_queue'});persist('booking',b).catch(()=>{});}
        if(b.responseDueAt&&Date.parse(b.responseDueAt)<=Date.now()){b.status='timed_out';b.timedOutAt=nowIso();b.updatedAt=b.timedOutAt;bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'provider_response_timed_out'});updateLinkedRequest(b,'timeout');persist('booking',b).catch(()=>{});promoted=true;}
      }}
    }
  }

  function committedForStream(id){return bookings.filter(b=>String(b.streamId||'')===String(id||'')&&committedStatuses.has(lower(b.status)));}
  function committedForItem(code){return bookings.filter(b=>String(b.itemCode)===String(code||'')&&committedStatuses.has(lower(b.status)));}
  function snapshot(item){
    if(!isService(item))return null;prune();const rec=availability.get(String(item.code||item.id))||{};const mode=availabilityMode(item);const eligible=eligibleStreams(item);const active=eligible.filter(s=>s.active!==false&&!s.suspended&&streamScore(s).points>0);
    const now=nowIso();const freeNow=active.filter(s=>streamCanTake(s,now,serviceMinutes(item),Number(item.turnaroundMinutes||0),null).ok);
    const liveValid=rec.liveUntil&&Date.parse(rec.liveUntil)>Date.now();let status=mode;const gate=providerGateState(item.sellerPhone);
    if(gate.status==='suspended')status='suspended';else if(gate.status==='setup_required')status='setup_required';else if(gate.status==='no_active_streams')status='no_active_streams';else if(rec.paused)status='paused';else if(mode==='instant'&&!liveValid)status='offline';else if(mode==='instant'&&freeNow.length)status='live_green';else if(mode==='instant'&&active.length)status='live_amber';
    const rel=providerReliability(item.sellerPhone);const capacityUsed=eligible.reduce((sum,s)=>sum+committedForStream(s.id).length,0),capacityLimit=Math.max(1,eligible.length)*MAX_ACTIVE_PER_STREAM;
    if(!active.some(s=>streamIdentityComplete(s))&&!['suspended','setup_required','no_active_streams','paused'].includes(status))status='no_active_streams';
    const listingIssue=tp72ListingIssue(item);if(listingIssue)status='listing_correction_required';
    return {mode,status,statusReason:listingIssue||gate.reason||'',capacityUsed,capacityLimit,remainingSlots:Math.max(0,capacityLimit-capacityUsed),itemBookings:committedForItem(item.code||item.id).length,liveUntil:liveValid?rec.liveUntil:null,paused:!!rec.paused,
      pendingEnquiries:pendingQueue(item.sellerPhone).length,eligibleStreams:eligible.length,availableStreamsNow:freeNow.length,providerKind:providerKind(item.sellerPhone),
      reliabilityPoints:rel.points,reliabilityStars:rel.stars,reliabilityProvisional:rel.provisional,completedServices:rel.completedBookings,updatedAt:rec.updatedAt||null};
  }
  globalThis.__tpServiceAvailabilityForItem=snapshot;
  globalThis.__tp65ClassicEngine={bookings,load,persist,prune,syncTx,itemByCode,selectStreamForBooking,eligibleStreams,streamCanTake,serviceHours,snapshot,isService,bookingStartMs,bookingEndMs,activeSlotReservation,slotBlockingStatuses,dateMs:serviceDateMs,usesMinutes:true,isLoaded:()=>loaded&&(!dbEnabled()||loadedFromDb)};
  globalThis.__tpServiceRefreshStates=()=>{prune();};
  globalThis.__tpServiceMarkReleased=(tx,at)=>{const b=bookings.find(x=>String(x.id)===String(tx&&tx.serviceBookingId||''));if(!b)return; b.status='completed';b.settledAt=at||nowIso();b.updatedAt=b.settledAt;bookingHistory(b).push({at:b.updatedAt,actor:'system',action:'buyer_release_confirmed'});tx.serviceFulfilmentStatus='completed';tx.serviceSettledAt=b.settledAt;persist('booking',b).catch(()=>{});};
  globalThis.__tpServicePaymentGate=(tx)=>{if(!tx||!tx.serviceBookingId)return{ok:true};prune();if(String(tx.paymentStatus||'').toLowerCase()==='paid')return{ok:true};const b=bookings.find(x=>String(x.id)===String(tx.serviceBookingId));if(!b)return{ok:false,error:'The service agreement linked to this payment could not be found.'};if(lower(b.status)!=='payment_pending'||String(b.transactionId||'')!==String(tx.id))return{ok:false,error:'This protected-payment window is no longer active. Reopen the agreed service request and start payment again.'};if(b.paymentDueAt&&Date.parse(b.paymentDueAt)<=Date.now())return{ok:false,error:'The protected-payment window expired. Reopen the agreed service request and start payment again.'};return{ok:true,paymentDueAt:b.paymentDueAt||null};};

  globalThis.__tpFilterServiceRequestsForUser=(user,rows)=>{prune();const annotated=(rows||[]).map(rq=>{if(!rq.serviceBookingId)return rq;const b=bookings.find(x=>String(x.id)===String(rq.serviceBookingId));if(!b)return rq;rq.serviceWorkflowStatus=lower(b.status);rq.serviceQueuePosition=lower(b.status)===PENDING?queuePosition(b):null;rq.serviceResponseDueAt=b.responseDueAt||null;rq.serviceTimedOutAt=b.timedOutAt||null;rq.initialBuyerNote=rq.initialBuyerNote||b.scope||'';const startPolicy=initialStartAdjustmentPolicy(b,b.proposedStartAt||b.neededAt);rq.serviceRequest=Object.assign({},rq.serviceRequest||{},{neededAt:b.neededAt,requestedStartAt:b.neededAt,proposedStartAt:b.proposedStartAt||null,agreedStartAt:b.agreedAt?(b.proposedStartAt||b.neededAt):null,startAdjustmentMinutes:b.proposedStartAt?startPolicy.adjustmentMinutes:null,startAdjustmentLimitMinutes:startPolicy.maxAdjustmentMinutes,requestedDurationMinutes:requestedBookingDurationMinutes(b),location:b.location,scope:b.scope,streamId:b.streamId||null,streamName:b.streamName||null,durationMinutes:bookingDurationMinutes(b),availabilityMode:b.availabilityMode||modeForMinutes(bookingDurationMinutes(b)),allowedFulfilmentMethods:Array.isArray(b.allowedFulfilmentMethods)?b.allowedFulfilmentMethods:serviceFulfilmentCapabilities(itemByCode(b.itemCode)),fulfilmentMethod:b.fulfilmentMethod||null,fulfilmentLocation:b.fulfilmentLocation||null,clientLocationPin:normalizeLocationPin(b.clientLocationPin,'client_gps'),fulfilmentPin:normalizeLocationPin(b.fulfilmentPin,'agreement_pin'),fulfilmentSelectedBy:b.fulfilmentSelectedBy||null,fulfilmentAgreedAt:b.fulfilmentAgreedAt||null});return rq;});
    if(!user||String(user.role)!=='seller')return annotated;const top=new Set(pendingQueue(user.phone).slice(0,tp74QueueLimit(user.phone)).map(b=>String(b.requestId||'')));return annotated.filter(rq=>{if(!rq.serviceBookingId)return true;const b=bookings.find(x=>String(x.id)===String(rq.serviceBookingId));return !b||lower(b.status)!==PENDING||top.has(String(rq.id));});};

  globalThis.__tpAttachServiceAgreementToTransaction=tx=>{prune();const explicitId=clean(tx.requestedServiceBookingId,120);let b=explicitId?bookings.find(x=>String(x.id)===explicitId):bookings.filter(x=>lower(x.status)==='agreement_ready'&&String(x.buyerPhone)===String(tx.fromPhone)&&String(x.providerPhone)===String(tx.toPhone)&&String(x.itemCode)===String(tx.itemCode)).sort((a,b)=>Date.parse(b.updatedAt||b.createdAt)-Date.parse(a.updatedAt||a.createdAt))[0];
    if(!b)return explicitId?{error:'The selected service agreement could not be found. Reopen Requests & Replies and select Proceed to escrow again.'}:null;if(lower(b.status)!=='agreement_ready')return{error:'This service enquiry is not an agreed, unpaid service agreement.'};
    if(String(b.buyerPhone)!==String(tx.fromPhone)||String(b.providerPhone)!==String(tx.toPhone)||String(b.itemCode)!==String(tx.itemCode))return{error:'The payment details do not match the selected service agreement.'};
    if(tp73Busy.has(String(b.providerPhone)))return {error:'The provider is updating stream capacity. Retry shortly.'};const item=itemByCode(b.itemCode);const chosen=selectStreamForBooking(item,b,b.streamId);if(chosen.error)return{error:chosen.error};b.streamId=chosen.stream.id;b.streamName=b.streamName||tp74Label(chosen.stream);
    const allowed=serviceFulfilmentCapabilities(item);b.allowedFulfilmentMethods=allowed;const requestedMethod=lower(tx.requestedServiceFulfilmentMethod||'');
    if(!b.fulfilmentMethod&&allowed.length===1){b.fulfilmentMethod=allowed[0];b.fulfilmentSelectedBy='system';b.fulfilmentAgreedAt=b.fulfilmentAgreedAt||b.agreedAt||nowIso();b.fulfilmentLocation=fulfilmentLocationFor(item,b,b.fulfilmentMethod);}
    if(!b.fulfilmentMethod)return{error:'Choose and accept the service fulfilment method before starting protected payment.'};
    if(!allowed.includes(lower(b.fulfilmentMethod)))return{error:'The agreed service fulfilment method is no longer permitted by this listing.'};
    if(requestedMethod&&requestedMethod!==lower(b.fulfilmentMethod))return{error:'The payment fulfilment method does not match the agreed service terms. Reopen the service agreement.'};
    b.fulfilmentLocation=b.fulfilmentLocation||fulfilmentLocationFor(item,b,b.fulfilmentMethod);b.fulfilmentPin=normalizeLocationPin(b.fulfilmentPin,'agreement_pin')||fulfilmentPinFor(item,b,b.fulfilmentMethod);
    const check=streamCanTake(chosen.stream,b.proposedStartAt||b.neededAt,bookingDurationMinutes(b),b.turnaroundMinutes,b.id);if(!check.ok)return{error:check.reason};
    b.status='payment_pending';b.transactionId=tx.id;b.paymentStartedAt=nowIso();b.paymentDueAt=iso(Date.now()+PAYMENT_WINDOW_MS);b.reservationExpiresAt=null;b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'buyer',action:'protected_payment_created',transactionId:tx.id,paymentDueAt:b.paymentDueAt,fulfilmentMethod:b.fulfilmentMethod});
    tx.serviceBookingId=b.id;tx.serviceFulfilmentStatus='payment_pending';tx.servicePaymentDueAt=b.paymentDueAt;tx.serviceStartAt=b.proposedStartAt||b.neededAt||null;tx.serviceDurationMinutes=bookingDurationMinutes(b);tx.serviceDurationHours=bookingDurationMinutes(b)/60;tx.serviceAvailabilityMode=b.availabilityMode||availabilityMode(item);tx.serviceStreamId=b.streamId;tx.serviceStreamName=b.streamName;
    tx.serviceFulfilmentMethod=b.fulfilmentMethod;tx.serviceFulfilmentLocation=b.fulfilmentLocation||'';tx.serviceFulfilmentPin=normalizeLocationPin(b.fulfilmentPin,'agreement_pin');tx.serviceFulfilmentSelectedBy=b.fulfilmentSelectedBy||'buyer';tx.serviceFulfilmentAgreedAt=b.fulfilmentAgreedAt||b.agreedAt||nowIso();tx.deliveryMethod='service_fulfilment';tx.deliveryPoint='';tx.holdDurationHours=null;tx.holdExpiresAt=null;
    const startPolicy=initialStartAdjustmentPolicy(b,b.proposedStartAt||b.neededAt);tx.serviceAgreement={bookingId:b.id,requestedAt:b.createdAt||null,agreedAt:b.agreedAt||b.updatedAt||null,requestedStartAt:b.neededAt||null,proposedStartAt:b.proposedStartAt||b.neededAt||null,startAdjustmentMinutes:startPolicy.adjustmentMinutes,startAdjustmentLimitMinutes:startPolicy.maxAdjustmentMinutes,requestedDurationMinutes:requestedBookingDurationMinutes(b),durationMinutes:bookingDurationMinutes(b),durationHours:bookingDurationMinutes(b)/60,availabilityMode:b.availabilityMode||availabilityMode(item),turnaroundMinutes:Number(b.turnaroundMinutes||0),streamId:b.streamId,streamName:b.streamName,location:b.location||'',scope:b.scope||'',providerNote:b.providerNote||'',fulfilmentMethod:b.fulfilmentMethod,fulfilmentLocation:b.fulfilmentLocation||'',fulfilmentPin:normalizeLocationPin(b.fulfilmentPin,'agreement_pin'),allowedFulfilmentMethods:allowed,listingDeliveryMode:item&&item.deliveryMode||'',listingOperatingMode:item&&item.operatingMode||''};delete tx.requestedServiceBookingId;delete tx.requestedServiceFulfilmentMethod;persist('booking',b).catch(()=>{});return{bookingId:b.id};};

  function saveRequestForBooking(b,item){const rq={id:uuid(),fromPhone:b.buyerPhone,toPhone:b.providerPhone,itemCode:String(item.code),quantity:1,status:'open',createdAt:nowIso(),repliedAt:null,reply:null,serviceBookingId:b.id,
      serviceRequest:{neededAt:b.neededAt,requestedStartAt:b.neededAt,requestedDurationMinutes:requestedBookingDurationMinutes(b),location:b.location,scope:b.scope,durationMinutes:bookingDurationMinutes(b),durationHours:bookingDurationMinutes(b)/60,availabilityMode:b.availabilityMode||availabilityMode(item),allowedFulfilmentMethods:Array.isArray(b.allowedFulfilmentMethods)?b.allowedFulfilmentMethods:serviceFulfilmentCapabilities(item),fulfilmentMethod:b.fulfilmentMethod||null,fulfilmentLocation:b.fulfilmentLocation||null,clientLocationPin:normalizeLocationPin(b.clientLocationPin,'client_gps'),fulfilmentPin:normalizeLocationPin(b.fulfilmentPin,'agreement_pin')},itemSnapshot:{code:item.code,title:item.title,details:item.details||'',price:item.price,imageUrl:item.imageUrl||'',imageUrls:Array.isArray(item.imageUrls)?item.imageUrls:(item.imageUrl?[item.imageUrl]:[]),listingType:'service',serviceCategory:item.serviceCategory||'',deliveryMode:item.deliveryMode||'',operatingMode:item.operatingMode||'',serviceArea:item.serviceArea||'',availabilityMode:item.availabilityMode||availabilityMode(item),estimatedDurationMinutes:serviceMinutes(item),estimatedDurationHours:serviceMinutes(item)/60,turnaroundMinutes:item.turnaroundMinutes||0,completionEvidence:item.completionEvidence||'',pricingRules:item.pricingRules||item.pricingTerms||null,pricingMode:item.pricingMode||(item.pricingRules&&item.pricingRules.mode)||'fixed'},itemPricingSnapshot:tpPricingSnapshotForItem(item,1),negotiationAllowed:tpPricingNegotiationAllowed({itemPricingSnapshot:tpPricingSnapshotForItem(item,1)}),initialBuyerNote:b.scope,notesThread:[{id:uuid(),actor:'buyer',phone:b.buyerPhone,text:b.scope,at:b.createdAt||nowIso(),kind:'initial_service_request'}]};requests.push(rq);b.requestId=rq.id;if(dbEnabled())dbUpsertRequest(rq).catch(()=>{});return rq;}
  function updateLinkedRequest(b,action){const rq=(requests||[]).find(x=>String(x.id)===String(b.requestId));if(!rq)return;if(action==='decline'){rq.status='declined';rq.repliedAt=nowIso();rq.reply={itemCode:rq.itemCode,availability:'service_enquiry_declined',preOrderNote:b.providerNote||'',message:b.providerNote?`Service provider declined the enquiry: ${b.providerNote}`:'The service provider declined this enquiry.'};}
    else if(action==='timeout'){rq.status='timed_out';rq.repliedAt=nowIso();rq.reply=null;rq.serviceWorkflowStatus='timed_out';rq.serviceQueuePosition=null;}
    else if(action==='proposal'){const p=initialStartAdjustmentPolicy(b,b.proposedStartAt||b.neededAt);rq.status='open';rq.repliedAt=nowIso();rq.serviceWorkflowStatus='awaiting_buyer';rq.reply={price:Number(b.agreedPrice||0)||null,itemCode:rq.itemCode,availability:'service_terms_proposed',requestedStartAt:b.neededAt||null,proposedStartAt:b.proposedStartAt||b.neededAt,preOrderDate:b.proposedStartAt||b.neededAt,startAdjustmentMinutes:p.adjustmentMinutes,startAdjustmentLimitMinutes:p.maxAdjustmentMinutes,requestedDurationMinutes:p.baselineDurationMinutes,preOrderNote:b.providerNote||'',collectionPoint:b.location||'',message:p.adjustmentMinutes===0?'The service provider accepted your requested start time and proposed the remaining service terms. Review and accept or decline them.':`The service provider proposed a start-time adjustment of ${Math.abs(p.adjustmentMinutes)} minute(s) ${p.adjustmentMinutes<0?'earlier':'later'}, within the ${p.maxAdjustmentMinutes}-minute policy limit. Review the updated start time before accepting.`};rq.notesThread=Array.isArray(rq.notesThread)?rq.notesThread:[];rq.notesThread.push({id:uuid(),actor:'service_provider',phone:b.providerPhone,text:b.providerNote||'Service terms proposed.',at:rq.repliedAt,kind:'service_terms_proposed'});}
    else if(action==='accept'){const p=initialStartAdjustmentPolicy(b,b.proposedStartAt||b.neededAt);rq.status='answered';rq.repliedAt=nowIso();rq.serviceWorkflowStatus='agreement_ready';rq.reply={price:Number(b.agreedPrice||0)||null,itemCode:rq.itemCode,availability:'service_agreement_awaiting_payment',requestedStartAt:b.neededAt||null,proposedStartAt:b.proposedStartAt||b.neededAt,agreedStartAt:b.proposedStartAt||b.neededAt,preOrderDate:b.proposedStartAt||b.neededAt,startAdjustmentMinutes:p.adjustmentMinutes,startAdjustmentLimitMinutes:p.maxAdjustmentMinutes,requestedDurationMinutes:p.baselineDurationMinutes,preOrderNote:b.providerNote||'',collectionPoint:b.fulfilmentLocation||b.location||'',serviceFulfilmentMethod:b.fulfilmentMethod||null,serviceFulfilmentLocation:b.fulfilmentLocation||null,serviceFulfilmentPin:normalizeLocationPin(b.fulfilmentPin,'agreement_pin'),message:`Service terms agreed. The agreed start time is the provider proposal shown above. The agreed service delivery type is recorded with this booking. Complete protected payment to confirm the booking.`};}
    else if(action==='payment_reschedule_required'){rq.status='answered';rq.serviceWorkflowStatus='reschedule_required_payment';rq.repliedAt=nowIso();rq.reply={...(rq.reply||{}),availability:'service_payment_reschedule_required',message:'The agreed start time passed before protected payment was confirmed. A new service time is required.'};}
    else if(action==='start_window_expired'){rq.status='answered';rq.serviceWorkflowStatus='start_window_expired';rq.repliedAt=nowIso();rq.reply={...(rq.reply||{}),availability:'service_start_window_expired',proposedRescheduleAt:null,rescheduleProposedBy:null,message:'The agreed service start window expired. The old time can no longer be used; reschedule or cancel/request resolution.'};}
    else if(action==='buyer_reschedule_proposed'){rq.status='answered';rq.serviceWorkflowStatus='reschedule_pending_provider';rq.repliedAt=nowIso();rq.reply={...(rq.reply||{}),availability:'service_reschedule_pending_provider',proposedRescheduleAt:b.proposedRescheduleAt||null,rescheduleProposedBy:'buyer',message:'The customer proposed a replacement service time. The provider must accept it or suggest another time.'};}
    else if(action==='provider_reschedule_proposed'){rq.status='answered';rq.serviceWorkflowStatus='reschedule_pending_client';rq.repliedAt=nowIso();rq.reply={...(rq.reply||{}),availability:'service_reschedule_pending_client',proposedRescheduleAt:b.proposedRescheduleAt||null,rescheduleProposedBy:'provider',message:'The provider proposed a replacement service time. The customer must accept it or suggest another time.'};}
    else if(action==='paid_reschedule_confirmed'){rq.status='answered';rq.serviceWorkflowStatus='booked';rq.repliedAt=nowIso();rq.reply={...(rq.reply||{}),availability:'service_paid_reschedule_confirmed',proposedStartAt:b.proposedStartAt||null,agreedStartAt:b.proposedStartAt||null,preOrderDate:b.proposedStartAt||null,proposedRescheduleAt:null,rescheduleProposedBy:null,message:'A new service time was mutually agreed. The existing protected payment remains active for the rescheduled booking.'};}
    else if(action==='case_resolved'){rq.status='answered';rq.serviceWorkflowStatus='case_resolved';rq.repliedAt=nowIso();rq.reply={...(rq.reply||{}),availability:'service_case_resolved',message:'This service agreement ended when the case was resolved.'};}
    if(dbEnabled())dbUpsertRequest(rq).catch(()=>{});}

  app.get('/api/services/:itemCode/availability',async(req,res)=>{await load().catch(()=>{});const item=itemByCode(req.params.itemCode);if(!isService(item))return res.status(404).json({error:'Service listing not found.'});res.json({ok:true,itemCode:String(item.code),availability:snapshot(item)});});
  app.get('/api/services/:itemCode/location-pin',requireAuth,async(req,res)=>{await load().catch(()=>{});const item=itemByCode(req.params.itemCode);if(!isService(item))return res.status(404).json({error:'Service listing not found.'});if(!providerOwns(req,item)&&req.user.role!=='admin')return res.status(403).json({error:'Only this service provider can view the exact service-location pin.'});const pin=providerLocationPin(item);res.json({ok:true,itemCode:String(item.code),hasPin:!!pin,pin});});
  app.post('/api/services/:itemCode/location-pin',requireAuth,async(req,res)=>{await load().catch(()=>{});const item=itemByCode(req.params.itemCode);if(!isService(item))return res.status(404).json({error:'Service listing not found.'});if(!providerOwns(req,item)&&req.user.role!=='admin')return res.status(403).json({error:'Only this service provider can set the service-location pin.'});const pin=normalizeLocationPin(req.body&&req.body.pin,'provider_gps');if(!pin)return res.status(400).json({error:'A valid GPS pin is required.'});item.serviceLocationPin=pin;item.updatedAt=nowIso();try{await dbUpsertItem(item);}catch(_){}logAudit(req,'service_location_pin_updated',{itemCode:item.code,providerPhone:item.sellerPhone,accuracy:pin.accuracy});res.json({ok:true,itemCode:String(item.code),hasPin:true,pin});});
  app.post('/api/services/:itemCode/availability',requireAuth,async(req,res)=>{await load().catch(()=>{});const item=itemByCode(req.params.itemCode);if(!isService(item))return res.status(404).json({error:'Service listing not found.'});if(!providerOwns(req,item)&&req.user.role!=='admin')return res.status(403).json({error:'Only this service provider can change availability.'});const action=lower(req.body&&req.body.action),mode=availabilityMode(item);if(['go_live','resume'].includes(action)&&tp72ListingIssue(item))return res.status(409).json({error:tp72ListingIssue(item),code:'SERVICE_LISTING_INVALID'});const rec=availability.get(String(item.code))||{id:`service-availability:${item.code}`,itemCode:String(item.code),providerPhone:item.sellerPhone};if(action==='pause'){rec.paused=true;rec.liveUntil=null;}else if(action==='go_live'){if(mode!=='instant')return res.status(400).json({error:'Go live is only available for services lasting 15 minutes–5 hours.'});const hours=[1,2,4,8].includes(Number(req.body.liveHours))?Number(req.body.liveHours):2;rec.paused=false;rec.liveUntil=iso(Date.now()+hours*3600000);}else if(action==='resume')rec.paused=false;else return res.status(400).json({error:'Choose go_live, pause or resume.'});rec.updatedAt=nowIso();rec.updatedBy=req.user.phone;availability.set(String(item.code),rec);await persist('availability',rec);logAudit(req,'service_availability_updated',{itemCode:item.code,action,status:snapshot(item).status});res.json({ok:true,availability:snapshot(item)});});

  // v0.73 — one staff member = one stream; reuse durable Classic service records.
  const TP73_MAX_STREAMS=5;
  const tp73Busy=new Set();
  const tp73Provider=req=>req.user.role==='admin'||req.user.accountRole==='service_provider'||req.user.role==='service_provider'||(req.user.role==='seller'&&items.some(it=>isService(it)&&tpRequestPhoneMatches(it.sellerPhone,req.user.phone)));
  const tp73LockedStatuses=new Set(['awaiting_buyer','agreement_ready','payment_pending','booked','awaiting_client_start','awaiting_provider_start','in_progress','completion_overdue','service_stale','start_window_expired','reschedule_pending_client','reschedule_pending_provider','reschedule_required_payment','payment_review','service_resolution_review']);
  const tp73Assigned=s=>bookings.filter(b=>String(b.streamId||'')===String(s.id)&&tp73LockedStatuses.has(lower(b.status)));
  function tp73Row(s,item,startAt,duration,turnaround){
    const score=streamScore(s),eligible=!item||eligibleStreams(item,{includeInactive:true}).some(x=>String(x.id)===String(s.id));
    const enabled=s.isDefault||multiStreamEnabled(s.providerPhone);
    const check=startAt?streamCanTake(s,startAt,duration,turnaround,null):{ok:s.active!==false&&!s.suspended&&score.points>0&&streamIdentityComplete(s),reason:'Paused, suspended or missing staff identity.'};
    return {id:s.id,streamNumber:tp74Number(s),name:s.name,roleLabel:s.roleLabel,avatarUrl:s.avatarUrl||'',isDefault:!!s.isDefault,active:enabled&&s.active!==false,suspended:!!s.suspended,staffPhoneMasked:maskStaffPhone(s.staffPhone),identityComplete:streamIdentityComplete(s),concurrentCapacity:1,scorePoints:score.points,stars:score.stars,provisional:score.provisional,eligibleForItem:eligible,availableForSlot:enabled&&eligible&&!!check.ok,availabilityReason:!enabled?'Multiple streams are not enabled.':!eligible?'Not assigned to this listing.':check.ok?'Available':check.reason,activePaidBookings:committedForStream(s.id).length,assignedOpenBookings:tp73Assigned(s).length,completedBookings:Number(s.completedBookings||0)};
  }
  function tp73Route(fn,write=false){return async(req,res)=>{
    if(!tp73Provider(req))return res.status(403).json({error:'Service provider access required.'});
    const lock=String(req.user.phone);if(write&&tp73Busy.has(lock))return res.status(409).json({error:'A stream change is already in progress. Try again.'});if(write)tp73Busy.add(lock);
    try{await load();prune();return await fn(req,res);}catch(e){console.error('[tp73] stream operation failed',e.message);return res.status(503).json({error:'Could not complete the stream operation. Please retry.'});}finally{if(write)tp73Busy.delete(lock);}
  };}
  app.get('/api/services/streams',requireAuth,tp73Route(async(req,res)=>{
    const phone=req.user.role==='admin'&&req.query.providerPhone?String(req.query.providerPhone):String(req.user.phone);
    const item=req.query.itemCode?itemByCode(req.query.itemCode):null;if(req.query.itemCode&&(!isService(item)||!tpRequestPhoneMatches(item.sellerPhone,phone)))return res.status(403).json({error:'Listing does not belong to this provider.'});
    const ss=providerStreams(phone,{includeInactive:true}),startAt=clean(req.query.startAt,80),duration=Number(req.query.durationMinutes||((req.query.durationHours||serviceHours(item)||1)*60)),turnaround=Number(req.query.turnaroundMinutes||item?.turnaroundMinutes||0);
    res.json({ok:true,providerPhone:phone,providerKind:providerKind(phone),multiStreamEnabled:multiStreamEnabled(phone),maxStreams:TP73_MAX_STREAMS,reliability:providerReliability(phone),streams:ss.map(s=>tp73Row(s,item,startAt,duration,turnaround))});
  }));
  app.post('/api/services/streams/mode',requireAuth,tp73Route(async(req,res)=>{
    const phone=String(req.user.phone),u=userByPhone(phone);
    if(!u)return res.status(404).json({error:'Provider account not found.'});
    if(req.body?.enabled!==true||req.body?.confirmed!==true)return res.status(400).json({error:'Confirm that each additional stream represents a real, distinct staff member.'});
    // Do not change or pause the existing primary stream or existing bookings.
    ensureDefaultStream(phone);
    const profile={...(u.profile||{}),serviceMultiStreamEnabled:true};
    if(dbEnabled()){const r=await _pgPool.query(`UPDATE tutopay_users SET data=jsonb_set(data,'{profile}',COALESCE(data->'profile','{}'::jsonb)||$2::jsonb,true),updated_at=NOW() WHERE phone=$1 RETURNING phone`,[String(u.phone),JSON.stringify({serviceMultiStreamEnabled:true})]);if(!r.rows?.length)throw new Error('Account record missing');}
    u.profile=profile;logAudit(req,'service_multi_stream_enabled',{providerPhone:phone});res.json({ok:true,multiStreamEnabled:true});
  },true));
  app.post('/api/services/streams',requireAuth,tp73Route(async(req,res)=>{
    const phone=String(req.user.phone);if(!multiStreamEnabled(phone))return res.status(409).json({error:'Enable Streams Provider mode first.'});
    const all=providerStreams(phone,{includeInactive:true});if(all.length>=TP73_MAX_STREAMS)return res.status(409).json({error:'Pilot limit: five streams including the primary stream. Reactivate an existing stream if needed.'});
    const name=clean(req.body?.name,80),roleLabel=clean(req.body?.roleLabel,100),staffPhone=normalizeStaffPhone(req.body?.staffPhone);
    if(name.length<2||!staffPhone)return res.status(400).json({error:'Enter a staff name and a valid 10-digit private mobile number.'});
    if(duplicateStaffStream(phone,staffPhone,null))return res.status(409).json({error:'That staff mobile number already has a stream. Edit or reactivate it.'});
    if(req.body?.staffConsent!==true)return res.status(400).json({error:'Staff consent is required.'});const avatarDataUrl=String(req.body?.avatarDataUrl||'');if(!/^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/i.test(avatarDataUrl)||avatarDataUrl.length>3000000)return res.status(400).json({error:'Upload a JPEG, PNG or WebP staff photo under 2 MB.'});
    const avatarUrl=await persistImageDataUrl(avatarDataUrl,{prefix:'service-stream',folder:`tutopay/service-streams/${phone}`});if(!avatarUrl)throw new Error('Image save failed');
    if(duplicateStaffStream(phone,staffPhone,null)||providerStreams(phone,{includeInactive:true}).length>=TP73_MAX_STREAMS)return res.status(409).json({error:'A matching stream exists or the pilot limit was reached.'});
    const st={id:uuid(),streamNumber:'ST-'+String(providerStreams(phone,{includeInactive:true}).length+1).padStart(2,'0'),providerPhone:phone,name,roleLabel:roleLabel||'Service professional',avatarUrl,staffConsentAt:nowIso(),staffPhone,staffIdentityKey:staffIdentityKey(staffPhone),active:true,suspended:false,concurrentCapacity:1,scorePoints:DEFAULT_SCORE_POINTS,completedBookings:0,defaultCount:0,recentOutcomes:[],createdAt:nowIso(),updatedAt:nowIso(),isDefault:false,history:[{at:nowIso(),actor:phone,action:'stream_created'}]};
    await persist('stream',st);streams.push(st);logAudit(req,'service_stream_created',{streamId:st.id,name:st.name,identity:'private_mobile_declared'});res.status(201).json({ok:true,stream:tp73Row(st)});
  },true));
  app.post('/api/services/streams/:id',requireAuth,tp73Route(async(req,res)=>{
    const st=streamById(req.params.id);if(!st)return res.status(404).json({error:'Service stream not found.'});
    if(req.user.role!=='admin'&&!tpRequestPhoneMatches(st.providerPhone,req.user.phone))return res.status(403).json({error:'Not allowed.'});
    const action=lower(req.body?.action),next={...st,history:[...asArray73(st.history)]};
    if(action==='pause'){if(tp73Assigned(st).length)return res.status(409).json({error:'Resolve the open bookings assigned to this stream before pausing it. Existing agreements must be honoured.'});next.active=false;}
    else if(action==='resume'){if(st.suspended||streamScore(st).points<=0||!streamIdentityComplete(st)||(!st.isDefault&&!multiStreamEnabled(st.providerPhone)))return res.status(409).json({error:'This stream needs identity setup, multiple-stream activation or a reliability review before resuming.'});next.active=true;}
    else if(action==='update'){
      if(req.body?.name!=null){const name=clean(req.body.name,80);if(name.length<2)return res.status(400).json({error:'Enter a stream name.'});next.name=name;}
      if(req.body?.roleLabel!=null)next.roleLabel=clean(req.body.roleLabel,100)||'Service professional';
      if(req.body?.staffPhone!=null){const p=normalizeStaffPhone(req.body.staffPhone);if(!p||st.isDefault||duplicateStaffStream(st.providerPhone,p,st.id)||(normalizeStaffPhone(st.staffPhone)&&normalizeStaffPhone(st.staffPhone)!==p&&req.user.role!=='admin'))return res.status(409).json({error:'The private staff identity is invalid, duplicated or locked. Contact Admin for corrections.'});next.staffPhone=p;next.staffIdentityKey=staffIdentityKey(p);}
    }else return res.status(400).json({error:'Choose pause, resume or update.'});
    next.concurrentCapacity=1;next.updatedAt=nowIso();next.history.push({at:next.updatedAt,actor:req.user.phone,action});const wasActive=st.active;if(action==='pause')st.active=false;try{await persist('stream',next);}catch(e){if(action==='pause')st.active=wasActive;throw e;}Object.assign(st,next);logAudit(req,'service_stream_updated',{streamId:st.id,action});res.json({ok:true,stream:tp73Row(st)});
  },true));
  function asArray73(v){return Array.isArray(v)?v:[];}
  function tp74PublicStreams(item,startAt){
    return eligibleStreams(item).filter(x=>streamIdentityComplete(x)&&streamScore(x).points>0).map(x=>{const score=streamScore(x),check=streamCanTake(x,startAt||nowIso(),serviceMinutes(item),Number(item.turnaroundMinutes||0),null);return {id:x.id,streamNumber:tp74Number(x),name:x.name,roleLabel:x.roleLabel,avatarUrl:x.avatarUrl||'',stars:score.stars,provisional:score.provisional,completedBookings:Number(x.completedBookings||0),available:check.ok};});
  }
  function tp74ValidateAllocation(phone,raw){
    const ss=providerStreams(phone),ids=Array.isArray(raw)?[...new Set(raw.map(String))]:[];
    if(!multiStreamEnabled(phone)){const primary=ss.find(x=>x.isDefault);if(!primary)return {error:'Resume your primary stream before publishing.'};return ids.some(id=>id!==String(primary.id))?{error:'Single providers may only use their primary stream.'}:{ids:[String(primary.id)]};}
    if(!ids.length)return {error:'Select at least one active stream for this listing.'};
    if(ids.some(id=>!ss.some(x=>String(x.id)===id&&streamIdentityComplete(x)&&streamScore(x).points>0)))return {error:'Select only eligible active streams belonging to your account.'};
    return {ids};
  }
  globalThis.__tp74Allocation=async(phone,raw)=>{await load();return tp74ValidateAllocation(phone,raw);};
  globalThis.__tp74Summary=item=>({streamsProvider:multiStreamEnabled(item.sellerPhone),serviceStreams:tp74PublicStreams(item).map(({avatarUrl,...x})=>x)});
  app.get('/api/tp74/services/:code/streams',requireAuth,async(req,res)=>{try{await load();prune();const item=itemByCode(req.params.code);if(!isService(item)||item.archivedAt)return res.status(404).json({error:'Service listing not found.'});const at=req.query.neededAt?normalizeServiceDate(req.query.neededAt):null;if(req.query.neededAt&&(!at||serviceDateMs(at)<=Date.now()))return res.status(400).json({error:'Choose a future service time.'});const owner=tpRequestPhoneMatches(req.user.phone,item.sellerPhone)&&tp73Provider(req);const status=snapshot(item)?.status;const selectable=!['paused','offline','suspended','setup_required','no_active_streams','listing_correction_required'].includes(status);const publicRows=tp74PublicStreams(item,at).map(x=>({...x,available:selectable&&x.available}));res.set('Cache-Control','no-store');res.json({ok:true,streamsProvider:multiStreamEnabled(item.sellerPhone),streams:publicRows,...(owner?{assignedIds:eligibleStreams(item,{includeInactive:true}).map(x=>x.id)}:{})});}catch(err){res.status(503).json({error:'Could not load service streams.'});}});
  app.patch('/api/tp74/services/:code/streams',requireAuth,tp73Route(async(req,res)=>{
    const item=itemByCode(req.params.code);if(!isService(item)||item.archivedAt)return res.status(404).json({error:'Service listing not found.'});if(!tpRequestPhoneMatches(req.user.phone,item.sellerPhone))return res.status(403).json({error:'Only the owner may allocate streams.'});
    const out=tp74ValidateAllocation(item.sellerPhone,req.body?.streamIds);if(out.error)return res.status(400).json({error:out.error});
    // Keep assigned resources available to every outstanding agreement, including paid/rescheduling states.
    if(bookings.some(b=>String(b.itemCode)===String(item.code)&&tp73LockedStatuses.has(lower(b.status))&&b.streamId&&!out.ids.includes(String(b.streamId))))return res.status(409).json({error:'Resolve outstanding agreements before removing their assigned stream.'});
    const patch={serviceStreamIds:out.ids,updatedAt:nowIso()},previousIds=item.serviceStreamIds;let saved={...item,...patch};item.serviceStreamIds=out.ids;try{if(dbEnabled()){const result=await _pgPool.query(`UPDATE tutopay_items SET data=data || $2::jsonb,updated_at=NOW() WHERE id=$1 AND COALESCE(data->>'archivedAt','')='' AND COALESCE(data->'serviceStreamIds','[]'::jsonb)=$3::jsonb RETURNING data`,[String(item.id),JSON.stringify(patch),JSON.stringify(previousIds||[])]);if(!result.rows?.length){item.serviceStreamIds=previousIds;return res.status(409).json({error:'Listing changed. Refresh and retry.'});}saved=result.rows[0].data;}}catch(err){item.serviceStreamIds=previousIds;throw err;}Object.assign(item,saved);res.json({ok:true,item:tp72CatalogueItem(item)});
  },true));
  app.get('/api/tp74/streams-health',(req,res)=>{res.set('Cache-Control','no-store');res.json({ok:true,version:'0.74',listingAllocation:true,preferredStream:true,independentCapacity:true,capacityPerStream:1,maxStreams:TP73_MAX_STREAMS,serviceEngineLoaded:loaded&&(!dbEnabled()||loadedFromDb)});});
  app.get('/api/tp73/streams-health',(req,res)=>{res.set('Cache-Control','no-store');res.json({ok:true,version:'0.73',streamManagement:true,automaticAssignment:true,maxStreams:TP73_MAX_STREAMS,capacityPerStream:1,serviceEngineLoaded:loaded&&(!dbEnabled()||loadedFromDb)});});


  app.get('/api/admin/service-provider-reviews',requireAuth,async(req,res)=>{
    await load().catch(()=>{});prune();
    if(req.user.role!=='admin'&&!['compliance_agent','compliance_officer'].includes(String(req.user.role)))return res.status(403).json({error:'Admin or Compliance access required.'});
    const rows=reviews.slice().sort((a,b)=>Date.parse(b.updatedAt||b.createdAt)-Date.parse(a.updatedAt||a.createdAt)).map(r=>{
      const stream=streamById(r.streamId),profile=profileFor(r.providerPhone),score=stream?streamScore(stream):{points:r.scorePoints||0,stars:r.stars||0,provisional:true};
      return {...r,providerName:profile.businessName||profile.displayName||r.providerPhone,scorePoints:score.points,stars:score.stars,streamSuspended:!!(stream&&stream.suspended),streamActive:!!(stream&&stream.active!==false)};
    });
    res.json({ok:true,reviews:rows,openCount:rows.filter(reviewOpenStatus).length});
  });

  app.post('/api/services/provider-review/appeal',requireAuth,async(req,res)=>{
    await load().catch(()=>{});prune();
    if(req.user.role!=='seller'&&req.user.role!=='admin')return res.status(403).json({error:'Service-provider access required.'});
    const phone=String(req.user.phone),gate=providerGateState(phone);
    if(gate.status!=='suspended')return res.status(409).json({error:'This service-provider account is not currently under a formal reliability suspension.'});
    const note=clean(req.body&&req.body.note,800);if(note.length<10)return res.status(400).json({error:'Briefly explain why you are requesting a review (at least 10 characters).'});
    const affected=providerStreams(phone,{includeInactive:true}).filter(s=>s.suspended||streamScore(s).points<=0);const out=[];
    for(const stream of affected){const r=ensureServiceProviderReview(stream,null,'provider_appeal');r.status='appeal_submitted';r.appealNote=note;r.appealedAt=nowIso();r.updatedAt=r.appealedAt;r.history.push({at:r.updatedAt,actor:phone,action:'appeal_submitted',note});await persist('review',r);out.push(r);}
    logAudit(req,'service_provider_review_requested',{providerPhone:phone,reviewIds:out.map(r=>r.id)});res.json({ok:true,reviews:out});
  });

  app.post('/api/admin/service-provider-reviews/:id/action',requireAuth,async(req,res)=>{
    await load().catch(()=>{});if(req.user.role!=='admin')return res.status(403).json({error:'Admin access required.'});
    const r=reviews.find(x=>String(x.id)===String(req.params.id));if(!r)return res.status(404).json({error:'Service-provider review not found.'});
    const stream=streamById(r.streamId);if(!stream)return res.status(404).json({error:'The service stream linked to this review no longer exists.'});
    const action=lower(req.body&&req.body.action),note=clean(req.body&&req.body.note,800);r.history=Array.isArray(r.history)?r.history:[];
    if(action==='start_review'){r.status='under_review';r.reviewStartedAt=nowIso();}
    else if(action==='reinstate'){
      stream.suspended=false;stream.active=true;stream.suspensionReason='';stream.suspendedAt=null;if(streamScore(stream).points<=0)stream.scorePoints=10;stream.warning='Reinstated by Admin on probation.';stream.updatedAt=nowIso();streamHistory(stream).push({at:stream.updatedAt,actor:req.user.phone,action:'admin_reinstated',reviewId:r.id,note});await persist('stream',stream);r.status='resolved_reinstated';r.resolvedAt=nowIso();
    } else if(action==='uphold'){
      stream.suspended=true;stream.active=false;stream.suspensionReason=stream.suspensionReason||r.reason||'Reliability suspension upheld by Admin.';stream.updatedAt=nowIso();streamHistory(stream).push({at:stream.updatedAt,actor:req.user.phone,action:'admin_suspension_upheld',reviewId:r.id,note});await persist('stream',stream);r.status='resolved_upheld';r.resolvedAt=nowIso();
    } else return res.status(400).json({error:'Choose start_review, reinstate or uphold.'});
    r.adminNote=note||r.adminNote||'';r.updatedAt=nowIso();r.history.push({at:r.updatedAt,actor:req.user.phone,action,note});await persist('review',r);logAudit(req,'service_provider_review_action',{reviewId:r.id,providerPhone:r.providerPhone,streamId:r.streamId,action});res.json({ok:true,review:r,stream:{id:stream.id,name:stream.name,...streamScore(stream),suspended:!!stream.suspended,active:stream.active!==false}});
  });

  app.get('/api/services/bookings',requireAuth,async(req,res)=>{await load().catch(()=>{});prune();let mine;if(req.user.role==='admin')mine=bookings;else if(req.user.role==='seller'){const visible=new Set(pendingQueue(req.user.phone).slice(0,tp74QueueLimit(req.user.phone)).map(b=>String(b.id)));mine=bookings.filter(b=>tpRequestPhoneMatches(b.providerPhone,req.user.phone)&&(lower(b.status)!==PENDING||visible.has(String(b.id))));}else mine=bookings.filter(b=>tpRequestPhoneMatches(b.buyerPhone,req.user.phone));const output=mine.filter(b=>tp76Visible(req,b)).map(b=>{const s=streamById(b.streamId);const score=s?streamScore(s):null;const now=Date.now(),eligibleAt=Date.parse(b.completionEligibleAt||'');return{...b,serviceWorkflowStatus:b.status,workflowStatus:b.status,queuePosition:lower(b.status)===PENDING?queuePosition(b):null,queueLimit:tp74QueueLimit(b.providerPhone),deliveryEligible:['in_progress','completion_overdue','service_stale'].includes(lower(b.status))&&Number.isFinite(eligibleAt)&&now>=eligibleAt,stream:s?{id:s.id,streamNumber:tp74Number(s),name:s.name,roleLabel:s.roleLabel,avatarUrl:s.avatarUrl,stars:score.stars,scorePoints:score.points,provisional:score.provisional}:null};});const ordered=output.sort((a,b)=>{if(req.user.role==='seller'){const ap=lower(a.status)===PENDING,bp=lower(b.status)===PENDING;if(ap!==bp)return ap?-1:1;if(ap&&bp)return queueStableCompare(a,b);}return Date.parse(b.updatedAt||b.createdAt)-Date.parse(a.updatedAt||a.createdAt);});res.json({ok:true,bookings:ordered.slice(0,250)});});

  app.post('/api/services/:itemCode/bookings',requireAuth,async(req,res)=>{try{await load();}catch(e){return res.status(503).json({error:'Could not load service scheduling. Please retry.'});}prune();if(req.user.role!=='buyer'&&req.user.role!=='admin')return res.status(403).json({error:'Only buyers can request a service booking.'});const item=itemByCode(req.params.itemCode);if(!isService(item)||item.archivedAt)return res.status(404).json({error:'Service listing not found.'});if(tp75SameAccount(req.user.phone,item.sellerPhone))return res.status(400).json({error:'You cannot request your own service.'});if(tp72ListingIssue(item))return res.status(409).json({error:'This service is temporarily unavailable while the provider corrects its delivery settings.',code:'SERVICE_LISTING_INVALID'});const state=snapshot(item);if(['paused','offline','suspended','setup_required','no_active_streams'].includes(state.status))return res.status(409).json({error:state.status==='paused'?'This service is paused.':state.status==='suspended'?'This provider is temporarily unavailable because service privileges are suspended.':state.status==='setup_required'?'This provider must complete staff/service-stream setup before taking bookings.':state.status==='no_active_streams'?'This provider currently has no active service staff available.':'This instant service is not live.'});const neededAt=normalizeServiceDate(req.body&&req.body.neededAt),location=clean(req.body&&req.body.location,180),scope=clean(req.body&&req.body.scope,600),clientLocationPin=normalizeLocationPin(req.body&&(req.body.serviceLocationPin||req.body.clientLocationPin),'client_gps');if(!neededAt||!Number.isFinite(serviceDateMs(neededAt))||!location||scope.length<10)return res.status(400).json({error:'Required time, location and a clear service description are required.'});const allowedFulfilmentMethods=serviceFulfilmentCapabilities(item);if(!allowedFulfilmentMethods.length)return res.status(409).json({error:'This service listing has incompatible delivery and operating settings. The provider must correct the listing before taking bookings.'});const preferredStreamId=clean(req.body?.preferredStreamId,120);if(preferredStreamId){const selected=eligibleStreams(item).find(s=>String(s.id)===preferredStreamId);const check=streamCanTake(selected,neededAt,serviceMinutes(item),Number(item.turnaroundMinutes||0),null);if(!check.ok)return res.status(409).json({error:selected?check.reason:'Selected stream is not available for this listing.'});}const tp65Reschedule=globalThis.__tp65RescheduleCheck?globalThis.__tp65RescheduleCheck(req,item,neededAt):{ok:true};if(tp65Reschedule.error)return res.status(tp65Reschedule.code||409).json({error:tp65Reschedule.error});const b={id:uuid(),itemCode:String(item.code),itemTitle:item.title,buyerPhone:req.user.phone,providerPhone:item.sellerPhone,neededAt,location,scope,clientLocationPin,durationMinutes:serviceMinutes(item),durationHours:serviceMinutes(item)/60,requestedDurationMinutes:serviceMinutes(item),turnaroundMinutes:Number(item.turnaroundMinutes||0),availabilityMode:availabilityMode(item),allowedFulfilmentMethods,fulfilmentMethod:allowedFulfilmentMethods.length===1?allowedFulfilmentMethods[0]:null,fulfilmentLocation:allowedFulfilmentMethods.length===1?fulfilmentLocationFor(item,{location},allowedFulfilmentMethods[0]):null,fulfilmentPin:allowedFulfilmentMethods.length===1?fulfilmentPinFor(item,{location,clientLocationPin},allowedFulfilmentMethods[0]):null,fulfilmentSelectedBy:allowedFulfilmentMethods.length===1?'system':null,fulfilmentAgreedAt:null,status:PENDING,queueSequence:nextProviderQueueSequence(item.sellerPhone),reservationExpiresAt:null,createdAt:nowIso(),updatedAt:nowIso(),reviewWindowStartedAt:null,responseDueAt:null,timedOutAt:null,proposedStartAt:null,agreedPrice:null,providerNote:'',preferredStreamId:preferredStreamId||null,preferredStreamName:preferredStreamId?tp74Label(streamById(preferredStreamId)):null,streamId:null,streamName:null,history:[{at:nowIso(),actor:'buyer',action:'booking_requested'}]};if(tp65Reschedule.parent){b.rescheduledFromBookingId=String(tp65Reschedule.parent.serviceBookingId||tp65Reschedule.parent.id);} saveRequestForBooking(b,item);bookings.push(b);await persist('booking',b);if(tp65Reschedule.parent)await globalThis.__tp65RescheduleFinish(tp65Reschedule.parent,b);prune();logAudit(req,'service_booking_requested',{bookingId:b.id,itemCode:item.code,providerPhone:item.sellerPhone});b.queuePosition=queuePosition(b);b.queueLimit=tp74QueueLimit(b.providerPhone);res.status(201).json({ok:true,booking:b,availability:snapshot(item)});});

  app.post('/api/services/bookings/:id/respond',requireAuth,async(req,res)=>{try{await load();}catch(err){return res.status(503).json({error:'Service scheduling is unavailable. Please retry.'});}prune();const b=bookings.find(x=>String(x.id)===String(req.params.id));if(!b)return res.status(404).json({error:'Booking not found.'});const item=itemByCode(b.itemCode);if(tp73Busy.has(String(b.providerPhone)))return res.status(409).json({error:'The provider is updating stream capacity. Retry shortly.'});if(!tpRequestPhoneMatches(req.user.phone,b.providerPhone)&&req.user.role!=='admin')return res.status(403).json({error:'Only the service provider can respond.'});if(lower(b.status)!==PENDING)return res.status(409).json({error:'This enquiry is no longer awaiting a provider response.'});if(queuePosition(b)>tp74QueueLimit(b.providerPhone))return res.status(409).json({error:'This enquiry is waiting to enter the active provider queue.'});const action=lower(req.body&&req.body.action),note=clean(req.body&&req.body.note,300);if(action==='decline'){if(note.length<3)return res.status(400).json({error:'Enter a clear reason for declining.'});b.status='declined';b.providerNote=note;updateLinkedRequest(b,'decline');}else if(action==='accept'||action==='revise'){const startAt=normalizeServiceDate(req.body&&req.body.proposedStartAt),price=Number(req.body&&req.body.agreedPrice);if(!startAt||!Number.isFinite(serviceDateMs(startAt))||serviceDateMs(startAt)<=Date.now())return res.status(400).json({error:'Choose a valid future service date and time.'});const startPolicy=initialStartAdjustmentPolicy(b,startAt);if(!startPolicy.withinLimit)return res.status(400).json({error:`The provider may adjust the client's requested start time by no more than ${startPolicy.maxAdjustmentMinutes} minute(s), which is 20% of the ${startPolicy.baselineDurationMinutes}-minute service duration originally requested, capped at 60 minutes. Choose a time between ${startPolicy.minStartAt} and ${startPolicy.maxStartAt}, or decline and ask the client to submit a new time request.`});if(!Number.isFinite(price)||price<=0)return res.status(400).json({error:'Enter a valid service price greater than zero.'});if(note.length<3)return res.status(400).json({error:'Enter a short message for the potential client.'});b.proposedStartAt=startAt;b.startAdjustmentMinutes=startPolicy.adjustmentMinutes;b.startAdjustmentLimitMinutes=startPolicy.maxAdjustmentMinutes;b.agreedPrice=price;b.providerNote=note;const proposedDurationMinutes=Number(req.body&&req.body.durationMinutes||((req.body&&req.body.durationHours||b.durationHours||serviceHours(item))*60));if(!Number.isFinite(proposedDurationMinutes)||proposedDurationMinutes<15||proposedDurationMinutes>43200)return res.status(400).json({error:'Estimated service duration must be between 15 minutes and 30 days.'});b.durationMinutes=Math.round(proposedDurationMinutes);b.durationHours=b.durationMinutes/60;b.availabilityMode=modeForMinutes(b.durationMinutes);b.allowedFulfilmentMethods=serviceFulfilmentCapabilities(item);if(!b.allowedFulfilmentMethods.length)return res.status(409).json({error:'This listing has no valid service fulfilment method. Correct the service delivery/operating settings first.'});if(b.fulfilmentMethod&&!b.allowedFulfilmentMethods.includes(lower(b.fulfilmentMethod))){b.fulfilmentMethod=null;b.fulfilmentLocation=null;b.fulfilmentSelectedBy=null;b.fulfilmentAgreedAt=null;}if(!b.fulfilmentMethod&&b.allowedFulfilmentMethods.length===1){b.fulfilmentMethod=b.allowedFulfilmentMethods[0];b.fulfilmentSelectedBy='system';b.fulfilmentLocation=fulfilmentLocationFor(item,b,b.fulfilmentMethod);b.fulfilmentPin=fulfilmentPinFor(item,b,b.fulfilmentMethod);}const chosen=selectStreamForBooking(item,b,clean(req.body&&req.body.streamId,120)||b.preferredStreamId||null);if(chosen.error)return res.status(409).json({error:chosen.error});b.streamId=chosen.stream.id;b.streamName=tp74Label(chosen.stream);b.status='awaiting_buyer';b.reservationExpiresAt=null;updateLinkedRequest(b,'proposal');}else return res.status(400).json({error:'Choose accept, revise or decline.'});b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'provider',action,note:b.providerNote,streamId:b.streamId||null,requestedStartAt:b.neededAt||null,proposedStartAt:b.proposedStartAt||null,startAdjustmentMinutes:b.startAdjustmentMinutes||0,startAdjustmentLimitMinutes:b.startAdjustmentLimitMinutes||initialStartAdjustmentPolicy(b,b.proposedStartAt||b.neededAt).maxAdjustmentMinutes});await persist('booking',b);res.json({ok:true,booking:b,availability:snapshot(item)});});

  app.post('/api/services/bookings/:id/buyer-response',requireAuth,async(req,res)=>{try{await load();}catch(err){return res.status(503).json({error:'Service scheduling is unavailable. Please retry.'});}prune();const b=bookings.find(x=>String(x.id)===String(req.params.id));if(!b)return res.status(404).json({error:'Booking not found.'});if(!tpRequestPhoneMatches(req.user.phone,b.buyerPhone)&&req.user.role!=='admin')return res.status(403).json({error:'Only the requesting buyer can respond.'});const action=lower(req.body&&req.body.action);if(action==='accept'&&tp73Busy.has(String(b.providerPhone)))return res.status(409).json({error:'The provider is updating stream capacity. Retry shortly.'});if(lower(b.status)==='awaiting_buyer'){
      if(action==='accept'){const tp66Start=serviceDateMs(b.proposedStartAt||b.neededAt);if(!Number.isFinite(tp66Start)||tp66Start<=Date.now())return res.status(409).json({error:'The proposed service start time has passed. Decline these terms and request a new time.'});const item=itemByCode(b.itemCode),s=streamById(b.streamId),allowed=serviceFulfilmentCapabilities(item);const submittedPin=normalizeLocationPin(req.body&&(req.body.serviceLocationPin||req.body.clientLocationPin),'client_gps');if(submittedPin)b.clientLocationPin=submittedPin;let method=lower(req.body&&req.body.fulfilmentMethod||b.fulfilmentMethod||'');if(!method&&allowed.length===1){method=allowed[0];b.fulfilmentSelectedBy='system';}else if(!method&&allowed.length>1)return res.status(400).json({error:'Choose how the service will be fulfilled before accepting the terms.'});if(!allowed.includes(method))return res.status(400).json({error:'That service fulfilment method is not available for this provider.'});const check=eligibleStreams(item).some(x=>String(x.id)===String(b.streamId))?streamCanTake(s,b.proposedStartAt,bookingDurationMinutes(b),b.turnaroundMinutes,b.id):{ok:false,reason:"The proposed stream is no longer assigned to this listing."};if(!check.ok)return res.status(409).json({error:`Those terms can no longer be reserved: ${check.reason}`});b.allowedFulfilmentMethods=allowed;b.fulfilmentMethod=method;b.fulfilmentLocation=fulfilmentLocationFor(item,b,method);b.fulfilmentPin=fulfilmentPinFor(item,b,method);b.fulfilmentSelectedBy=b.fulfilmentSelectedBy||'buyer';b.fulfilmentAgreedAt=nowIso();b.status='agreement_ready';b.agreedAt=b.fulfilmentAgreedAt;b.startGraceEndsAt=iso(tp66Start+startGraceMs(b));b.reservationExpiresAt=iso(Date.now()+AGREEMENT_SLOT_RESERVATION_MS);updateLinkedRequest(b,'accept');}else if(action==='decline'){b.status='cancelled';b.reservationExpiresAt=null;updateLinkedRequest(b,'decline');}else return res.status(400).json({error:'Choose accept or decline.'});
    } else if(lower(b.status)==='agreement_ready' && action==='set_fulfilment'){
      const item=itemByCode(b.itemCode),allowed=serviceFulfilmentCapabilities(item),method=lower(req.body&&req.body.fulfilmentMethod||'');const submittedPin=normalizeLocationPin(req.body&&(req.body.serviceLocationPin||req.body.clientLocationPin),'client_gps');if(submittedPin)b.clientLocationPin=submittedPin;if(!allowed.includes(method))return res.status(400).json({error:'Choose an available service fulfilment method.'});b.allowedFulfilmentMethods=allowed;b.fulfilmentMethod=method;b.fulfilmentLocation=fulfilmentLocationFor(item,b,method);b.fulfilmentPin=fulfilmentPinFor(item,b,method);b.fulfilmentSelectedBy='buyer';b.fulfilmentAgreedAt=nowIso();updateLinkedRequest(b,'accept');
    } else if(lower(b.status)==='reschedule_pending_client'){
      const paidTx=txFor(b);if(b.disputeActive||paidTx&&(paidTx.disputeActive||lower(paidTx.status)==='disputed'))return res.status(409).json({error:'Service actions are paused while the issue is under review.'});
      if(action==='accept_reschedule'){const s=streamById(b.streamId);const check=streamCanTake(s,b.proposedRescheduleAt,bookingDurationMinutes(b),b.turnaroundMinutes,b.id);if(!check.ok)return res.status(409).json({error:check.reason});const rescheduleReason=b.rescheduleReason;b.previousStartAt=b.proposedStartAt;b.proposedStartAt=b.proposedRescheduleAt;b.proposedRescheduleAt=null;b.rescheduleProposedBy=null;b.clientReadyAt=null;b.providerStartDeadline=null;b.startGraceEndsAt=null;b.startWindowExpiredAt=null;b.startExpiryReason=null;b.buyerRescheduleRequestedAt=null;if(rescheduleReason==='payment_missed'){b.status='agreement_ready';b.reservationExpiresAt=iso(Date.now()+AGREEMENT_SLOT_RESERVATION_MS);b.paymentDueAt=null;b.transactionId=null;b.rescheduleReason=null;updateLinkedRequest(b,'accept');bookingHistory(b).push({at:nowIso(),actor:'buyer',action:'payment_missed_reschedule_accepted'});}else if(rescheduleReason==='missed_start'){b.status='booked';b.rescheduleReason=null;b.startGraceEndsAt=iso(startWindowDeadlineMs(b));if(b.providerDefaultedAt){b.lastProviderDefaultedAt=b.providerDefaultedAt;b.providerDefaultedAt=null;}updateLinkedRequest(b,'paid_reschedule_confirmed');bookingHistory(b).push({at:nowIso(),actor:'buyer',action:'missed_start_reschedule_accepted',newStartAt:b.proposedStartAt});}else{b.providerPostponements=Number(b.providerPostponements||0)+1;b.status='booked';b.startGraceEndsAt=iso(startWindowDeadlineMs(b));bookingHistory(b).push({at:nowIso(),actor:'buyer',action:'provider_reschedule_accepted'});}}else if(action==='decline_reschedule'){const rescheduleReason=b.rescheduleReason;b.proposedRescheduleAt=null;b.rescheduleProposedBy=null;if(rescheduleReason==='payment_missed'){b.status='reschedule_required_payment';bookingHistory(b).push({at:nowIso(),actor:'buyer',action:'payment_missed_reschedule_declined'});}else if(rescheduleReason==='missed_start'){b.status='start_window_expired';b.rescheduleReason=null;bookingHistory(b).push({at:nowIso(),actor:'buyer',action:'missed_start_reschedule_declined'});}else{b.status=serviceDateMs(b.proposedStartAt)<=Date.now()?'awaiting_client_start':'booked';bookingHistory(b).push({at:nowIso(),actor:'buyer',action:'provider_reschedule_declined'});}}else return res.status(400).json({error:'Choose accept_reschedule or decline_reschedule.'});
    } else return res.status(409).json({error:'No buyer response is required for this booking.'});b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'buyer',action});const tx=syncTx(b);await persist('booking',b);res.json({ok:true,booking:b,transaction:tx?{...tx,serviceDelivery:globalThis.__tp68DeliveryView(tx)}:null,availability:snapshot(itemByCode(b.itemCode))});});

  app.post('/api/services/bookings/:id/status',requireAuth,async(req,res)=>{try{await load();}catch(err){return res.status(503).json({error:'Service scheduling is unavailable. Please retry.'});}prune();const b=bookings.find(x=>String(x.id)===String(req.params.id));if(!b)return res.status(404).json({error:'Booking not found.'});const action=lower(req.body&&req.body.action||req.body&&req.body.status),isBuyer=tpRequestPhoneMatches(req.user.phone,b.buyerPhone)&&req.user.role==='buyer',isProvider=tpRequestPhoneMatches(req.user.phone,b.providerPhone)&&req.user.role==='seller',isAdmin=req.user.role==='admin';const st=lower(b.status),tx=txFor(b);if(b.disputeActive||tx&&(tx.disputeActive||lower(tx.status)==='disputed'))return res.status(409).json({error:'Service actions are paused while the issue is under review.'});
    if(['client_ready','provider_start','provider_delivered','client_completed','extension_propose','extension_accept','extension_decline','extension_cancel','extension_pay','extension_recheck','extension_payment_cancel','extension_settlement_review','extension_review_now'].includes(action)&&(!tx||lower(tx.paymentStatus)!=='paid'||b.servicePaymentReviewRequired||b.paymentVerificationRequired||['cancelled','canceled','refunded','partially_refunded','completed','released','settled','failed'].includes(lower(tx.status))||!globalThis.__tp68DeliveryView(tx).verified))return res.status(409).json({error:'A verified, active protected payment is required for service delivery.'});
    if(ov71Busy.has(b.id))return res.status(409).json({error:'Extension payment verification is in progress. Try again shortly.'});
    if(['extension_pay','extension_recheck','extension_payment_cancel'].includes(action)){
      if(!isBuyer)return res.status(403).json({error:'Only the client can manage the additional payment.'});
      const q=b.overrun70?.pending;
      try{
        if(action==='extension_pay')await ov71Pay(b,tx,req.body||{},'buyer');
        else if(!q||q.id!==String(req.body?.proposalId||''))throw Error('Extension proposal changed. Refresh the transaction.');
        else if(action==='extension_recheck'){if(!q.collection)throw Error('No additional payment reference exists.');await ov71Check(b,tx,q,true);}
        else {if(q.status!=='awaiting_payment'||q.collection)throw Error('An initiated payment cannot be cancelled; re-check or request review.');q.status='withdrawn_before_payment';b.overrun70.extensions.push(q);b.overrun70.pending=null;ov70Event(b,'extension_cancelled_before_payment');}
      }catch(err){return res.status(409).json({error:err.message});}
    } else if(['extension_propose','extension_accept','extension_decline','extension_cancel'].includes(action)){
      if(!isBuyer&&!isProvider)return res.status(403).json({error:'Only the assigned service parties can negotiate an extension.'});
      try{ov70Action(b,tx,action,req.body||{},isBuyer?'buyer':'provider');}catch(err){return res.status(409).json({error:err.message});}
    } else if(action==='extension_review_now'){
      if((!isBuyer&&!isProvider)||st!=='service_stale'||!b.overrun70)return res.status(409).json({error:'Only the parties to a stale service can request immediate review.'});
      ov70Refer(b,tx,'service_stale_party_requested_review',Date.now());
    } else if(action==='extension_settlement_review'){
      if(!isBuyer||st!=='ready_for_release'||!b.overrun70?.settlementReviewRequired||!b.clientRatingSubmittedAt)return res.status(409).json({error:'The rated service must be ready for adjusted settlement review.'});
      ov70Refer(b,tx,'service_adjusted_settlement',Date.now());
    } else if(action==='client_ready'){
      if(!isBuyer&&!isAdmin)return res.status(403).json({error:'Only the client can confirm readiness.'});if(st!=='awaiting_client_start')return res.status(409).json({error:st==='booked'?'The agreed service start time has not arrived yet.':st==='start_window_expired'?'The agreed start window expired. Reschedule or cancel/request resolution.':'This booking is not awaiting client readiness.'});const scheduled=serviceDateMs(b.proposedStartAt||b.neededAt||'');if(!Number.isFinite(scheduled)||Date.now()+5000<scheduled)return res.status(409).json({error:'The agreed service start time has not arrived yet.'});const startDeadline=startWindowDeadlineMs(b);if(Number.isFinite(startDeadline)&&Date.now()>startDeadline)return res.status(409).json({error:'The agreed start window expired. Reschedule or cancel/request resolution.'});b.startGraceEndsAt=Number.isFinite(startDeadline)?iso(startDeadline):b.startGraceEndsAt;b.clientReadyAt=nowIso();b.providerStartDeadline=Number.isFinite(startDeadline)?iso(startDeadline):null;b.status='awaiting_provider_start';bookingHistory(b).push({at:b.clientReadyAt,actor:'buyer',action:'client_ready',sharedStartDeadline:b.providerStartDeadline});
    } else if(action==='provider_start'){
      if(!isProvider&&!isAdmin)return res.status(403).json({error:'Only the assigned service provider can start service delivery.'});if(st!=='awaiting_provider_start')return res.status(409).json({error:st==='start_window_expired'?'The agreed start window expired. Reschedule or cancel/request resolution.':'The client must first confirm that the service can start.'});const startDeadline=startWindowDeadlineMs(b);if(Number.isFinite(startDeadline)&&Date.now()>startDeadline)return res.status(409).json({error:'The agreed start window expired. Reschedule or cancel/request resolution.'});const actualNow=Date.now();if(!ov70Capacity(b,actualNow,actualNow+bookingDurationMs(b)+completionGraceMs(b)))return res.status(409).json({error:'Starting now would overlap a reserved service window including the free grace period. Propose a new start or contact support.'});b.actualStartedAt=iso(actualNow);b.expectedCompletionAt=iso(Date.parse(b.actualStartedAt)+bookingDurationMs(b));b.completionEligibleAt=iso(Date.parse(b.actualStartedAt)+bookingDurationMs(b)*.70);b.completionGraceEndsAt=iso(Date.parse(b.expectedCompletionAt)+completionGraceMs(b));b.completionOverdueAt=null;b.status='in_progress';ov70Init(b,Date.now());if(tx){tx.liveLocation=null;tx.liveLocationStoppedAt=b.actualStartedAt;}bookingHistory(b).push({at:b.actualStartedAt,actor:'provider',action:'service_started'});
    } else if(action==='provider_delivered'){
      if(!isProvider&&!isAdmin)return res.status(403).json({error:'Only the assigned service provider can mark the service delivered.'});if(!['in_progress','completion_overdue','service_stale'].includes(st))return res.status(409).json({error:'Service delivery has not been started.'});if(b.overrun70?.pending)return res.status(409).json({error:'Withdraw or decline the pending extension before declaring completion.'});if(!Number.isFinite(Date.parse(b.completionEligibleAt||''))||Date.now()<Date.parse(b.completionEligibleAt))return res.status(409).json({error:'Service delivered can be confirmed only after at least 70% of the estimated service duration has elapsed.'});b.providerDeliveredAt=nowIso();b.buyerReviewDueAt=iso(Date.now()+DELIVERY_REVIEW_MS);b.status='provider_delivered';bookingHistory(b).push({at:b.providerDeliveredAt,actor:'provider',action:'service_delivered'});
    } else if(action==='client_completed'){
      if(!isBuyer&&!isAdmin)return res.status(403).json({error:'Only the client can confirm service completion.'});if(st!=='provider_delivered')return res.status(409).json({error:'The provider has not yet marked the service delivered.'});b.clientCompletedAt=nowIso();b.status='awaiting_rating';bookingHistory(b).push({at:b.clientCompletedAt,actor:'buyer',action:'service_completion_confirmed'});if(tx){tx.status='delivered';tx.deliveredAt=b.clientCompletedAt;}
    } else if(action==='buyer_request_reschedule'||action==='buyer_propose_reschedule'||action==='buyer_counter_reschedule'){
      if(!isBuyer&&!isAdmin)return res.status(403).json({error:'Only the client can propose a replacement service time.'});if(!['start_window_expired','reschedule_pending_client'].includes(st))return res.status(409).json({error:'A replacement time can be proposed only after the start window expires or while reviewing the provider’s proposal.'});const newStart=normalizeServiceDate(req.body&&req.body.newStartAt);if(!newStart||!Number.isFinite(serviceDateMs(newStart))||serviceDateMs(newStart)<=Date.now())return res.status(400).json({error:'Choose a valid future replacement time.'});const s=streamById(b.streamId),check=streamCanTake(s,newStart,bookingDurationMinutes(b),b.turnaroundMinutes,b.id);if(!check.ok)return res.status(409).json({error:check.reason});b.buyerRescheduleRequestedAt=nowIso();b.proposedRescheduleAt=newStart;b.rescheduleRequestedAt=b.buyerRescheduleRequestedAt;b.rescheduleReason=(st==='reschedule_pending_client'&&b.rescheduleReason)?b.rescheduleReason:'missed_start';b.rescheduleProposedBy='buyer';b.status='reschedule_pending_provider';bookingHistory(b).push({at:b.rescheduleRequestedAt,actor:'buyer',action:st==='reschedule_pending_client'?'buyer_counter_reschedule_proposed':'buyer_reschedule_proposed_after_missed_start',newStartAt:newStart});updateLinkedRequest(b,'buyer_reschedule_proposed');
    } else if(action==='provider_accept_reschedule'){
      if(!isProvider&&!isAdmin)return res.status(403).json({error:'Only the provider can accept the customer’s proposed time.'});if(st!=='reschedule_pending_provider'||!b.proposedRescheduleAt)return res.status(409).json({error:'There is no customer-proposed replacement time awaiting provider approval.'});const newStart=normalizeServiceDate(b.proposedRescheduleAt);const s=streamById(b.streamId),check=streamCanTake(s,newStart,bookingDurationMinutes(b),b.turnaroundMinutes,b.id);if(!check.ok)return res.status(409).json({error:check.reason});const rescheduleReason=b.rescheduleReason;b.previousStartAt=b.proposedStartAt;b.proposedStartAt=newStart;b.proposedRescheduleAt=null;b.rescheduleProposedBy=null;b.clientReadyAt=null;b.providerStartDeadline=null;b.startGraceEndsAt=null;b.startWindowExpiredAt=null;b.startExpiryReason=null;b.buyerRescheduleRequestedAt=null;if(rescheduleReason==='payment_missed'){b.status='agreement_ready';b.reservationExpiresAt=iso(Date.now()+AGREEMENT_SLOT_RESERVATION_MS);b.paymentDueAt=null;b.transactionId=null;b.rescheduleReason=null;updateLinkedRequest(b,'accept');bookingHistory(b).push({at:nowIso(),actor:'provider',action:'buyer_payment_missed_reschedule_accepted',newStartAt:b.proposedStartAt});}else{b.status='booked';b.rescheduleReason=null;b.startGraceEndsAt=iso(startWindowDeadlineMs(b));if(b.providerDefaultedAt){b.lastProviderDefaultedAt=b.providerDefaultedAt;b.providerDefaultedAt=null;}updateLinkedRequest(b,'paid_reschedule_confirmed');bookingHistory(b).push({at:nowIso(),actor:'provider',action:'buyer_reschedule_accepted',newStartAt:b.proposedStartAt});}
    } else if(action==='provider_decline_reschedule'){
      if(!isProvider&&!isAdmin)return res.status(403).json({error:'Only the provider can decline the customer’s proposed time.'});if(st!=='reschedule_pending_provider')return res.status(409).json({error:'There is no customer-proposed time awaiting provider response.'});b.proposedRescheduleAt=null;b.rescheduleProposedBy=null;b.status='start_window_expired';b.rescheduleReason='missed_start';updateLinkedRequest(b,'start_window_expired');bookingHistory(b).push({at:nowIso(),actor:'provider',action:'buyer_reschedule_declined'});
    } else if(action==='request_reschedule'){
      if(!isProvider&&!isAdmin)return res.status(403).json({error:'Only the provider can propose a replacement time.'});if(!['booked','awaiting_client_start','awaiting_provider_start','reschedule_required_payment','start_window_expired','reschedule_pending_provider'].includes(st))return res.status(409).json({error:'This booking can no longer be rescheduled from the provider console.'});const paymentMissed=st==='reschedule_required_payment',missedStart=['start_window_expired','reschedule_pending_provider','awaiting_provider_start'].includes(st);const newStart=normalizeServiceDate(req.body&&req.body.newStartAt);if(!newStart||!Number.isFinite(serviceDateMs(newStart))||serviceDateMs(newStart)<=Date.now())return res.status(400).json({error:'Choose a valid future replacement time.'});const s=streamById(b.streamId),check=streamCanTake(s,newStart,bookingDurationMinutes(b),b.turnaroundMinutes,b.id);if(!check.ok)return res.status(409).json({error:check.reason});b.proposedRescheduleAt=newStart;b.rescheduleRequestedAt=nowIso();b.rescheduleReason=paymentMissed?'payment_missed':(missedStart?'missed_start':(b.rescheduleReason||'provider_request'));b.rescheduleProposedBy='provider';b.status='reschedule_pending_client';updateLinkedRequest(b,'provider_reschedule_proposed');bookingHistory(b).push({at:b.rescheduleRequestedAt,actor:'provider',action:paymentMissed?'payment_missed_reschedule_proposed':(missedStart?'missed_start_reschedule_proposed':'reschedule_requested'),newStartAt:newStart});
    } else return res.status(400).json({error:'That service action is not available.'});b.updatedAt=nowIso();syncTx(b);if(tx&&dbEnabled())dbUpsertTransaction(tx).catch(()=>{});await persist('booking',b);res.json({ok:true,booking:b,transaction:tx?{...tx,serviceDelivery:globalThis.__tp68DeliveryView(tx)}:null,availability:snapshot(itemByCode(b.itemCode))});});

  app.post('/api/services/bookings/:id/rating',requireAuth,async(req,res)=>{try{await load();}catch(err){return res.status(503).json({error:'Service scheduling is unavailable. Please retry.'});}prune();const b=bookings.find(x=>String(x.id)===String(req.params.id));if(!b)return res.status(404).json({error:'Booking not found.'});if(!tpRequestPhoneMatches(req.user.phone,b.buyerPhone)&&req.user.role!=='admin')return res.status(403).json({error:'Only the client can rate this service.'});const ratingTx=txFor(b);if(!ratingTx||lower(ratingTx.paymentStatus)!=='paid'||b.disputeActive||ratingTx.disputeActive||lower(ratingTx.status)!=='delivered'||b.servicePaymentReviewRequired||b.paymentVerificationRequired)return res.status(409).json({error:'Service rating requires an active, confirmed and undisputed service transaction.'});if(lower(b.status)!=='awaiting_rating')return res.status(409).json({error:'This booking is not awaiting a service rating.'});if(b.clientRatingSubmittedAt)return res.status(409).json({error:'This service has already been rated.'});const quality=Number(req.body&&req.body.quality),professionalism=Number(req.body&&req.body.professionalism||quality);if(![1,2,3,4,5].includes(quality)||![1,2,3,4,5].includes(professionalism))return res.status(400).json({error:'Choose a quality and professionalism rating from 1 to 5.'});b.clientRating={quality,professionalism,wouldUseAgain:req.body&&req.body.wouldUseAgain!==false,comment:clean(req.body&&req.body.comment,500),submittedAt:nowIso()};b.clientRatingSubmittedAt=b.clientRating.submittedAt;const scored=scoreBooking(b,b.clientRating);b.status='ready_for_release';b.updatedAt=nowIso();bookingHistory(b).push({at:b.updatedAt,actor:'buyer',action:'service_rated',quality,professionalism,scoreDelta:scored.delta});const tx=syncTx(b);if(tx){tx.serviceClientRatingSubmittedAt=b.clientRatingSubmittedAt;tx.serviceReliabilityAdjustment=scored.delta;tx.serviceReliabilityScoreAfter=scored.stream.points;if(dbEnabled())dbUpsertTransaction(tx).catch(()=>{});}await persist('booking',b);logAudit(req,'service_rating_submitted',{bookingId:b.id,streamId:b.streamId,quality,delta:scored.delta,scoreAfter:scored.stream.points});res.json({ok:true,booking:b,transaction:tx?{...tx,serviceDelivery:globalThis.__tp68DeliveryView(tx)}:null,reliability:scored,providerReliability:providerReliability(b.providerPhone)});});

  load().catch(e=>console.error('[service-engine-v2] initial load failed:',e&&e.message?e.message:e));
  console.log('[TutoPay] Service Engine v2 loaded');
})();

/* ===== Seller share-link conversion tracking =====
   Records a small, non-financial acquisition funnel without changing catalogue,
   request, authentication, payment or dispute decisions.
*/
(() => {
  const memoryEvents = globalThis.__tpShareLinkEvents || (globalThis.__tpShareLinkEvents = []);
  const allowedTypes = new Set(['link_view','signup_started','authenticated_return','request_sent']);
  let storeReady = false;
  const clean = (value, max=180) => String(value == null ? '' : value).trim().slice(0, max);
  const phone = value => clean(value, 40).replace(/\s+/g, '');
  const role = req => clean(req && req.user && req.user.role, 40).toLowerCase();
  const requireShareAnalyticsStaff = (req,res,next) =>
    (role(req)==='admin' || isInternalStaffRole(role(req))) ? next() : res.status(403).json({ error:'Internal staff access required.' });

  async function ensureStore(){
    if (!dbEnabled() || !_pgPool) return false;
    if (storeReady) return true;
    await _pgPool.query(`
      CREATE TABLE IF NOT EXISTS tutopay_share_link_events (
        id TEXT PRIMARY KEY,
        event_key TEXT UNIQUE,
        event_type TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        data JSONB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS tutopay_share_link_events_type_idx ON tutopay_share_link_events(event_type);
      CREATE INDEX IF NOT EXISTS tutopay_share_link_events_created_idx ON tutopay_share_link_events(created_at);
    `);
    storeReady = true;
    return true;
  }

  async function saveEvent(event){
    try {
      if (await ensureStore()) {
        const result = await _pgPool.query(
          `INSERT INTO tutopay_share_link_events(id,event_key,event_type,created_at,data)
           VALUES($1,$2,$3,$4,$5::jsonb)
           ON CONFLICT(event_key) DO NOTHING
           RETURNING id`,
          [event.id,event.eventKey,event.eventType,new Date(event.createdAt),JSON.stringify(event)]
        );
        return result.rowCount > 0;
      }
    } catch(error) {
      console.warn('[share-links] database unavailable; using memory fallback:',error&&error.message?error.message:error);
    }
    if (memoryEvents.some(row=>row.eventKey===event.eventKey)) return false;
    memoryEvents.push(event);
    if (memoryEvents.length > 10000) memoryEvents.splice(0,memoryEvents.length-10000);
    return true;
  }

  async function listEvents(limit=10000){
    try {
      if (await ensureStore()) {
        const result = await _pgPool.query(
          `SELECT data FROM tutopay_share_link_events ORDER BY created_at DESC LIMIT $1`,
          [Math.max(1,Math.min(20000,Number(limit)||10000))]
        );
        return result.rows.map(row=>row.data);
      }
    } catch(error) {
      console.warn('[share-links] analytics database unavailable; using memory fallback:',error&&error.message?error.message:error);
    }
    return memoryEvents.slice().reverse().slice(0,limit);
  }

  function eventFrom(req, authenticated){
    const body=req.body||{};
    const eventType=clean(body.eventType,40).toLowerCase();
    if(!allowedTypes.has(eventType)) return { error:'Invalid share-link event.' };
    const sessionKey=clean(body.sessionKey,120);
    const itemCode=clean(body.itemCode,100);
    const sellerPhone=phone(body.sellerPhone);
    if(!sessionKey || (!itemCode && !sellerPhone)) return { error:'Missing share-link context.' };
    const actorPhone=authenticated ? phone(req.user&&req.user.phone) : '';
    const eventKey=crypto.createHash('sha256').update([sessionKey,eventType,itemCode,sellerPhone,actorPhone].join('|')).digest('hex');
    return {
      id:uuid(), eventKey, eventType, itemCode, sellerPhone,
      source:clean(body.source||body.ref||'seller_share',80),
      actorPhone, actorRole:authenticated?role(req):'guest',
      createdAt:nowIso()
    };
  }

  async function acceptEvent(req,res,authenticated){
    try{
      const event=eventFrom(req,authenticated);
      if(event.error) return res.status(400).json({ error:event.error });
      if(!authenticated && !['link_view','signup_started'].includes(event.eventType)) return res.status(403).json({ error:'Authentication required for this event.' });
      const created=await saveEvent(event);
      res.json({ ok:true, recorded:created });
    }catch(error){
      console.error('[share-links] event save failed:',error&&error.message?error.message:error);
      res.status(500).json({ error:'Could not record share-link activity.' });
    }
  }

  app.post('/api/public/share-link-events',(req,res)=>acceptEvent(req,res,false));
  app.post('/api/share-link-events',requireAuth,(req,res)=>acceptEvent(req,res,true));

  function linkedTransactionOutcomes(events){
    const requestEvents=events.filter(row=>row.eventType==='request_sent' && row.actorPhone);
    const usedTxIds=new Set();
    const rows=[];
    const txTime=tx=>new Date(tx.createdAt||tx.startedAt||tx.updatedAt||0).getTime()||0;
    const eventTime=row=>new Date(row.createdAt||0).getTime()||0;
    requestEvents.slice().sort((a,b)=>eventTime(a)-eventTime(b)).forEach(event=>{
      const match=(Array.isArray(transactions)?transactions:[])
        .filter(tx=>{
          if(usedTxIds.has(String(tx.id||''))) return false;
          const buyer=phone(tx.buyerPhone||tx.fromPhone);
          const seller=phone(tx.sellerPhone||tx.toPhone);
          const code=clean(tx.itemCode||tx.code||(tx.itemSnapshot&&tx.itemSnapshot.code),100);
          if(buyer!==phone(event.actorPhone) || seller!==phone(event.sellerPhone)) return false;
          if(event.itemCode && code!==clean(event.itemCode,100)) return false;
          return txTime(tx) >= Math.max(0,eventTime(event)-300000);
        })
        .sort((a,b)=>txTime(a)-txTime(b))[0];
      if(!match) return;
      usedTxIds.add(String(match.id||''));
      const status=clean(match.status,60).toLowerCase();
      const paymentStatus=clean(match.paymentStatus,60).toLowerCase();
      const paid=!!match.paidAt || ['paid','successful','success','completed'].includes(paymentStatus);
      const completed=!!match.completedAt || ['completed','complete','released','successful','success'].includes(status);
      const disputed=!!match.disputeActive || ['disputed','under_review','case_open'].includes(status);
      rows.push({
        eventKey:event.eventKey, requestAt:event.createdAt, txId:clean(match.id,120),
        itemCode:clean(match.itemCode||match.code||(match.itemSnapshot&&match.itemSnapshot.code),100),
        buyerPhone:phone(match.buyerPhone||match.fromPhone), sellerPhone:phone(match.sellerPhone||match.toPhone),
        amount:Number(match.amount||0)||0, currency:clean(match.currency||'ZMW',12),
        status:clean(match.status,60), paymentStatus:clean(match.paymentStatus,60),
        createdAt:match.createdAt||match.startedAt||'', paidAt:match.paidAt||'', completedAt:match.completedAt||'',
        paid, completed, disputed
      });
    });
    return rows;
  }

  app.get('/api/admin/pilot/share-analytics',requireAuth,requireShareAnalyticsStaff,async(req,res)=>{
    const events=await listEvents();
    const count=type=>events.filter(row=>row.eventType===type).length;
    const views=count('link_view'), signupStarts=count('signup_started'), authenticatedReturns=count('authenticated_return'), requests=count('request_sent');
    const pct=(value,total)=>total?Math.round(value*1000/total)/10:0;
    const outcomes=linkedTransactionOutcomes(events);
    const transactionsStarted=outcomes.length;
    const paidTransactions=outcomes.filter(row=>row.paid).length;
    const completedTransactions=outcomes.filter(row=>row.completed).length;
    const disputedTransactions=outcomes.filter(row=>row.disputed).length;
    const attributedValue=Math.round(outcomes.reduce((sum,row)=>sum+Number(row.amount||0),0)*100)/100;
    const completedValue=Math.round(outcomes.filter(row=>row.completed).reduce((sum,row)=>sum+Number(row.amount||0),0)*100)/100;
    const group=(field)=>{
      const map=new Map();
      events.forEach(row=>{const key=clean(row[field]||'unknown',100);if(key&&key!=='unknown')map.set(key,(map.get(key)||0)+1);});
      return Array.from(map.entries()).map(([key,value])=>({key,value})).sort((a,b)=>b.value-a.value).slice(0,10);
    };
    res.json({
      ok:true, generatedAt:nowIso(),
      funnel:{ views, signupStarts, authenticatedReturns, requests, signupStartRate:pct(signupStarts,views), authenticatedReturnRate:pct(authenticatedReturns,views), requestConversionRate:pct(requests,views) },
      outcomes:{ transactionsStarted, paidTransactions, completedTransactions, disputedTransactions, attributedValue, completedValue, transactionConversionRate:pct(transactionsStarted,views), completionConversionRate:pct(completedTransactions,views), requestToTransactionRate:pct(transactionsStarted,requests), currency:'ZMW' },
      topItems:group('itemCode'), topSellers:group('sellerPhone'),
      recentOutcomes:outcomes.slice().sort((a,b)=>String(b.createdAt||'').localeCompare(String(a.createdAt||''))).slice(0,30),
      recent:events.slice(0,30).map(row=>({eventType:row.eventType,itemCode:row.itemCode,sellerPhone:row.sellerPhone,source:row.source,actorRole:row.actorRole,createdAt:row.createdAt}))
    });
  });

  app.get('/api/admin/pilot/share-analytics.csv',requireAuth,requireShareAnalyticsStaff,async(req,res)=>{
    const events=await listEvents();
    const outcomeByKey=new Map(linkedTransactionOutcomes(events).map(row=>[row.eventKey,row]));
    const rows=[['time','event_type','item_code','seller_phone','source','actor_role','transaction_id','transaction_status','payment_status','amount_zmw','paid','completed','disputed']];
    events.forEach(row=>{const out=outcomeByKey.get(row.eventKey)||{};rows.push([row.createdAt,row.eventType,row.itemCode,row.sellerPhone,row.source,row.actorRole,out.txId||'',out.status||'',out.paymentStatus||'',out.amount||'',out.paid===true?'yes':out.paid===false?'no':'',out.completed===true?'yes':out.completed===false?'no':'',out.disputed===true?'yes':out.disputed===false?'no':'']);});
    const csvValue=value=>{const text=String(value==null?'':value);return /[",\n]/.test(text)?`"${text.replace(/"/g,'""')}"`:text;};
    res.setHeader('Content-Type','text/csv');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-share-link-conversions.csv"');
    res.end(rows.map(row=>row.map(csvValue).join(',')).join('\n'));
  });

  console.log('[TutoPay] Seller share-link conversion tracking loaded');
})();

/* ===== Pilot Evidence + Reporting Pack (read-only, isolated) ===== */
(() => {
  if (globalThis.__tpPilotEvidenceReportingPack) return;
  globalThis.__tpPilotEvidenceReportingPack = true;
  const clean = value => String(value == null ? '' : value).trim();
  const lower = value => clean(value).toLowerCase();
  const num = value => Number.isFinite(Number(value)) ? Number(value) : 0;
  const money = value => Math.round(num(value) * 100) / 100;
  const role = req => lower(req && req.user && req.user.role);
  const allowed = req => role(req) === 'admin' || isInternalStaffRole(role(req));
  const gate = (req,res,next) => allowed(req) ? next() : res.status(403).json({ error:'Internal staff access required.' });
  const terminal = new Set(['completed','released','refunded','rejected','cancelled','canceled','closed','resolved']);
  const completed = tx => ['completed','released','seller_paid','successful'].includes(lower(tx && tx.status)) ||
    lower(tx && tx.disbursement && tx.disbursement.status) === 'successful' || !!(tx && tx.completedAt);
  const issueRows = () => {
    const store = globalThis.__tpIssueCaseStore;
    return store && typeof store.values === 'function' ? Array.from(store.values()).filter(Boolean) : [];
  };
  const participantRows = () => Array.from(new Map((globalThis.__tpPilotParticipants || [])
    .filter(row => row && clean(row.phone))
    .map(row => [clean(row.phone), row])).values());

  function buildPack(req){
    const participants = participantRows();
    const participantPhones = new Set(participants.map(row => clean(row.phone)));
    const pilotTx = (transactions || []).filter(tx =>
      participantPhones.size === 0 ||
      participantPhones.has(clean(tx && tx.buyerPhone)) ||
      participantPhones.has(clean(tx && tx.sellerPhone))
    );
    const cases = issueRows().filter(row => !row.txId || pilotTx.some(tx => clean(tx.id) === clean(row.txId)));
    const feedback = (globalThis.__tpPilotFeedback || []).filter(Boolean);
    const paid = pilotTx.filter(tx => lower(tx.paymentStatus) === 'paid' || completed(tx));
    const completedTx = pilotTx.filter(completed);
    const openCases = cases.filter(row => !terminal.has(lower(row.status)));
    const evidenceFiles = pilotTx.reduce((sum,tx) => sum + (Array.isArray(tx.disputeDocs) ? tx.disputeDocs.length : 0), 0);
    const collectionMatched = paid.filter(tx => !!tx.collectionReconciled).length;
    const payoutApplicable = completedTx.filter(tx => ['successful'].includes(lower(tx && tx.disbursement && tx.disbursement.status)) ||
      ['completed','released','seller_paid'].includes(lower(tx && tx.status)));
    const payoutMatched = payoutApplicable.filter(tx => !!tx.payoutReconciled).length;
    const feedbackTx = new Set(feedback.map(row => clean(row.transactionId || row.txId)).filter(Boolean));
    pilotTx.forEach(tx => { if (Array.isArray(tx.trustRatings) && tx.trustRatings.length) feedbackTx.add(clean(tx.id)); });
    const totalValue = money(pilotTx.reduce((sum,tx) => sum + num(tx && tx.amount), 0));
    const disputeRate = pilotTx.length ? Math.round((cases.length / pilotTx.length) * 1000) / 10 : 0;
    const feedbackCoverage = completedTx.length ? Math.round(completedTx.filter(tx => feedbackTx.has(clean(tx.id))).length / completedTx.length * 100) : 0;
    const controls = [
      { key:'participants', label:'Pilot participants enrolled', passed:participants.length > 0, detail:`${participants.length} participant(s)` },
      { key:'transactions', label:'Controlled transactions recorded', passed:pilotTx.length > 0, detail:`${pilotTx.length} transaction(s)` },
      { key:'evidence', label:'Transaction/case evidence available', passed:evidenceFiles > 0 || cases.length === 0, detail:`${evidenceFiles} uploaded evidence file(s)` },
      { key:'cases', label:'Disputes concluded or actively controlled', passed:openCases.length === 0, detail:`${openCases.length} open of ${cases.length} case(s)` },
      { key:'collections', label:'Paid collections reconciled', passed:paid.length > 0 && collectionMatched === paid.length, detail:`${collectionMatched}/${paid.length} matched` },
      { key:'payouts', label:'Applicable payouts reconciled', passed:payoutApplicable.length > 0 && payoutMatched === payoutApplicable.length, detail:`${payoutMatched}/${payoutApplicable.length} matched` },
      { key:'feedback', label:'Participant feedback captured', passed:completedTx.length > 0 && feedbackCoverage >= 70, detail:`${feedbackCoverage}% coverage` },
      { key:'audit', label:'Audit evidence available', passed:(auditLog || []).length > 0, detail:`${(auditLog || []).length} audit event(s)` },
    ];
    const score = controls.length ? Math.round(controls.filter(row => row.passed).length / controls.length * 100) : 0;
    return {
      ok:true,
      title:'TutoPay Pilot Evidence + Reporting Pack',
      generatedAt:nowIso(),
      generatedBy:{ phone:req.user.phone, role:req.user.role },
      scope:'Controlled pilot workflow evidence; no claim of TutoPay custody or licensed payment execution.',
      summary:{
        score,
        readiness:score === 100 ? 'ready_for_partner_review' : score >= 75 ? 'evidence_nearly_ready' : 'more_evidence_required',
        participants:participants.length,
        sellers:participants.filter(row => lower(row.role) === 'seller').length,
        buyers:participants.filter(row => lower(row.role) === 'buyer').length,
        transactions:pilotTx.length,
        completedTransactions:completedTx.length,
        totalValueZmw:totalValue,
        cases:cases.length,
        openCases:openCases.length,
        disputeRate,
        evidenceFiles,
        feedbackEntries:feedback.length,
        feedbackCoverage,
        collectionReconciliation:paid.length ? Math.round(collectionMatched / paid.length * 100) : 0,
        payoutReconciliation:payoutApplicable.length ? Math.round(payoutMatched / payoutApplicable.length * 100) : 0,
      },
      controls,
      gaps:controls.filter(row => !row.passed).map(row => ({ control:row.label, evidence:row.detail })),
      participantEvidence:participants.map(row => ({
        phone:clean(row.phone), role:lower(row.role), status:lower(row.status || 'active'),
        consentAccepted:!!row.consentAccepted, category:clean(row.category), area:clean(row.area || row.location),
      })),
      transactionEvidence:pilotTx.map(tx => ({
        id:clean(tx.id), itemCode:clean(tx.itemCode), buyerPhone:clean(tx.buyerPhone), sellerPhone:clean(tx.sellerPhone),
        amount:money(tx.amount), currency:clean(tx.currency || 'ZMW'), status:lower(tx.status),
        paymentStatus:lower(tx.paymentStatus), completed:completed(tx), disputeActive:!!tx.disputeActive,
        evidenceFiles:Array.isArray(tx.disputeDocs) ? tx.disputeDocs.length : 0,
        collectionReconciled:!!tx.collectionReconciled, payoutReconciled:!!tx.payoutReconciled,
        providerReference:clean(tx.providerReference || tx.paymentReference || tx.externalId),
        createdAt:tx.createdAt || null, completedAt:tx.completedAt || tx.releasedAt || null,
      })),
      caseEvidence:cases.map(row => ({
        caseId:clean(row.caseId), txId:clean(row.txId), status:lower(row.status),
        category:clean(row.complaintCategory || row.category), outcome:clean(row.outcomeCode || row.outcome),
        assignedTo:clean(row.assignedTo), openedAt:row.createdAt || row.openedAt || null, updatedAt:row.updatedAt || null,
      })),
      feedbackEvidence:feedback.slice(0,2000).map(row => ({
        phone:clean(row.phone || row.userPhone), role:lower(row.role), transactionId:clean(row.transactionId || row.txId),
        overallRating:num(row.overallRating), trustRating:num(row.trustRating), wouldUseAgain:!!row.wouldUseAgain,
        comment:clean(row.comments || row.comment).slice(0,500), createdAt:row.createdAt || null,
      })),
      governance:{
        roleSeparation:'Risk investigates, Admin decides sensitive outcomes, Finance executes authorised partner actions, Accounts reconciles statements, and Compliance reviews identity/conduct.',
        evidenceHandling:'This report inventories evidence metadata. Sensitive KYC and dispute files remain behind their existing authenticated viewers.',
        fundsBoundary:'Licensed PSP, mobile-money or banking partners execute regulated collections, payouts, refunds and settlement.',
      },
    };
  }

  const csv = value => `"${String(value == null ? '' : value).replace(/"/g,'""')}"`;
  app.get('/api/admin/pilot/evidence-report', requireAuth, gate, (req,res) => {
    const pack = buildPack(req);
    logAudit(req,'pilot_evidence_report_viewed',{ score:pack.summary.score, transactions:pack.summary.transactions });
    res.json(pack);
  });
  app.get('/api/admin/pilot/evidence-report.csv', requireAuth, gate, (req,res) => {
    const pack = buildPack(req);
    const rows = [['section','metric','value','status']];
    Object.entries(pack.summary).forEach(([key,value]) => rows.push(['summary',key,value,'']));
    pack.controls.forEach(row => rows.push(['control',row.label,row.detail,row.passed ? 'pass' : 'gap']));
    pack.transactionEvidence.forEach(row => rows.push(['transaction',row.id,`${row.currency} ${row.amount}`,row.status]));
    res.setHeader('Content-Type','text/csv');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-pilot-evidence-report.csv"');
    res.end(rows.map(row => row.map(csv).join(',')).join('\n'));
  });
  globalThis.__tpBuildPilotEvidencePack = buildPack;
  console.log('[TutoPay] Pilot evidence reporting pack loaded');
})();

/* ===== TutoPay v1.4: Controlled Pilot Metrics backend ===== */
(function TP_PILOT_METRICS_BACKEND_V14(){
  if (globalThis.__tpPilotMetricsBackendV14) return;
  globalThis.__tpPilotMetricsBackendV14 = true;
  function allowed(req){ const r=String((req.user&&req.user.role)||'').toLowerCase(); return r==='admin'||isInternalStaffRole(r); }
  function gate(req,res,next){ if(!req.user||!allowed(req)) return res.status(403).json({error:'Internal staff only'}); next(); }
  const num=v=>{ const n=Number(v); return Number.isFinite(n)?n:0; };
  const money=v=>Math.round(num(v)*100)/100;
  const ms=v=>{ const x=Date.parse(v||''); return Number.isFinite(x)?x:0; };
  const txTime=t=>t.createdAt||t.paidAt||t.updatedAt||t.completedAt||t.releasedAt||'';
  function range(req){
    const f=String((req.query&&req.query.from)||'').trim(), to=String((req.query&&req.query.to)||'').trim();
    let fm=null,tm=null;
    if(f){ const d=new Date(f.length===10?f+'T00:00:00.000Z':f); if(!isNaN(d.getTime())) fm=d.getTime(); }
    if(to){ const d=new Date(to.length===10?to+'T23:59:59.999Z':to); if(!isNaN(d.getTime())) tm=d.getTime(); }
    return {from:fm,to:tm,fromRaw:f||null,toRaw:to||null};
  }
  function inRange(t,r){ const x=ms(t); if(!x) return true; if(r.from&&x<r.from) return false; if(r.to&&x>r.to) return false; return true; }
  function pct(a,b){ b=Math.max(1,num(b)); return Math.max(0,Math.min(100,Math.round(num(a)/b*100))); }
  function roleCount(role){ return users.filter(u=>String((u&&u.role)||'').toLowerCase()===role).length; }
  function active(txs,field){ const s=new Set(); txs.forEach(t=>{ const v=String((t&&t[field])||'').trim(); if(v) s.add(v); }); return s.size; }
  function pilotStatus(t){
    const s=String((t&&t.status)||'').toLowerCase(), p=String((t&&t.paymentStatus)||'').toLowerCase(), d=String((t&&t.disbursement&&t.disbursement.status)||'').toLowerCase();
    if(t&&t.disputeActive) return 'disputed';
    if(s==='completed'||s==='released'||d==='successful') return 'completed';
    if(s.includes('refund')) return 'refund';
    if(s.includes('cancel')) return 'cancelled';
    if(p==='failed'||s==='failed') return 'failed';
    if(p==='paid'||s==='pending'||s==='held') return 'held';
    if(s==='pending_payment'||!p||p==='pending') return 'pending_payment';
    return s||p||'unknown';
  }
  function safeTx(tx){ const t=ensureTxReconDefaults(tx||{}); return {id:t.id,itemCode:t.itemCode||'',buyerPhone:t.buyerPhone||'',sellerPhone:t.sellerPhone||'',amount:money(t.amount),currency:t.currency||'ZMW',status:t.status||'',pilotStatus:pilotStatus(t),paymentStatus:t.paymentStatus||'',paymentProvider:t.paymentProvider||'',collectionReconciled:!!t.collectionReconciled,payoutReconciled:!!t.payoutReconciled,disputeActive:!!t.disputeActive,createdAt:t.createdAt||'',paidAt:t.paidAt||'',updatedAt:t.updatedAt||''}; }
  function flag(ok,label,detail,action,weight){ return {ok:!!ok,label,detail:String(detail||''),action:String(action||''),weight:Number(weight||1)||1}; }
  function score(flags){ const total=flags.reduce((s,f)=>s+(f.weight||1),0)||1, got=flags.reduce((s,f)=>s+(f.ok?(f.weight||1):0),0); return Math.round(got/total*100); }
  function topCats(){ const m=new Map(); (items||[]).forEach(i=>{ const c=String((i&&(i.category||i.itemCategory||i.type))||'Other').trim()||'Other'; m.set(c,(m.get(c)||0)+1); }); return Array.from(m.entries()).map(([category,count])=>({category,count})).sort((a,b)=>b.count-a.count).slice(0,10); }
  function overview(req){
    const r=range(req), txs=(transactions||[]).map(ensureTxReconDefaults).filter(t=>inRange(txTime(t),r));
    const buyers=roleCount('buyer'), sellers=roleCount('seller'), total=txs.length;
    const statuses=txs.reduce((m,t)=>{const s=pilotStatus(t); m[s]=(m[s]||0)+1; return m;},{});
    const completed=statuses.completed||0, openDisputes=txs.filter(t=>t.disputeActive||String(t.status||'').toLowerCase()==='disputed').length;
    const paid=txs.filter(t=>String(t.paymentStatus||'').toLowerCase()==='paid'||['completed','released'].includes(String(t.status||'').toLowerCase()));
    const held=txs.filter(t=>String(t.paymentStatus||'').toLowerCase()==='paid'&&!['completed','released','refunded'].includes(String(t.status||'').toLowerCase()));
    const collectionUnreconciled=paid.filter(t=>!t.collectionReconciled).length;
    const payoutUnreconciled=txs.filter(t=>(String(t.status||'').toLowerCase()==='completed'||String((t.disbursement&&t.disbursement.status)||'').toLowerCase()==='successful')&&!t.payoutReconciled).length;
    const incidents=globalThis.__tpComplianceIncidents||[], openIncidents=incidents.filter(i=>String((i&&i.status)||'open').toLowerCase()!=='closed').length;
    const totalValue=money(txs.reduce((s,t)=>s+num(t.amount),0)), collectedValue=money(paid.reduce((s,t)=>s+num(t.amount),0)), heldValue=money(held.reduce((s,t)=>s+num(t.amount),0)), completedValue=money(txs.filter(t=>pilotStatus(t)==='completed').reduce((s,t)=>s+num(t.amount),0));
    const successRate=total?Math.round(completed/total*100):0, disputeRate=total?Math.round(openDisputes/total*100):0;
    const targetBuyers=num((req.query&&req.query.targetBuyers)||process.env.PILOT_TARGET_BUYERS||100), targetSellers=num((req.query&&req.query.targetSellers)||process.env.PILOT_TARGET_SELLERS||20), targetTransactions=num((req.query&&req.query.targetTransactions)||process.env.PILOT_TARGET_TRANSACTIONS||100), targetValue=num((req.query&&req.query.targetValue)||process.env.PILOT_TARGET_VALUE||50000);
    const progress=[{label:'Registered buyers',current:buyers,target:targetBuyers,percent:pct(buyers,targetBuyers),note:'Public users who can initiate transactions.'},{label:'Registered sellers',current:sellers,target:targetSellers,percent:pct(sellers,targetSellers),note:'Sellers able to list catalogue items.'},{label:'Pilot transactions',current:total,target:targetTransactions,percent:pct(total,targetTransactions),note:'Transactions created in the selected period.'},{label:'Transaction value',current:totalValue,target:targetValue,percent:pct(totalValue,targetValue),note:'Total ZMW value represented by pilot records.'}];
    const flags=[flag(buyers>=Math.min(10,targetBuyers),'Minimum buyer pool started',`${buyers}/${targetBuyers} buyers`,'Register controlled pilot buyers.',1),flag(sellers>=Math.min(5,targetSellers),'Minimum seller pool started',`${sellers}/${targetSellers} sellers`,'Recruit pilot sellers in one narrow category first.',1),flag(total>0,'Transaction workflow has evidence',`${total} transactions`,'Run controlled pilot transactions.',2),flag(successRate>=70||total<5,'Completion rate acceptable',`${successRate}% completed`,'Improve handover, confirmation and payout/release journey.',2),flag(disputeRate<=15,'Dispute rate under watch threshold',`${disputeRate}% open disputes`,'Investigate repeat disputes and friction.',1),flag(collectionUnreconciled===0,'Collections reconciled',`${collectionUnreconciled} unreconciled collections`,'Accounts should reconcile paid transactions against PSP records.',2),flag(payoutUnreconciled===0,'Payout/settlement checks clear',`${payoutUnreconciled} unreconciled payouts`,'Finance should reconcile completed payouts/settlements.',2),flag(openIncidents===0,'No open compliance incidents',`${openIncidents} open incidents`,'Close or document action plans before external reviews.',1),flag(auditLog.length>0,'Audit trail has activity',`${auditLog.length} audit events`,'Continue recording staff and system actions.',1),flag(ledgerEntries.length>0||total===0,'Ledger evidence available',`${ledgerEntries.length} ledger entries`,'Ensure money events write ledger entries.',2)];
    const sc=score(flags);
    return {ok:true,generatedAt:nowIso(),period:{from:r.fromRaw,to:r.toRaw,mode:(r.fromRaw||r.toRaw)?'filtered':'all_time'},targets:{buyers:targetBuyers,sellers:targetSellers,transactions:targetTransactions,value:targetValue},score:sc,band:sc>=85?'Pilot evidence strong':sc>=70?'Pilot evidence moderate':sc>=50?'Pilot evidence early':'Pilot evidence weak',participants:{buyers,sellers,activeBuyers:active(txs,'buyerPhone'),activeSellers:active(txs,'sellerPhone'),verifiedUsers:users.filter(u=>String((u&&u.kycStatus)||'').toLowerCase()==='verified').length,pendingKyc:users.filter(u=>['pending','under_review','needs_more_info'].includes(String((u&&u.kycStatus)||'').toLowerCase())).length},transactions:{total,statuses,completed,openDisputes,successRate,disputeRate},value:{totalValue,collectedValue,heldValue,completedValue,avgTxValue:total?money(totalValue/total):0,currency:'ZMW'},operations:{collectionUnreconciled,payoutUnreconciled,openIncidents,auditEvents:auditLog.length,ledgerEvents:ledgerEntries.length},progress,flags,actionPlan:flags.filter(f=>!f.ok).sort((a,b)=>(b.weight||1)-(a.weight||1)).map(f=>({issue:f.label,action:f.action,detail:f.detail})),topCategories:topCats(),recentTransactions:txs.slice().sort((a,b)=>ms(txTime(b))-ms(txTime(a))).slice(0,20).map(safeTx),note:'Pilot metrics are generated from TutoPay workflow records. Payment processing, settlement, refunds and reversals remain the responsibility of licensed PSP/mobile-money/banking partners.'};
  }
  app.get('/api/admin/pilot/overview', requireAuth, gate, (req,res)=>res.json(overview(req)));
  app.get('/api/admin/pilot/export', requireAuth, gate, (req,res)=>res.json({ok:true,title:'TutoPay Controlled Pilot Evidence Pack',generatedAt:nowIso(),generatedBy:{phone:req.user.phone,role:req.user.role},nonCustodialStatement:'TutoPay manages transaction workflow, evidence, confirmations, disputes, audit records and reconciliation metadata. Customer funds are processed, held, settled, refunded or reversed by licensed PSP/mobile-money/banking partners.',overview:overview(req),controls:{staffSegregation:'Admin, Risk, Accounts, Finance and Compliance roles are separated.',reconciliation:'Collections and payouts can be marked reconciled/unreconciled by authorised accounting/finance staff.',compliance:'Compliance console tracks readiness gaps, KYC review, restrictions and incidents.',audit:'Staff and system actions are captured in audit logs where implemented.'},nextRecommendedEvidence:['Run 20-100 controlled pilot transactions with real sellers and buyers.','Export reconciliation CSV and match records against PSP sandbox/partner statements.','Resolve or document every open dispute and incident before external review.','Attach the compliance policy pack, system architecture and transaction flow diagram to PSP/BoZ submissions.']}));
  const csv=v=>'"'+String(v==null?'':v).replace(/"/g,'""')+'"';
  app.get('/api/admin/pilot/metrics.csv', requireAuth, gate, (req,res)=>{ const o=overview(req); const rows=[['metric','value','note'],['readiness_score',o.score,o.band],['buyers',o.participants.buyers,'Registered buyer accounts'],['sellers',o.participants.sellers,'Registered seller accounts'],['active_buyers',o.participants.activeBuyers,'Buyers appearing in pilot transactions'],['active_sellers',o.participants.activeSellers,'Sellers appearing in pilot transactions'],['transactions_total',o.transactions.total,'Total transaction records'],['success_rate_percent',o.transactions.successRate,'Completed / total transactions'],['dispute_rate_percent',o.transactions.disputeRate,'Open disputes / total transactions'],['total_value_zmw',o.value.totalValue,'Total pilot value'],['collected_value_zmw',o.value.collectedValue,'Paid/collected value'],['held_value_zmw',o.value.heldValue,'Paid but not completed/refunded'],['completed_value_zmw',o.value.completedValue,'Completed/released value'],['unreconciled_collections',o.operations.collectionUnreconciled,'Paid transactions needing collection reconciliation'],['unreconciled_payouts',o.operations.payoutUnreconciled,'Completed payouts needing finance reconciliation'],['open_incidents',o.operations.openIncidents,'Compliance incidents not closed'],['audit_events',o.operations.auditEvents,'Audit log count'],['ledger_events',o.operations.ledgerEvents,'Ledger event count']]; res.setHeader('Content-Type','text/csv'); res.setHeader('Content-Disposition','attachment; filename="tutopay-pilot-metrics.csv"'); res.end(rows.map(r=>r.map(csv).join(',')).join('\n')); });
})();


/* ===== Data Protection + Evidence Privacy Console v1.5 =====
   Adds consent records, data subject request register, evidence access logs,
   privacy incident capture, user export pack, and authenticated evidence routes.
*/
(function(){
  const DATA_RETENTION_DAYS = Number(process.env.DATA_RETENTION_DAYS || 2555); // ~7 years default
  const dataRequests = globalThis.__tpDataRequests || (globalThis.__tpDataRequests = []);
  const evidenceAccessLog = globalThis.__tpEvidenceAccessLog || (globalThis.__tpEvidenceAccessLog = []);

  function roleName(req){ return String((req && req.user && req.user.role) || '').toLowerCase(); }
  function isPrivacyStaffRole(role){
    const r = String(role || '').toLowerCase();
    return r === 'admin' || r === 'compliance_agent' || r === 'compliance_officer';
  }
  function isEvidenceStaffRole(role){
    const r = String(role || '').toLowerCase();
    return r === 'admin' || r === 'risk_agent' || r === 'fraud_agent' || r === 'compliance_agent' || r === 'compliance_officer';
  }
  function requirePrivacyStaff(req,res,next){
    if (!req.user || !isPrivacyStaffRole(req.user.role)) return res.status(403).json({ error:'Admin or Compliance Agent only' });
    return next();
  }
  function sanitizePhone(v){ return String(v || '').trim(); }
  function reqIp(req){ return (req && (req.ip || (req.headers && req.headers['x-forwarded-for']))) || null; }
  function safeUserForPrivacy(u){
    if (!u) return null;
    const profile = u.profile || {};
    const kyc = u.kycProfile || {};
    return {
      id: u.id || null,
      phone: u.phone,
      role: u.role,
      disabled: !!u.disabled,
      kycLevel: getEffectiveKycLevel(u),
      kycStatus: u.kycStatus || 'unsubmitted',
      createdAt: u.createdAt || null,
      profile: {
        displayName: profile.displayName || profile.fullName || profile.firstName || null,
        businessName: profile.businessName || null,
        email: profile.email || null,
        accountKind: profile.accountKind || null,
      },
      kycSummary: {
        fullName: kyc.fullName || null,
        idType: kyc.idType || null,
        idNumber: kyc.idNumber ? maskId(kyc.idNumber) : null,
        businessName: kyc.businessName || null,
        submittedAt: u.kycSubmittedAt || null,
        reviewedAt: u.kycReviewedAt || null,
        reviewedBy: u.kycReviewedBy || null,
        attachmentCount: kycAttachmentEntriesFromProfile(kyc).length,
      },
      consents: normalizeConsentRecord(u),
      complianceRestricted: !!u.complianceRestricted,
      restrictionReason: u.restrictionReason || null,
    };
  }
  function maskId(v){
    const s = String(v || '');
    if (s.length <= 4) return '****';
    return `${s.slice(0,2)}***${s.slice(-2)}`;
  }
  function normalizeConsentRecord(u){
    const c = (u && u.consents) || {};
    const acceptedAt = c.acceptedAt || c.termsAcceptedAt || c.dataProcessingAcceptedAt || (u && u.createdAt) || null;
    return {
      termsAccepted: !!(c.termsAccepted || c.terms || c.termsOfUseAccepted),
      dataProcessingAccepted: !!(c.dataProcessingAccepted || c.privacyAccepted || c.dataConsent),
      nonCustodialModelAcknowledged: !!(c.nonCustodialModelAcknowledged || c.nonCustodialAccepted),
      acceptedAt,
      policyVersion: c.policyVersion || '1.0-partner-demo',
    };
  }
  function countSensitiveEvidence(){
    const kycCount = users.reduce((acc,u)=> acc + kycAttachmentEntriesFromProfile((u && u.kycProfile) || {}).length, 0);
    const disputeCount = transactions.reduce((acc,t)=> acc + (Array.isArray(t && t.disputeDocs) ? t.disputeDocs.length : 0), 0);
    const legacyPublicEvidence = transactions.reduce((acc,t)=>{
      const docs = Array.isArray(t && t.disputeDocs) ? t.disputeDocs : [];
      return acc + docs.filter(d => String(d.urlPath||'').startsWith('/uploads/') || String(d.url||'').includes('/uploads/')).length;
    }, 0);
    return { kycCount, disputeCount, total: kycCount + disputeCount, legacyPublicEvidence };
  }
  function privacyScore(flags){
    const max = flags.reduce((a,f)=>a+(f.weight||1),0) || 1;
    const got = flags.reduce((a,f)=>a+(f.ok ? (f.weight||1) : 0),0);
    return Math.round((got/max)*100);
  }
  async function dbEnsurePrivacySchema(){
    if (!dbEnabled()) return false;
    await _pgPool.query(`
      CREATE TABLE IF NOT EXISTS tutopay_data_requests (
        id TEXT PRIMARY KEY,
        ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        data JSONB NOT NULL
      );
      CREATE TABLE IF NOT EXISTS tutopay_evidence_access (
        id TEXT PRIMARY KEY,
        ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        data JSONB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS tutopay_data_requests_ts_idx ON tutopay_data_requests(ts);
      CREATE INDEX IF NOT EXISTS tutopay_evidence_access_ts_idx ON tutopay_evidence_access(ts);
    `);
    return true;
  }
  async function dbInsertDataRequest(row){
    if (!dbEnabled()) return;
    await dbEnsurePrivacySchema();
    await _pgPool.query(`INSERT INTO tutopay_data_requests(id, ts, data) VALUES ($1, $2, $3::jsonb) ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data`, [row.id, new Date(row.createdAt || nowIso()), JSON.stringify(row)]);
  }
  async function dbUpdateDataRequest(row){ return dbInsertDataRequest(row); }
  async function dbListDataRequests(limit=200){
    if (!dbEnabled()) return dataRequests.slice().sort((a,b)=>String(b.createdAt||'').localeCompare(String(a.createdAt||''))).slice(0,limit);
    await dbEnsurePrivacySchema();
    const r = await _pgPool.query(`SELECT data FROM tutopay_data_requests ORDER BY ts DESC LIMIT $1`, [limit]);
    return (r.rows || []).map(x=>x.data);
  }
  async function dbInsertEvidenceAccess(row){
    if (!dbEnabled()) return;
    await dbEnsurePrivacySchema();
    await _pgPool.query(`INSERT INTO tutopay_evidence_access(id, ts, data) VALUES ($1, $2, $3::jsonb) ON CONFLICT (id) DO NOTHING`, [row.id, new Date(row.accessedAt || nowIso()), JSON.stringify(row)]);
  }
  async function dbListEvidenceAccess(limit=300){
    if (!dbEnabled()) return evidenceAccessLog.slice().sort((a,b)=>String(b.accessedAt||'').localeCompare(String(a.accessedAt||''))).slice(0,limit);
    await dbEnsurePrivacySchema();
    const r = await _pgPool.query(`SELECT data FROM tutopay_evidence_access ORDER BY ts DESC LIMIT $1`, [limit]);
    return (r.rows || []).map(x=>x.data);
  }
  function logEvidenceAccess(req, details={}){
    const entry = {
      id: uuid(),
      accessedAt: nowIso(),
      actorPhone: (req && req.user && req.user.phone) || 'system',
      actorRole: (req && req.user && req.user.role) || 'system',
      ip: reqIp(req),
      ...details,
    };
    evidenceAccessLog.push(entry);
    if (evidenceAccessLog.length > 1000) evidenceAccessLog.splice(0, evidenceAccessLog.length - 1000);
    dbInsertEvidenceAccess(entry).catch(()=>{});
    try { logAudit(req, 'privacy_evidence_access', { evidenceType: entry.evidenceType, source: entry.source, txId: entry.txId || null, docId: entry.docId || null, targetPhone: entry.targetPhone || null }); } catch(_){ }
    return entry;
  }
  globalThis.__tpLogEvidenceAccess = logEvidenceAccess;

  function userIsTxParticipant(req, tx){
    if (!req.user || !tx) return false;
    const p = String(req.user.phone || '');
    return p && (String(tx.fromPhone || '') === p || String(tx.toPhone || '') === p || String(tx.buyerPhone || '') === p || String(tx.sellerPhone || '') === p);
  }
  function findTxDoc(txId, docId){
    const tx = transactions.find(t => String(t.id || '') === String(txId || '')) || null;
    if (!tx) return { err:'Transaction not found' };
    const docs = Array.isArray(tx.disputeDocs) ? tx.disputeDocs : [];
    const doc = docs.find((d,idx)=> String(d.id || `${tx.id}-doc-${idx+1}`) === String(docId || '')) || null;
    if (!doc) return { err:'Evidence file not found', tx };
    return { tx, doc };
  }
  async function serveEvidenceDoc(req,res,doc){
    const directUrl = String(doc.url || '');
    const isLocalUploadUrl = directUrl.includes('/uploads/');
    if (directUrl.startsWith('http') && !isLocalUploadUrl) {
      try {
        const upstream = await fetch(directUrl);
        if (!upstream.ok) return res.status(502).json({ error:`Evidence storage returned ${upstream.status}. Ask the participant to re-upload the file.` });
        const bytes = Buffer.from(await upstream.arrayBuffer());
        res.setHeader('Content-Type', upstream.headers.get('content-type') || doc.mimetype || 'application/octet-stream');
        res.setHeader('Content-Disposition', `inline; filename="${String(doc.originalname||doc.name||doc.filename||'evidence').replace(/"/g,'')}"`);
        return res.send(bytes);
      } catch (_) {
        return res.status(502).json({ error:'Evidence storage could not be reached. Ask the participant to re-upload if the problem continues.' });
      }
    }
    let filename = String(doc.filename || '').trim();
    if (!filename && isLocalUploadUrl) {
      try { filename = path.basename(new URL(directUrl).pathname); } catch (_) { filename = path.basename(directUrl); }
    }
    if (!filename) return res.status(410).json({ error:'This evidence record has no stored file. Ask the participant to re-upload it.' });
    const fp = path.join(uploadDir, filename);
    if (!fs.existsSync(fp)) return res.status(410).json({ error:'This local evidence file was lost during a server restart or redeployment. Ask the participant to re-upload it. Configure Cloudinary for durable evidence storage.' });
    res.setHeader('Content-Type', doc.mimetype || 'application/octet-stream');
    const disp = (String(doc.mimetype||'').startsWith('image/') || String(doc.mimetype||'').includes('pdf')) ? 'inline' : 'attachment';
    res.setHeader('Content-Disposition', `${disp}; filename="${String(doc.originalname||doc.name||filename).replace(/"/g,'')}"`);
    return res.sendFile(fp);
  }

  app.get('/api/privacy/me', requireAuth, async (req,res)=>{
    const user = findUserByPhone(req.user.phone);
    if (!user) return res.status(404).json({ error:'User not found' });
    const mine = (await dbListDataRequests(300)).filter(r => String(r.userPhone||'') === String(req.user.phone||''));
    res.json({ ok:true, user: safeUserForPrivacy(user), dataRequests: mine });
  });

  app.post('/api/privacy/request', requireAuth, async (req,res)=>{
    const body = req.body || {};
    const type = String(body.type || 'access').toLowerCase();
    if (!['access','correction','deletion','export','restriction','objection','other'].includes(type)) return res.status(400).json({ error:'Invalid request type' });
    const row = {
      id: uuid(),
      createdAt: nowIso(),
      updatedAt: nowIso(),
      status: 'open',
      type,
      userPhone: req.user.phone,
      submittedBy: req.user.phone,
      submittedByRole: req.user.role,
      description: String(body.description || '').trim(),
      assignedTo: null,
      notes: [],
    };
    dataRequests.push(row);
    await dbInsertDataRequest(row).catch(()=>{});
    logAudit(req, 'privacy_data_request_created', { id: row.id, type: row.type, userPhone: row.userPhone });
    res.json({ ok:true, request: row });
  });

  app.get('/api/admin/privacy/overview', requireAuth, requirePrivacyStaff, async (req,res)=>{
    const requests = await dbListDataRequests(500).catch(()=>dataRequests);
    const access = await dbListEvidenceAccess(500).catch(()=>evidenceAccessLog);
    const consents = users.map(normalizeConsentRecord);
    const evidence = countSensitiveEvidence();
    const openReqs = requests.filter(r=>!['closed','resolved','rejected'].includes(String(r.status||'open').toLowerCase())).length;
    const privacyIncidents = (globalThis.__tpComplianceIncidents || []).filter(i=>String(i.category||'').toLowerCase().includes('data') || String(i.type||'').toLowerCase().includes('privacy'));
    const openPrivacyIncidents = privacyIncidents.filter(i=>String(i.status||'open').toLowerCase() !== 'closed').length;
    const flags = [
      { label:'Consent captured at signup', ok: users.length === 0 || consents.some(c=>c.termsAccepted && c.dataProcessingAccepted && c.nonCustodialModelAcknowledged), detail:`${consents.filter(c=>c.termsAccepted&&c.dataProcessingAccepted&&c.nonCustodialModelAcknowledged).length}/${users.length} users have full consent record`, action:'Keep terms, privacy and non-custodial acknowledgement mandatory during onboarding.', weight:2 },
      { label:'Data request register active', ok:true, detail:`${requests.length} data requests recorded`, action:'Use the register for correction, deletion, export or restriction requests.', weight:1 },
      { label:'Evidence access logging active', ok:true, detail:`${access.length} sensitive evidence access events logged`, action:'Open evidence through authenticated routes so access is recorded.', weight:2 },
      { label:'Sensitive evidence inventory visible', ok:evidence.total >= 0, detail:`KYC ${evidence.kycCount}, dispute evidence ${evidence.disputeCount}`, action:'Keep KYC and dispute evidence restricted to authorised staff.', weight:1 },
      { label:'Legacy public evidence exposure under control', ok:evidence.legacyPublicEvidence === 0, detail:`${evidence.legacyPublicEvidence} evidence links still reference public /uploads`, action:'Use authenticated evidence routes for dispute/KYC documents. Catalogue images may remain public.', weight:2 },
      { label:'Privacy incident register active', ok:openPrivacyIncidents === 0, detail:`${openPrivacyIncidents} open privacy/data incidents`, action:'Document and close privacy incidents with action taken.', weight:1 },
      { label:'Retention policy defined', ok:DATA_RETENTION_DAYS > 0, detail:`Default retention setting: ${DATA_RETENTION_DAYS} days`, action:'Confirm the period with legal/PSP guidance before live launch.', weight:1 },
    ];
    const score = privacyScore(flags);
    res.json({ ok:true, generatedAt: nowIso(), stage: APP_STAGE, score, band: score>=85?'Privacy posture strong':score>=70?'Privacy posture moderate':score>=50?'Privacy posture early':'Privacy posture weak', retentionDays: DATA_RETENTION_DAYS, counts:{ users: users.length, consentFull: consents.filter(c=>c.termsAccepted&&c.dataProcessingAccepted&&c.nonCustodialModelAcknowledged).length, dataRequests: requests.length, openDataRequests: openReqs, evidenceAccessEvents: access.length, sensitiveEvidenceTotal: evidence.total, kycEvidence: evidence.kycCount, disputeEvidence: evidence.disputeCount, legacyPublicEvidence: evidence.legacyPublicEvidence, privacyIncidents: privacyIncidents.length, openPrivacyIncidents }, flags, recentAccess: access.slice(0,10), recentRequests: requests.slice(0,10), note:'TutoPay should use authenticated evidence access, record consent, maintain a data-request register, and restrict sensitive files to authorised staff.' });
  });

  app.get('/api/admin/privacy/requests', requireAuth, requirePrivacyStaff, async (req,res)=>{
    const limit = Math.max(1, Math.min(500, Number(req.query.limit || 200)));
    const rows = await dbListDataRequests(limit).catch(()=>dataRequests.slice(-limit).reverse());
    res.json({ ok:true, requests: rows });
  });

  app.post('/api/admin/privacy/requests', requireAuth, requirePrivacyStaff, async (req,res)=>{
    const body = req.body || {};
    const userPhone = sanitizePhone(body.userPhone || body.phone);
    if (!userPhone) return res.status(400).json({ error:'userPhone is required' });
    const type = String(body.type || 'access').toLowerCase();
    const row = { id:uuid(), createdAt:nowIso(), updatedAt:nowIso(), status:String(body.status||'open'), type, userPhone, submittedBy:req.user.phone, submittedByRole:req.user.role, description:String(body.description||'').trim(), assignedTo:String(body.assignedTo||req.user.phone||''), notes:[{ at:nowIso(), by:req.user.phone, note:String(body.note||body.description||'Created by staff').trim() }] };
    dataRequests.push(row);
    await dbInsertDataRequest(row).catch(()=>{});
    logAudit(req, 'privacy_staff_data_request_created', { id:row.id, type:row.type, userPhone });
    res.json({ ok:true, request: row });
  });

  app.post('/api/admin/privacy/requests/:id/status', requireAuth, requirePrivacyStaff, async (req,res)=>{
    const id = String(req.params.id||'').trim();
    const rows = await dbListDataRequests(1000).catch(()=>dataRequests);
    const row = rows.find(r=>String(r.id)===id) || dataRequests.find(r=>String(r.id)===id);
    if (!row) return res.status(404).json({ error:'Data request not found' });
    const status = String((req.body||{}).status || '').toLowerCase();
    if (!['open','in_progress','resolved','closed','rejected'].includes(status)) return res.status(400).json({ error:'Invalid status' });
    row.status = status;
    row.updatedAt = nowIso();
    row.closedAt = ['resolved','closed','rejected'].includes(status) ? nowIso() : null;
    row.notes = Array.isArray(row.notes) ? row.notes : [];
    const note = String((req.body||{}).note || '').trim();
    if (note) row.notes.push({ at: nowIso(), by:req.user.phone, note });
    await dbUpdateDataRequest(row).catch(()=>{});
    logAudit(req, 'privacy_data_request_status', { id, status, userPhone: row.userPhone });
    res.json({ ok:true, request: row });
  });

  app.get('/api/admin/privacy/evidence-access', requireAuth, requirePrivacyStaff, async (req,res)=>{
    const limit = Math.max(1, Math.min(1000, Number(req.query.limit || 300)));
    const rows = await dbListEvidenceAccess(limit).catch(()=>evidenceAccessLog.slice(-limit).reverse());
    res.json({ ok:true, access: rows });
  });

  app.get('/api/admin/privacy/users/:phone/export', requireAuth, requirePrivacyStaff, async (req,res)=>{
    const phone = sanitizePhone(req.params.phone);
    const user = findUserByPhone(phone);
    if (!user) return res.status(404).json({ error:'User not found' });
    const userTxs = transactions.filter(t => String(t.fromPhone||t.buyerPhone||'') === phone || String(t.toPhone||t.sellerPhone||'') === phone).map(t => ({ id:t.id, itemCode:t.itemCode||t.code||null, amount:t.amount||0, status:t.status||null, paymentStatus:t.paymentStatus||null, createdAt:t.createdAt||t.startedAt||null }));
    const userReqs = (await dbListDataRequests(500).catch(()=>dataRequests)).filter(r=>String(r.userPhone||'')===phone);
    const access = (await dbListEvidenceAccess(500).catch(()=>evidenceAccessLog)).filter(a=>String(a.targetPhone||'')===phone || String(a.actorPhone||'')===phone);
    logAudit(req, 'privacy_user_export', { targetPhone: phone, txCount: userTxs.length });
    res.json({ ok:true, generatedAt: nowIso(), generatedBy:{ phone:req.user.phone, role:req.user.role }, user: safeUserForPrivacy(user), transactions: userTxs, dataRequests:userReqs, relatedEvidenceAccess:access, retentionDays:DATA_RETENTION_DAYS, note:'This export is an internal data-protection pack for responding to access/correction/export requests. Review before sharing externally.' });
  });

  app.post('/api/admin/privacy/incidents', requireAuth, requirePrivacyStaff, async (req,res)=>{
    const body = req.body || {};
    const incident = { id:uuid(), createdAt:nowIso(), updatedAt:nowIso(), title:String(body.title||'Data protection incident').trim(), severity:String(body.severity||'medium').toLowerCase(), category:'data_protection', type:'privacy', status:'open', description:String(body.description||body.note||'').trim(), createdBy:req.user.phone, createdByRole:req.user.role };
    const incArr = globalThis.__tpComplianceIncidents || (globalThis.__tpComplianceIncidents = []);
    incArr.push(incident);
    if (dbEnabled()) { try { await dbInsertIncident(incident); } catch(_){} }
    logAudit(req, 'privacy_incident_created', { id:incident.id, severity:incident.severity, title:incident.title });
    res.json({ ok:true, incident });
  });

  app.get('/api/evidence/transactions/:txId/:docId', requireAuth, (req,res)=>{
    const got = findTxDoc(req.params.txId, req.params.docId);
    if (got.err) return res.status(404).json({ error: got.err });
    if (!isEvidenceStaffRole(roleName(req)) && !userIsTxParticipant(req, got.tx)) return res.status(403).json({ error:'Not authorised to view this evidence' });
    logEvidenceAccess(req, { evidenceType:'dispute', source:'transaction_evidence', txId:got.tx.id, docId:req.params.docId, docName:got.doc.name||got.doc.originalname||got.doc.filename||null, mimetype:got.doc.mimetype||null });
    return serveEvidenceDoc(req,res,got.doc);
  });

  app.get('/api/admin/privacy/users/:phone/kyc-attachment/:key', requireAuth, requirePrivacyStaff, async (req,res)=>{
    const phone = sanitizePhone(req.params.phone);
    const key = String(req.params.key || '').trim();
    const user = findUserByPhone(phone);
    if (!user) return res.status(404).json({ error:'User not found' });
    const kyc = user.kycProfile || {};
    const entries = kycAttachmentEntriesFromProfile(kyc);
    const entry = entries.find(e => String(e.key||'') === key || String(e.label||'') === key);
    if (!entry || !entry.url) return res.status(404).json({ error:'KYC attachment not found' });
    logEvidenceAccess(req, { evidenceType:'kyc', source:'kyc_attachment', targetPhone:phone, docId:key, docName:entry.label||key });
    const u = String(entry.url || '');
    if (u.startsWith('http')) {
      try {
        // Proxy the trusted stored file through this authenticated endpoint.
        // A redirect would drop the staff Authorization header and could leave
        // Admin/Compliance with an empty tab instead of the KYC document.
        const upstream = await fetch(u);
        if (!upstream.ok) return res.status(502).json({ error:`KYC storage returned ${upstream.status}` });
        const bytes = Buffer.from(await upstream.arrayBuffer());
        res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/octet-stream');
        res.setHeader('Content-Disposition', 'inline');
        res.setHeader('Cache-Control', 'private, no-store');
        return res.send(bytes);
      } catch (error) {
        console.error('[kyc-view] remote file could not be opened:', error && error.message ? error.message : error);
        return res.status(502).json({ error:'The stored KYC document could not be opened.' });
      }
    }
    if (u.startsWith('/uploads/')) {
      const fp = path.join(uploadDir, path.basename(u));
      if (!fs.existsSync(fp)) return res.status(404).json({ error:'KYC file missing on server' });
      return res.sendFile(fp);
    }
    return res.status(400).json({ error:'Attachment is not viewable through this route' });
  });
})();



/* ===== TutoPay v1.7: Controlled Pilot Onboarding backend =====
   Adds invite-code onboarding, participant tracking, feedback capture,
   and exportable pilot evidence without changing the core payment flow.
*/
(function TP_CONTROLLED_PILOT_ONBOARDING_V17(){
  if (globalThis.__tpControlledPilotOnboardingV17) return;
  globalThis.__tpControlledPilotOnboardingV17 = true;

  const PILOT_INVITES_REQUIRED = String(process.env.PILOT_INVITES_REQUIRED || "false").toLowerCase() === "true";
  const PILOT_DEFAULT_MAX_USES = Math.max(1, Number(process.env.PILOT_DEFAULT_INVITE_USES || 1));
  const pilotInvites = globalThis.__tpPilotInvites || (globalThis.__tpPilotInvites = []);
  const pilotParticipants = globalThis.__tpPilotParticipants || (globalThis.__tpPilotParticipants = []);
  const pilotFeedback = globalThis.__tpPilotFeedback || (globalThis.__tpPilotFeedback = []);
  let pilotDbReady = false;
  let pilotDbLoaded = false;

  function r(req){ return String((req && req.user && req.user.role) || '').toLowerCase().trim(); }
  function isPilotStaff(req){ const role = r(req); return role === 'admin' || role === 'risk_agent' || role === 'fraud_agent' || role === 'compliance_agent' || role === 'compliance_officer' || role === 'accounts_agent' || role === 'finance_agent'; }
  function canWritePilot(req){ const role = r(req); return role === 'admin' || role === 'risk_agent' || role === 'fraud_agent' || role === 'compliance_agent' || role === 'compliance_officer'; }
  function requirePilotStaff(req,res,next){ if(!req.user) return res.status(401).json({error:'Authentication required'}); if(!isPilotStaff(req)) return res.status(403).json({error:'Pilot staff access required'}); next(); }
  function requirePilotWrite(req,res,next){ if(!req.user) return res.status(401).json({error:'Authentication required'}); if(!canWritePilot(req)) return res.status(403).json({error:'Admin, Risk or Compliance access required'}); next(); }
  function clean(v){ return String(v == null ? '' : v).trim(); }
  function phone(v){ return clean(v); }
  function code(v){ return clean(v).toUpperCase().replace(/\s+/g,'-'); }
  function lc(v){ return clean(v).toLowerCase(); }
  function n(v,d=0){ const x=Number(v); return Number.isFinite(x)?x:d; }
  function pct(a,b){ b=n(b); return b>0?Math.round((n(a)/b)*100):0; }
  function arr(x){ return Array.isArray(x) ? x : []; }
  function csvCell(v){ const s=String(v == null ? '' : v); return /[",\n]/.test(s) ? '"'+s.replace(/"/g,'""')+'"' : s; }
  function statusOpen(s){ return !['closed','completed','suspended','cancelled','expired','revoked'].includes(lc(s)); }

  function participantName(profile){
    profile = profile || {};
    return clean(profile.fullName || profile.displayName || profile.businessName || profile.firstName || '');
  }
  function participantArea(profile){ return clean(profile.pilotArea || profile.area || profile.location || profile.marketLocation || ''); }
  function participantCategory(profile){ return clean(profile.pilotCategory || profile.category || profile.itemCategory || ''); }

  async function pilotDbEnsure(){
    if (!dbEnabled() || !_pgPool) return false;
    if (pilotDbReady) return true;
    await _pgPool.query(`
      CREATE TABLE IF NOT EXISTS tutopay_pilot_records (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        code TEXT,
        phone TEXT,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        data JSONB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS tutopay_pilot_records_kind_idx ON tutopay_pilot_records(kind);
      CREATE INDEX IF NOT EXISTS tutopay_pilot_records_code_idx ON tutopay_pilot_records(code);
      CREATE INDEX IF NOT EXISTS tutopay_pilot_records_phone_idx ON tutopay_pilot_records(phone);
    `);
    pilotDbReady = true;
    return true;
  }
  async function pilotDbLoad(force=false){
    if (!dbEnabled() || !_pgPool) return false;
    await pilotDbEnsure();
    if (pilotDbLoaded && !force) return true;
    const out = await _pgPool.query("SELECT kind, data FROM tutopay_pilot_records ORDER BY updated_at ASC");
    const inv=[], part=[], fb=[];
    for (const row of out.rows || []) {
      if (row.kind === 'invite') inv.push(row.data);
      else if (row.kind === 'participant') part.push(row.data);
      else if (row.kind === 'feedback') fb.push(row.data);
    }
    if (inv.length) { pilotInvites.length = 0; pilotInvites.push(...inv); }
    if (part.length) { pilotParticipants.length = 0; pilotParticipants.push(...part); }
    if (fb.length) { pilotFeedback.length = 0; pilotFeedback.push(...fb); }
    pilotDbLoaded = true;
    return true;
  }
  async function pilotDbUpsert(kind, obj){
    if (!obj || !obj.id || !dbEnabled() || !_pgPool) return;
    await pilotDbEnsure();
    await _pgPool.query(
      "INSERT INTO tutopay_pilot_records (id, kind, code, phone, data, updated_at) VALUES ($1,$2,$3,$4,$5,NOW()) ON CONFLICT (id) DO UPDATE SET kind=EXCLUDED.kind, code=EXCLUDED.code, phone=EXCLUDED.phone, data=EXCLUDED.data, updated_at=NOW()",
      [String(obj.id), kind, obj.code || obj.inviteCode || null, obj.phone || obj.userPhone || null, JSON.stringify(obj)]
    );
  }

  function findInviteByCode(raw){ const c=code(raw); return pilotInvites.find(i => code(i.code) === c) || null; }
  function inviteValid(inv, role, userPhone){
    if (!inv) return { ok:false, error:'Invalid pilot invite code.' };
    if (lc(inv.status || 'active') !== 'active') return { ok:false, error:'This pilot invite is not active.' };
    if (inv.expiresAt && Date.now() > Date.parse(inv.expiresAt)) return { ok:false, error:'This pilot invite has expired.' };
    const maxUses = Math.max(1, n(inv.maxUses, 1));
    const used = Math.max(0, n(inv.usedCount, 0));
    const existingForPhone = pilotParticipants.find(p => code(p.inviteCode) === code(inv.code) && phone(p.phone) === phone(userPhone));
    if (!existingForPhone && used >= maxUses) return { ok:false, error:'This pilot invite has already been used.' };
    const inviteRole = lc(inv.role || 'any');
    const wantedRole = lc(role || 'buyer');
    if (inviteRole !== 'any' && inviteRole !== wantedRole) return { ok:false, error:`This invite is for ${inviteRole} accounts only.` };
    if (inv.targetPhone && phone(inv.targetPhone) !== phone(userPhone)) return { ok:false, error:'This invite is reserved for a different phone number.' };
    return { ok:true };
  }
  function buildParticipant({ req, invite, role, userPhone, profile }){
    const existing = pilotParticipants.find(p => phone(p.phone) === phone(userPhone)) || null;
    const now = nowIso();
    const base = existing || { id: uuid(), createdAt: now };
    base.updatedAt = now;
    base.phone = phone(userPhone);
    base.role = lc(role || (invite && invite.role) || 'buyer');
    base.status = lc(base.status || 'active') === 'pending' ? 'active' : (base.status || 'active');
    base.name = participantName(profile) || base.name || '';
    base.area = participantArea(profile) || base.area || invite.location || '';
    base.category = participantCategory(profile) || base.category || invite.category || '';
    base.businessName = clean((profile || {}).businessName || base.businessName || '');
    base.inviteId = invite ? invite.id : (base.inviteId || null);
    base.inviteCode = invite ? code(invite.code) : (base.inviteCode || null);
    base.consentAccepted = !!((profile || {}).pilotConsentAccepted || base.consentAccepted || (invite && invite.consentAccepted));
    base.consentAcceptedAt = base.consentAcceptedAt || ((profile || {}).pilotConsentAcceptedAt || now);
    base.createdBy = base.createdBy || (req && req.user ? req.user.phone : 'self_signup');
    base.source = base.source || 'invite_signup';
    return base;
  }

  function consumeInviteForSignup({ req, code: rawCode, role, phone: userPhone, profile }){
    const c = code(rawCode || '');
    if (!c) {
      if (PILOT_INVITES_REQUIRED) return { error:'A valid pilot invite code is required for this controlled pilot.', statusCode:403 };
      return { participant:null };
    }
    const invite = findInviteByCode(c);
    const valid = inviteValid(invite, role, userPhone);
    if (!valid.ok) return { error: valid.error, statusCode:400 };
    const existed = pilotParticipants.find(p => phone(p.phone) === phone(userPhone));
    const participant = buildParticipant({ req, invite, role, userPhone, profile });
    if (!existed) {
      pilotParticipants.push(participant);
      invite.usedCount = Math.max(0, n(invite.usedCount, 0)) + 1;
      invite.updatedAt = nowIso();
      invite.lastUsedAt = nowIso();
      invite.lastUsedBy = phone(userPhone);
    } else {
      Object.assign(existed, participant);
    }
    pilotDbUpsert('invite', invite).catch(()=>{});
    pilotDbUpsert('participant', participant).catch(()=>{});
    try { logAudit(req || { ip:null }, 'pilot_invite_consumed', { code:c, phone:phone(userPhone), role, participantId:participant.id }); } catch(_){ }
    return { participant };
  }
  globalThis.__tpPilotConsumeInviteForSignup = consumeInviteForSignup;
  globalThis.__tpPilotInvitesRequired = () => PILOT_INVITES_REQUIRED;

  function makeInviteCode(role, seq){
    const prefix = lc(role) === 'seller' ? 'SELLER' : (lc(role) === 'buyer' ? 'BUYER' : 'PILOT');
    const num = String(seq || (pilotInvites.length + 1)).padStart(3,'0');
    return `${prefix}-PILOT-${num}`;
  }
  function inviteSafe(inv){
    return {
      id: inv.id, code: inv.code, role: inv.role || 'any', label: inv.label || '', status: inv.status || 'active',
      maxUses: n(inv.maxUses, 1), usedCount: n(inv.usedCount, 0), remainingUses: Math.max(0, n(inv.maxUses,1)-n(inv.usedCount,0)),
      targetPhone: inv.targetPhone || '', category: inv.category || '', location: inv.location || '', expiresAt: inv.expiresAt || null,
      createdAt: inv.createdAt || null, createdBy: inv.createdBy || '', lastUsedAt: inv.lastUsedAt || null, lastUsedBy: inv.lastUsedBy || null,
      notes: inv.notes || ''
    };
  }
  function txForPhone(ph){ const p=phone(ph); return transactions.filter(t => phone(t.buyerPhone || t.fromPhone) === p || phone(t.sellerPhone || t.toPhone) === p); }
  function transactionRatingFeedback(){
    const out = [];
    for (const tx of (transactions || [])) {
      const ratings = Array.isArray(tx && tx.trustRatings) ? tx.trustRatings : [];
      for (const r of ratings) {
        if (!r) continue;
        out.push({
          id: r.id || `${tx.id || 'tx'}-${r.raterPhone || 'rater'}-${r.createdAt || ''}`,
          source: 'transaction_rating',
          createdAt: r.createdAt || tx.completedAt || tx.updatedAt || tx.createdAt || nowIso(),
          updatedAt: r.createdAt || tx.updatedAt || '',
          phone: phone(r.raterPhone || ''),
          role: r.raterRole || '',
          participantId: null,
          transactionId: tx.id || '',
          itemCode: tx.itemCode || tx.code || '',
          buyerPhone: phone(tx.buyerPhone || tx.fromPhone || ''),
          sellerPhone: phone(tx.sellerPhone || tx.toPhone || ''),
          targetPhone: phone(r.targetPhone || ''),
          targetRole: r.targetRole || '',
          easeRating: n(r.rating || 0,0),
          trustRating: n(r.trustLevel || r.rating || 0,0),
          paymentConfidence: n(r.paymentSeriousness || r.reliability || r.rating || 0,0),
          overallRating: n(r.rating || 0,0),
          communication: n(r.communication || 0,0),
          reliability: n(r.reliability || 0,0),
          itemAccuracy: n(r.itemAccuracy || 0,0),
          handover: n(r.handover || 0,0),
          cooperation: n(r.cooperation || 0,0),
          paymentSeriousness: n(r.paymentSeriousness || 0,0),
          wouldUseAgain: !!(r.wouldTradeAgain === true || String(r.wouldTradeAgain).toLowerCase() === 'yes'),
          comments: clean(r.comment || ''),
          amount: n(tx.amount || 0,0),
          txStatus: tx.status || ''
        });
      }
    }
    return out;
  }
  function allPilotFeedback(){
    const seen = new Set();
    const rows = [];
    for (const f of (pilotFeedback || [])) {
      if (!f) continue;
      const id = String(f.id || `${f.phone || f.userPhone || ''}-${f.createdAt || ''}-${f.transactionId || ''}`);
      if (seen.has(id)) continue;
      seen.add(id);
      rows.push(Object.assign({ source:'pilot_feedback' }, f));
    }
    for (const f of transactionRatingFeedback()) {
      const id = String(f.id || `${f.phone}-${f.transactionId}-${f.createdAt}`);
      if (seen.has(id)) continue;
      seen.add(id);
      rows.push(f);
    }
    return rows.sort((a,b)=>String(b.createdAt||'').localeCompare(String(a.createdAt||'')));
  }
  function pilotFeedbackRows(participantPhones){
    if (!(participantPhones instanceof Set)) return allPilotFeedback();
    return allPilotFeedback().filter(f =>
      participantPhones.has(phone(f.phone || f.userPhone || f.raterPhone)) ||
      participantPhones.has(phone(f.targetPhone)));
  }
  function feedbackForPhone(ph){ const p=phone(ph); return allPilotFeedback().filter(f => phone(f.phone || f.userPhone || f.raterPhone) === p); }
  function transactionResultRows(participantPhones){
    const scoped = participantPhones instanceof Set
      ? (transactions || []).filter(tx =>
          participantPhones.has(phone(tx.buyerPhone || tx.fromPhone)) ||
          participantPhones.has(phone(tx.sellerPhone || tx.toPhone)))
      : (transactions || []);
    return scoped.map(tx => {
      const ratings = Array.isArray(tx && tx.trustRatings) ? tx.trustRatings : [];
      const buyerRating = ratings.find(r => lc(r.raterRole) === 'buyer') || ratings.find(r => phone(r.raterPhone) === phone(tx.buyerPhone || tx.fromPhone));
      const sellerRating = ratings.find(r => lc(r.raterRole) === 'seller') || ratings.find(r => phone(r.raterPhone) === phone(tx.sellerPhone || tx.toPhone));
      const completed = ['completed','released','seller_paid','successful'].includes(lc(tx.status || tx.pilotStatus || '')) || !!tx.completedAt;
      return {
        txId: tx.id || '',
        itemCode: tx.itemCode || tx.code || '',
        buyerPhone: phone(tx.buyerPhone || tx.fromPhone || ''),
        sellerPhone: phone(tx.sellerPhone || tx.toPhone || ''),
        amount: n(tx.amount || 0,0),
        currency: tx.currency || 'ZMW',
        status: tx.status || '',
        paymentStatus: tx.paymentStatus || '',
        completed: completed ? 'yes' : 'no',
        disputeActive: tx.disputeActive ? 'yes' : 'no',
        createdAt: tx.createdAt || '',
        paidAt: tx.paidAt || '',
        completedAt: tx.completedAt || tx.releasedAt || '',
        buyerRated: buyerRating ? 'yes' : 'no',
        buyerRating: buyerRating ? n(buyerRating.rating || 0,0) : '',
        buyerTrust: buyerRating ? n(buyerRating.trustLevel || buyerRating.rating || 0,0) : '',
        buyerWouldTradeAgain: buyerRating ? (!!buyerRating.wouldTradeAgain ? 'yes' : 'no') : '',
        buyerComment: buyerRating ? clean(buyerRating.comment || '') : '',
        sellerRated: sellerRating ? 'yes' : 'no',
        sellerRating: sellerRating ? n(sellerRating.rating || 0,0) : '',
        sellerTrust: sellerRating ? n(sellerRating.trustLevel || sellerRating.rating || 0,0) : '',
        sellerWouldTradeAgain: sellerRating ? (!!sellerRating.wouldTradeAgain ? 'yes' : 'no') : '',
        sellerComment: sellerRating ? clean(sellerRating.comment || '') : '',
        feedbackCount: ratings.length
      };
    }).sort((a,b)=>String(b.createdAt||b.completedAt||'').localeCompare(String(a.createdAt||a.completedAt||'')));
  }
  function activationForParticipant(p, txs, fb){
    const ph=phone(p.phone), participantRole=lc(p.role||'buyer');
    const user=findUserByPhone(ph);
    const profile=(user&&user.profile)||{};
    const manual=Object.assign({
      ownerPhone:'', trainingCompleted:false, shareLinkTested:false,
      testTransactionCompleted:false, followUpRequired:false, followUpAt:null,
      blockerCode:'none', blockerNote:'', readinessStatus:'not_started', internalNote:''
    }, p.activation||{});
    const kycStatus=lc((user&&(user.kycStatus||user.kyc_status))||profile.kycStatus||'unsubmitted');
    const completedTxs=txs.filter(tx=>['completed','released','seller_paid','successful'].includes(lc(tx.status||tx.pilotStatus||''))||!!tx.completedAt);
    const participantRequests=(requests||[]).filter(row=>participantRole==='seller'?phone(row.toPhone||row.sellerPhone)===ph:phone(row.fromPhone||row.buyerPhone)===ph);
    const catalogueCount=participantRole==='seller'?(items||[]).filter(item=>phone(item.sellerPhone)===ph).length:0;
    const checks=[
      {key:'account',label:'Account created',passed:!!user,automatic:true},
      {key:'consent',label:'Pilot consent',passed:!!p.consentAccepted,automatic:true},
      {key:'kyc',label:'KYC ready',passed:['verified','approved','enhanced','complete','completed'].includes(kycStatus),automatic:true},
      ...(participantRole==='seller'?[{key:'catalogue',label:'Catalogue prepared',passed:catalogueCount>0,automatic:true},{key:'share_link',label:'Share link tested',passed:!!manual.shareLinkTested,automatic:false}]:[]),
      {key:'training',label:'Training completed',passed:!!manual.trainingCompleted,automatic:false},
      {key:'request',label:'First request activity',passed:participantRequests.length>0,automatic:true},
      {key:'transaction',label:'First transaction',passed:txs.length>0,automatic:true},
      {key:'test_transaction',label:'Test transaction checked',passed:!!manual.testTransactionCompleted||completedTxs.length>0,automatic:false},
      {key:'feedback',label:'Feedback submitted',passed:fb.length>0,automatic:true}
    ];
    const passed=checks.filter(row=>row.passed).length;
    const progress=checks.length?Math.round(passed*100/checks.length):0;
    const recommendedReadiness=progress===100&&!manual.followUpRequired&&lc(manual.blockerCode)==='none'?'ready':progress>=50?'in_progress':'not_started';
    return Object.assign({},manual,{
      kycStatus, catalogueCount, requestCount:participantRequests.length,
      transactionCount:txs.length, completedTransactionCount:completedTxs.length,
      targetTransactions:participantRole==='seller'?10:1,
      progress, passedChecks:passed, totalChecks:checks.length, checks,
      recommendedReadiness, updatedAt:manual.updatedAt||null, updatedBy:manual.updatedBy||''
    });
  }
  function participantSafe(p){
    const txs = txForPhone(p.phone);
    const fb = feedbackForPhone(p.phone);
    return Object.assign({}, p, { txCount: txs.length, feedbackCount: fb.length, totalValue: txs.reduce((s,t)=>s+n(t.amount,0),0), lastTxAt: txs.map(t=>t.createdAt||t.updatedAt||t.paidAt).filter(Boolean).sort().pop() || null, avgFeedback: fb.length ? Math.round(fb.reduce((s,x)=>s+n(x.overallRating || x.trustRating || x.easeRating,0),0) / fb.length * 10)/10 : null, activation:activationForParticipant(p,txs,fb) });
  }
  function allParticipants(){
    const byPhone = new Map();
    for (const p of pilotParticipants) byPhone.set(phone(p.phone), Object.assign({}, p));
    for (const u of users) {
      if (u && u.pilotOnboarding && u.pilotOnboarding.phone) {
        const p = Object.assign({}, u.pilotOnboarding, { phone:u.phone, role:u.role, name:(u.profile && (u.profile.displayName || u.profile.fullName || u.profile.businessName)) || u.pilotOnboarding.name || '' });
        byPhone.set(phone(p.phone), Object.assign(byPhone.get(phone(p.phone)) || {}, p));
      }
    }
    return Array.from(byPhone.values()).map(participantSafe);
  }
  function overview(){
    const participants = allParticipants();
    const invites = pilotInvites.map(inviteSafe);
    const sellers = participants.filter(p => lc(p.role)==='seller');
    const buyers = participants.filter(p => lc(p.role)==='buyer');
    const active = participants.filter(p => ['active','pending'].includes(lc(p.status || 'active')));
    const consent = participants.filter(p => !!p.consentAccepted);
    const phones = new Set(participants.map(p=>phone(p.phone)));
    const pilotTxs = transactions.filter(t => phones.has(phone(t.buyerPhone || t.fromPhone)) || phones.has(phone(t.sellerPhone || t.toPhone)));
    const completed = pilotTxs.filter(t => ['completed','released','seller_paid','successful'].includes(lc(t.status || t.pilotStatus || '')) || !!t.completedAt).length;
    const disputed = pilotTxs.filter(t => t.disputeActive || ['disputed','refund_requested'].includes(lc(t.status || ''))).length;
    const fb = pilotFeedbackRows(phones);
    const completionRate = pilotTxs.length ? Math.round(completed * 1000 / pilotTxs.length) / 10 : 0;
    const disputeRate = pilotTxs.length ? Math.round(disputed * 1000 / pilotTxs.length) / 10 : 0;
    const feedbackCoverage = completed ? Math.min(100, Math.round(fb.length * 1000 / completed) / 10) : 0;
    const wouldUseAgain = fb.filter(x=>!!x.wouldUseAgain).length;
    const wouldUseAgainRate = fb.length ? Math.round(wouldUseAgain * 1000 / fb.length) / 10 : 0;
    const completionHours = pilotTxs.map(tx => {
      const start = Date.parse(tx.createdAt || tx.paidAt || '');
      const end = Date.parse(tx.completedAt || tx.releasedAt || '');
      return Number.isFinite(start) && Number.isFinite(end) && end >= start ? (end - start) / 3600000 : null;
    }).filter(value => value != null);
    const averageCompletionHours = completionHours.length
      ? Math.round(completionHours.reduce((sum,value)=>sum+value,0) * 10 / completionHours.length) / 10
      : null;
    const flags = [
      { label:'Invite-code onboarding active', ok:invites.length>0, detail:`${invites.length} invite codes created`, action:'Generate buyer and seller pilot invite codes.', weight:2 },
      { label:'Pilot seller pool started', ok:sellers.length>=1, detail:`${sellers.length} sellers enrolled`, action:'Recruit at least 5 sellers in one high-trust category.', weight:2 },
      { label:'Pilot buyer pool started', ok:buyers.length>=3, detail:`${buyers.length} buyers enrolled`, action:'Recruit at least 10 controlled buyers.', weight:1 },
      { label:'Pilot consent captured', ok:participants.length===0 || consent.length===participants.length, detail:`${consent.length}/${participants.length} participants have pilot consent`, action:'Require pilot consent when invite codes are used.', weight:2 },
      { label:'Pilot transaction evidence exists', ok:pilotTxs.length>0, detail:`${pilotTxs.length} participant-linked transactions`, action:'Run controlled pilot transactions with invited users.', weight:2 },
      { label:'Feedback evidence collected', ok:fb.length>0 || pilotTxs.length===0, detail:`${fb.length} feedback responses`, action:'Ask participants to submit feedback after transactions.', weight:1 },
      { label:'Disputes under control', ok:disputed<=Math.max(1, Math.ceil(pilotTxs.length*0.2)), detail:`${disputed} disputed/open issue transactions`, action:'Track and resolve pilot disputes before partner review.', weight:1 },
    ];
    const totalWeight = flags.reduce((s,f)=>s+n(f.weight,1),0) || 1;
    const score = Math.round(flags.filter(f=>f.ok).reduce((s,f)=>s+n(f.weight,1),0)*100/totalWeight);
    const avgFeedback = fb.length ? Math.round(fb.reduce((s,x)=>s+n(x.overallRating || x.trustRating || x.easeRating,0),0)/fb.length*10)/10 : null;
    const resultGates = [
      { key:'volume', label:'Controlled transaction volume', passed:pilotTxs.length>=20, current:pilotTxs.length, target:'20 or more transactions' },
      { key:'completion', label:'Transaction completion', passed:completionRate>=80, current:`${completionRate}%`, target:'80% or higher' },
      { key:'disputes', label:'Dispute control', passed:disputeRate<=10, current:`${disputeRate}%`, target:'10% or lower' },
      { key:'feedback', label:'Feedback coverage', passed:feedbackCoverage>=70, current:`${feedbackCoverage}%`, target:'70% or higher' },
      { key:'satisfaction', label:'Participant satisfaction', passed:avgFeedback!=null&&avgFeedback>=4, current:avgFeedback==null?'No rating':`${avgFeedback}/5`, target:'4/5 or higher' },
      { key:'consent', label:'Participant consent', passed:participants.length>0&&consent.length===participants.length, current:`${consent.length}/${participants.length}`, target:'All participants' },
      { key:'open_disputes', label:'No unresolved pilot disputes', passed:disputed===0, current:disputed, target:'0 open disputes' }
    ];
    const passedResultGates = resultGates.filter(g=>g.passed).length;
    const hardReady = pilotTxs.length>=20 && completionRate>=80 && disputeRate<=10 && feedbackCoverage>=70 && avgFeedback!=null && avgFeedback>=4 && participants.length>0 && consent.length===participants.length && disputed===0;
    const conditionalReady = pilotTxs.length>=5 && completionRate>=60 && disputeRate<=20 && feedbackCoverage>=40 && participants.length>0;
    const pilotOutcome = hardReady ? 'ready' : (conditionalReady ? 'ready_with_conditions' : 'not_ready');
    const pilotOutcomeLabel = hardReady ? 'Ready for partner review' : (conditionalReady ? 'Ready with conditions' : 'Not ready');
    return { ok:true, generatedAt:nowIso(), stage:APP_STAGE, inviteRequired:PILOT_INVITES_REQUIRED, score, band:score>=85?'Pilot onboarding strong':score>=70?'Pilot onboarding moderate':score>=50?'Pilot onboarding early':'Pilot onboarding weak', pilotOutcome:{ code:pilotOutcome, label:pilotOutcomeLabel, passedGates:passedResultGates, totalGates:resultGates.length, gates:resultGates }, counts:{ invites:invites.length, activeInvites:invites.filter(i=>i.status==='active').length, participants:participants.length, activeParticipants:active.length, buyers:buyers.length, sellers:sellers.length, consentAccepted:consent.length, feedback:fb.length, participantTransactions:pilotTxs.length, completedTransactions:completed, disputedTransactions:disputed }, results:{ completionRate, disputeRate, feedbackCoverage, averageCompletionHours, totalValue:pilotTxs.reduce((sum,tx)=>sum+n(tx.amount,0),0) }, feedback:{ total:fb.length, average:avgFeedback, wouldUseAgain, wouldUseAgainRate, latest:fb.slice(0,10) }, flags, actionPlan:flags.filter(f=>!f.ok).sort((a,b)=>n(b.weight,1)-n(a.weight,1)).map(f=>({ issue:f.label, detail:f.detail, action:f.action })), participants, invites };
  }

  app.get('/api/pilot/invites/:code/validate', async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const inv = findInviteByCode(req.params.code);
    const valid = inviteValid(inv, (req.query && req.query.role) || 'any', (req.query && req.query.phone) || '');
    if (!valid.ok) return res.status(400).json({ ok:false, error:valid.error });
    res.json({ ok:true, invite:inviteSafe(inv), message:'Pilot invite is valid.' });
  });

  app.get('/api/pilot/me', requireAuth, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const participants = allParticipants();
    const me = participants.find(p=>phone(p.phone)===phone(req.user.phone)) || null;
    res.json({ ok:true, participant:me, feedback: feedbackForPhone(req.user.phone).slice(0,10), inviteRequired:PILOT_INVITES_REQUIRED });
  });

  app.post('/api/pilot/feedback', requireAuth, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const body=req.body||{};
    const participant = allParticipants().find(p=>phone(p.phone)===phone(req.user.phone)) || null;
    if (!participant) return res.status(403).json({ error:'Pilot feedback is available to invited pilot participants only.' });
    const entry={ id:uuid(), createdAt:nowIso(), updatedAt:nowIso(), phone:req.user.phone, role:req.user.role, participantId:participant.id || null, transactionId:clean(body.transactionId || body.txId || ''), easeRating:Math.max(1,Math.min(5,n(body.easeRating,0))), trustRating:Math.max(1,Math.min(5,n(body.trustRating,0))), paymentConfidence:Math.max(1,Math.min(5,n(body.paymentConfidence,0))), overallRating:Math.max(1,Math.min(5,n(body.overallRating,0))), wouldUseAgain:!!body.wouldUseAgain, comments:clean(body.comments || body.comment || '').slice(0,2000) };
    pilotFeedback.push(entry);
    if (pilotFeedback.length>5000) pilotFeedback.splice(0,pilotFeedback.length-5000);
    await pilotDbUpsert('feedback', entry).catch(()=>{});
    logAudit(req, 'pilot_feedback_submitted', { feedbackId:entry.id, phone:req.user.phone, overallRating:entry.overallRating, wouldUseAgain:entry.wouldUseAgain });
    res.json({ ok:true, feedback:entry });
  });

  app.get('/api/admin/pilot/onboarding/overview', requireAuth, requirePilotStaff, async (req,res)=>{ await pilotDbLoad().catch(()=>{}); res.json(overview()); });
  app.get('/api/admin/pilot/invites', requireAuth, requirePilotStaff, async (req,res)=>{ await pilotDbLoad().catch(()=>{}); res.json({ ok:true, invites: pilotInvites.map(inviteSafe).reverse() }); });
  app.post('/api/admin/pilot/invites', requireAuth, requirePilotWrite, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const body=req.body||{};
    const role = ['buyer','seller','any'].includes(lc(body.role)) ? lc(body.role) : 'buyer';
    const custom = code(body.code || '');
    const c = custom || makeInviteCode(role, pilotInvites.length + 1);
    if (findInviteByCode(c)) return res.status(400).json({ error:'Invite code already exists.' });
    const inv={ id:uuid(), code:c, role, label:clean(body.label || `${role} pilot invite`), status:'active', maxUses:Math.max(1,n(body.maxUses,PILOT_DEFAULT_MAX_USES)), usedCount:0, targetPhone:phone(body.targetPhone||''), category:clean(body.category||''), location:clean(body.location||''), expiresAt:body.expiresAt?new Date(body.expiresAt).toISOString():null, notes:clean(body.notes||''), createdAt:nowIso(), updatedAt:nowIso(), createdBy:req.user.phone };
    pilotInvites.push(inv);
    await pilotDbUpsert('invite', inv).catch(()=>{});
    logAudit(req,'pilot_invite_created',{code:inv.code, role:inv.role, maxUses:inv.maxUses});
    res.json({ ok:true, invite:inviteSafe(inv) });
  });
  app.post('/api/admin/pilot/invites/:id/status', requireAuth, requirePilotWrite, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const inv=pilotInvites.find(i=>String(i.id)===String(req.params.id) || code(i.code)===code(req.params.id));
    if(!inv) return res.status(404).json({ error:'Invite not found' });
    const status=lc((req.body||{}).status || 'active');
    if(!['active','paused','revoked','expired'].includes(status)) return res.status(400).json({ error:'Invalid invite status' });
    inv.status=status; inv.updatedAt=nowIso(); inv.updatedBy=req.user.phone;
    await pilotDbUpsert('invite', inv).catch(()=>{});
    logAudit(req,'pilot_invite_status_update',{code:inv.code,status});
    res.json({ ok:true, invite:inviteSafe(inv) });
  });

  app.get('/api/admin/pilot/participants', requireAuth, requirePilotStaff, async (req,res)=>{ await pilotDbLoad().catch(()=>{}); res.json({ ok:true, participants: allParticipants().sort((a,b)=>String(b.updatedAt||b.createdAt||'').localeCompare(String(a.updatedAt||a.createdAt||''))) }); });
  app.post('/api/admin/pilot/participants', requireAuth, requirePilotWrite, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const body=req.body||{}; const ph=phone(body.phone||body.userPhone);
    if(!ph) return res.status(400).json({ error:'Phone is required.' });
    const role=['buyer','seller'].includes(lc(body.role))?lc(body.role):'buyer';
    let p=pilotParticipants.find(x=>phone(x.phone)===ph);
    if(!p){ p={ id:uuid(), createdAt:nowIso(), phone:ph, source:'staff_added' }; pilotParticipants.push(p); }
    Object.assign(p,{ updatedAt:nowIso(), role, status:lc(body.status||p.status||'active'), name:clean(body.name||p.name||''), area:clean(body.area||body.location||p.area||''), category:clean(body.category||p.category||''), businessName:clean(body.businessName||p.businessName||''), consentAccepted:!!(body.consentAccepted || p.consentAccepted), consentAcceptedAt:p.consentAcceptedAt || (body.consentAccepted?nowIso():null), createdBy:p.createdBy||req.user.phone, notes:clean(body.notes||p.notes||'') });
    await pilotDbUpsert('participant', p).catch(()=>{});
    const user=findUserByPhone(ph); if(user){ user.pilotOnboarding=p; if(dbEnabled()) dbUpsertUser(user).catch(()=>{}); }
    logAudit(req,'pilot_participant_added',{phone:ph,role,status:p.status});
    res.json({ ok:true, participant:participantSafe(p) });
  });
  app.post('/api/admin/pilot/participants/:id/status', requireAuth, requirePilotWrite, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const id=String(req.params.id||'');
    const p=pilotParticipants.find(x=>String(x.id)===id || phone(x.phone)===phone(id));
    if(!p) return res.status(404).json({ error:'Participant not found' });
    const status=lc((req.body||{}).status || 'active');
    if(!['pending','active','suspended','completed','withdrawn'].includes(status)) return res.status(400).json({ error:'Invalid participant status' });
    p.status=status; p.updatedAt=nowIso(); p.statusReason=clean((req.body||{}).reason||''); p.updatedBy=req.user.phone;
    await pilotDbUpsert('participant', p).catch(()=>{});
    const user=findUserByPhone(p.phone); if(user){ user.pilotOnboarding=p; if(dbEnabled()) dbUpsertUser(user).catch(()=>{}); }
    logAudit(req,'pilot_participant_status_update',{phone:p.phone,status});
    res.json({ ok:true, participant:participantSafe(p) });
  });
  app.post('/api/admin/pilot/participants/:id/activation', requireAuth, requirePilotWrite, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const id=String(req.params.id||'');
    const p=pilotParticipants.find(x=>String(x.id)===id || phone(x.phone)===phone(id));
    if(!p) return res.status(404).json({ error:'Participant not found' });
    const body=req.body||{}, previous=p.activation||{};
    const readinessStatus=lc(body.readinessStatus||previous.readinessStatus||'not_started');
    const blockerCode=lc(body.blockerCode||previous.blockerCode||'none');
    if(!['not_started','in_progress','ready','paused','withdrawn'].includes(readinessStatus)) return res.status(400).json({ error:'Invalid readiness status.' });
    if(!['none','account','consent','kyc','catalogue','share_link','training','request','transaction','feedback','other'].includes(blockerCode)) return res.status(400).json({ error:'Invalid blocker category.' });
    const ownerPhone=phone(body.ownerPhone||previous.ownerPhone||'');
    if(ownerPhone){
      const owner=findUserByPhone(ownerPhone);
      if(!owner || !isInternalStaffRole(lc(owner.role))) return res.status(400).json({ error:'Activation owner must be an internal staff account.' });
    }
    const followUpAt=body.followUpAt?new Date(body.followUpAt):null;
    if(followUpAt && !Number.isFinite(followUpAt.getTime())) return res.status(400).json({ error:'Invalid follow-up date.' });
    p.activation={
      ownerPhone,
      trainingCompleted:body.trainingCompleted===true,
      trainingCompletedAt:body.trainingCompleted===true?(previous.trainingCompletedAt||nowIso()):null,
      shareLinkTested:body.shareLinkTested===true,
      shareLinkTestedAt:body.shareLinkTested===true?(previous.shareLinkTestedAt||nowIso()):null,
      testTransactionCompleted:body.testTransactionCompleted===true,
      testTransactionCompletedAt:body.testTransactionCompleted===true?(previous.testTransactionCompletedAt||nowIso()):null,
      followUpRequired:body.followUpRequired===true,
      followUpAt:followUpAt?followUpAt.toISOString():null,
      blockerCode, blockerNote:clean(body.blockerNote||'').slice(0,1000),
      readinessStatus, internalNote:clean(body.internalNote||'').slice(0,2000),
      updatedAt:nowIso(), updatedBy:req.user.phone
    };
    p.updatedAt=nowIso(); p.updatedBy=req.user.phone;
    await pilotDbUpsert('participant',p).catch(()=>{});
    const user=findUserByPhone(p.phone); if(user){ user.pilotOnboarding=p; if(dbEnabled()) dbUpsertUser(user).catch(()=>{}); }
    logAudit(req,'pilot_participant_activation_updated',{phone:p.phone,participantId:p.id,readinessStatus,blockerCode,ownerPhone,followUpRequired:p.activation.followUpRequired});
    res.json({ok:true,participant:participantSafe(p)});
  });

  app.get('/api/admin/pilot/feedback', requireAuth, requirePilotStaff, async (req,res)=>{ await pilotDbLoad().catch(()=>{}); res.json({ ok:true, feedback: allPilotFeedback().slice(0,500) }); });
  app.post('/api/admin/pilot/feedback', requireAuth, requirePilotWrite, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const body=req.body||{}; const ph=phone(body.phone||body.userPhone);
    if(!ph) return res.status(400).json({ error:'Phone is required.' });
    const entry={ id:uuid(), createdAt:nowIso(), updatedAt:nowIso(), phone:ph, role:lc(body.role||''), source:'staff_entered', transactionId:clean(body.transactionId||''), easeRating:n(body.easeRating,0), trustRating:n(body.trustRating,0), paymentConfidence:n(body.paymentConfidence,0), overallRating:n(body.overallRating,0), wouldUseAgain:!!body.wouldUseAgain, comments:clean(body.comments||'').slice(0,2000), createdBy:req.user.phone };
    pilotFeedback.push(entry); await pilotDbUpsert('feedback',entry).catch(()=>{}); logAudit(req,'pilot_feedback_staff_added',{phone:ph,feedbackId:entry.id}); res.json({ ok:true, feedback:entry });
  });

  app.get('/api/admin/pilot/onboarding/export', requireAuth, requirePilotStaff, async (req,res)=>{ await pilotDbLoad().catch(()=>{}); const o=overview(); const pilotPhones=new Set(o.participants.map(p=>phone(p.phone))); logAudit(req,'pilot_onboarding_exported',{participants:o.counts.participants,invites:o.counts.invites,outcome:o.pilotOutcome.code}); res.json({ ok:true, title:'TutoPay Controlled Pilot Results and Feedback Pack', generatedAt:nowIso(), generatedBy:{phone:req.user.phone,role:req.user.role}, nonCustodialStatement:'TutoPay manages participant onboarding, transaction workflow, evidence, confirmations, disputes, audit records and reconciliation metadata. Customer funds remain processed, held, settled, refunded or reversed by licensed PSP/mobile-money/banking partners.', pilotOutcome:o.pilotOutcome, resultSummary:o.results, feedbackSummary:o.feedback, overview:o, invites:o.invites, participants:o.participants, feedback:pilotFeedbackRows(pilotPhones).slice(0,1000), transactionResults:transactionResultRows(pilotPhones).slice(0,2000), nextRecommendedEvidence:o.pilotOutcome.code==='ready'?['Verify the exported results and feedback against the controlled pilot records.','Attach reconciliation evidence, compliance policies and the transaction-flow diagram.','Prepare the pack for PSP/BoZ pre-engagement review.']:o.pilotOutcome.gates.filter(g=>!g.passed).map(g=>`${g.label}: reach ${g.target} (current ${g.current}).`) }); });

  app.get('/api/admin/pilot/results.csv', requireAuth, requirePilotStaff, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const pilotPhones=new Set(allParticipants().map(p=>phone(p.phone)));
    const rows=[['tx_id','item_code','buyer_phone','seller_phone','amount','currency','status','payment_status','completed','dispute_active','created_at','paid_at','completed_at','buyer_rated','buyer_rating','buyer_trust','buyer_would_trade_again','buyer_comment','seller_rated','seller_rating','seller_trust','seller_would_trade_again','seller_comment','feedback_count']];
    for(const r of transactionResultRows(pilotPhones)) rows.push([r.txId,r.itemCode,r.buyerPhone,r.sellerPhone,r.amount,r.currency,r.status,r.paymentStatus,r.completed,r.disputeActive,r.createdAt,r.paidAt,r.completedAt,r.buyerRated,r.buyerRating,r.buyerTrust,r.buyerWouldTradeAgain,r.buyerComment,r.sellerRated,r.sellerRating,r.sellerTrust,r.sellerWouldTradeAgain,r.sellerComment,r.feedbackCount]);
    res.setHeader('Content-Type','text/csv');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-pilot-transaction-results.csv"');
    res.end(rows.map(row=>row.map(csvCell).join(',')).join('\n'));
  });
  app.get('/api/admin/pilot/feedback.csv', requireAuth, requirePilotStaff, async (req,res)=>{
    await pilotDbLoad().catch(()=>{});
    const pilotPhones=new Set(allParticipants().map(p=>phone(p.phone)));
    const rows=[['source','time','phone','role','transaction_id','target_phone','target_role','overall_rating','trust_rating','payment_confidence','communication','reliability','would_use_again','comment']];
    for(const f of pilotFeedbackRows(pilotPhones)) rows.push([f.source||'pilot_feedback',f.createdAt||'',f.phone||'',f.role||'',f.transactionId||'',f.targetPhone||'',f.targetRole||'',f.overallRating||'',f.trustRating||'',f.paymentConfidence||'',f.communication||'',f.reliability||'',f.wouldUseAgain?'yes':'no',f.comments||'']);
    res.setHeader('Content-Type','text/csv');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-pilot-feedback.csv"');
    res.end(rows.map(row=>row.map(csvCell).join(',')).join('\n'));
  });
  app.get('/api/admin/pilot/onboarding.csv', requireAuth, requirePilotStaff, async (req,res)=>{ await pilotDbLoad().catch(()=>{}); const rows=[['type','phone_or_code','role','status','name_or_label','area','category','consent','uses_or_tx','feedback_count','activation_progress','readiness_status','activation_owner','blocker','follow_up_at','created_at']]; for(const i of pilotInvites.map(inviteSafe)) rows.push(['invite',i.code,i.role,i.status,i.label,i.location,i.category,'',`${i.usedCount}/${i.maxUses}`,'','','','','','',i.createdAt||'']); for(const p of allParticipants()){const a=p.activation||{};rows.push(['participant',p.phone,p.role,p.status,p.name||'',p.area||'',p.category||'',p.consentAccepted?'yes':'no',p.txCount||0,p.feedbackCount||0,a.progress||0,a.readinessStatus||'not_started',a.ownerPhone||'',a.blockerCode||'none',a.followUpAt||'',p.createdAt||'']);} res.setHeader('Content-Type','text/csv'); res.setHeader('Content-Disposition','attachment; filename="tutopay-pilot-onboarding.csv"'); res.end(rows.map(row=>row.map(csvCell).join(',')).join('\n')); });
})();


/* ===== TutoPay: Controlled Pilot Validation backend =====
   Isolated from payment and case decision logic. It measures existing records
   and stores Admin pilot-cycle/checkpoint decisions for audit evidence.
*/
(function TP_CONTROLLED_PILOT_VALIDATION(){
  if (globalThis.__tpControlledPilotValidation) return;
  globalThis.__tpControlledPilotValidation = true;

  const runs = globalThis.__tpPilotValidationRuns || (globalThis.__tpPilotValidationRuns = []);
  let loaded = false;
  const clean = (value, max=500) => String(value == null ? "" : value).trim().slice(0, max);
  const lower = value => clean(value).toLowerCase();
  const number = (value, fallback=0) => Number.isFinite(Number(value)) ? Number(value) : fallback;
  const phone = value => clean(value, 40);
  const role = req => lower(req && req.user && req.user.role);
  const isStaff = req => role(req) === "admin" || isInternalStaffRole(role(req));
  const requirePilotValidationStaff = (req, res, next) => isStaff(req) ? next() : res.status(403).json({ error:"Internal staff access required." });
  const requirePilotValidationAdmin = (req, res, next) => role(req) === "admin" ? next() : res.status(403).json({ error:"Admin approval required." });

  async function ensureStore(){
    if (!dbEnabled() || !_pgPool) return false;
    await _pgPool.query(`
      CREATE TABLE IF NOT EXISTS tutopay_pilot_records (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        code TEXT,
        phone TEXT,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        data JSONB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS tutopay_pilot_records_kind_idx ON tutopay_pilot_records(kind);
    `);
    return true;
  }

  async function loadRuns(force=false){
    if (loaded && !force) return;
    if (!await ensureStore()) { loaded = true; return; }
    const result = await _pgPool.query(
      `SELECT data FROM tutopay_pilot_records WHERE kind = 'validation_run' ORDER BY updated_at ASC`
    );
    runs.length = 0;
    for (const row of result.rows || []) if (row.data) runs.push(row.data);
    loaded = true;
  }

  async function saveRun(run){
    if (!run || !run.id || !await ensureStore()) return;
    await _pgPool.query(
      `INSERT INTO tutopay_pilot_records (id, kind, data, updated_at)
       VALUES ($1, 'validation_run', $2::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data, updated_at=NOW()`,
      [String(run.id), JSON.stringify(run)]
    );
  }

  function participants(){
    const result = new Map();
    for (const entry of globalThis.__tpPilotParticipants || []) {
      if (entry && phone(entry.phone)) result.set(phone(entry.phone), Object.assign({}, entry));
    }
    for (const user of users || []) {
      if (!user || !user.pilotOnboarding || !phone(user.phone)) continue;
      result.set(phone(user.phone), Object.assign({}, result.get(phone(user.phone)) || {}, user.pilotOnboarding, {
        phone:phone(user.phone),
        role:lower(user.role),
      }));
    }
    return Array.from(result.values());
  }

  function transactionTime(tx){
    return Date.parse(tx && (tx.createdAt || tx.paidAt || tx.updatedAt) || "") || 0;
  }

  function completed(tx){
    const status = lower(tx && (tx.status || tx.pilotStatus));
    const payout = lower(tx && tx.disbursement && tx.disbursement.status);
    return ["completed","released","seller_paid","successful"].includes(status) || payout === "successful" || !!(tx && tx.completedAt);
  }

  function snapshot(run){
    const startMs = Date.parse(run.startAt || "") || 0;
    const endMs = Date.parse(run.endAt || "") || Number.MAX_SAFE_INTEGER;
    const enrolled = participants().filter(row => ["active","completed","pending"].includes(lower(row.status || "active")));
    const sellers = enrolled.filter(row => lower(row.role) === "seller");
    const buyers = enrolled.filter(row => lower(row.role) === "buyer");
    const sellerPhones = new Set(sellers.map(row => phone(row.phone)));
    const buyerPhones = new Set(buyers.map(row => phone(row.phone)));
    const rows = (transactions || []).filter(tx => {
      const at = transactionTime(tx);
      if (at && (at < startMs || at > endMs)) return false;
      const sellerPhone = phone(tx.sellerPhone || tx.toPhone);
      const buyerPhone = phone(tx.buyerPhone || tx.fromPhone);
      return sellerPhones.has(sellerPhone) || buyerPhones.has(buyerPhone);
    });
    const completedRows = rows.filter(completed);
    const disputedRows = rows.filter(tx => !!tx.disputeActive || ["disputed","refund_requested"].includes(lower(tx.status)));
    const openDisputes = rows.filter(tx => !!tx.disputeActive || lower(tx.status) === "disputed").length;
    const paidRows = rows.filter(tx => lower(tx.paymentStatus) === "paid" || completed(tx));
    const collectionMatched = paidRows.filter(tx => !!tx.collectionReconciled).length;
    const payoutRows = completedRows.filter(tx => {
      const payout = lower(tx && tx.disbursement && tx.disbursement.status);
      return payout === "successful" || ["completed","released","seller_paid"].includes(lower(tx.status));
    });
    const payoutMatched = payoutRows.filter(tx => !!tx.payoutReconciled).length;
    const feedback = globalThis.__tpPilotFeedback || [];
    const feedbackTxIds = new Set(feedback.map(row => clean(row && (row.transactionId || row.txId), 120)).filter(Boolean));
    for (const tx of rows) {
      if (Array.isArray(tx.trustRatings) && tx.trustRatings.length) feedbackTxIds.add(String(tx.id));
    }
    const sellerProgress = sellers.map(seller => {
      const sellerPhone = phone(seller.phone);
      const sellerTransactions = rows.filter(tx => phone(tx.sellerPhone || tx.toPhone) === sellerPhone);
      const completedCount = sellerTransactions.filter(completed).length;
      return {
        phone:sellerPhone,
        name:clean(seller.name || seller.businessName || "", 120),
        completed:completedCount,
        total:sellerTransactions.length,
        target:run.transactionsPerSeller,
        passed:completedCount >= run.transactionsPerSeller,
      };
    }).sort((a,b) => a.passed === b.passed ? b.completed - a.completed : Number(a.passed) - Number(b.passed));
    const disputeRate = rows.length ? Math.round((disputedRows.length / rows.length) * 1000) / 10 : 0;
    const feedbackCoverage = completedRows.length ? Math.round((completedRows.filter(tx => feedbackTxIds.has(String(tx.id))).length / completedRows.length) * 100) : 0;
    const gates = [
      { key:"seller_pool", label:"Seller cohort", passed:sellers.length >= run.targetSellers, detail:`${sellers.length}/${run.targetSellers} enrolled sellers` },
      { key:"buyer_pool", label:"Buyer cohort", passed:buyers.length >= run.targetBuyers, detail:`${buyers.length}/${run.targetBuyers} enrolled buyers` },
      { key:"seller_targets", label:"Transactions per seller", passed:sellerProgress.length >= run.targetSellers && sellerProgress.filter(row => row.passed).length >= run.targetSellers, detail:`${sellerProgress.filter(row => row.passed).length}/${run.targetSellers} sellers reached ${run.transactionsPerSeller}` },
      { key:"disputes", label:"Dispute control", passed:rows.length > 0 && disputeRate <= run.maxDisputeRate && openDisputes === 0, detail:`${disputeRate}% dispute rate · ${openDisputes} still open` },
      { key:"collections", label:"Collection reconciliation", passed:paidRows.length > 0 && collectionMatched === paidRows.length, detail:`${collectionMatched}/${paidRows.length} paid collections matched` },
      { key:"payouts", label:"Payout reconciliation", passed:payoutRows.length > 0 && payoutMatched === payoutRows.length, detail:`${payoutMatched}/${payoutRows.length} completed payouts matched` },
      { key:"feedback", label:"Participant feedback", passed:completedRows.length > 0 && feedbackCoverage >= run.minFeedbackCoverage, detail:`${feedbackCoverage}% of completed transactions have feedback` },
    ];
    const passed = gates.filter(gate => gate.passed).length;
    return {
      generatedAt:nowIso(),
      run:Object.assign({}, run),
      counts:{ sellers:sellers.length, buyers:buyers.length, transactions:rows.length, completed:completedRows.length, disputed:disputedRows.length, openDisputes },
      rates:{ disputeRate, feedbackCoverage, collectionReconciliation:paidRows.length ? Math.round(collectionMatched / paidRows.length * 100) : 0, payoutReconciliation:payoutRows.length ? Math.round(payoutMatched / payoutRows.length * 100) : 0 },
      sellerProgress,
      gates,
      score:gates.length ? Math.round(passed / gates.length * 100) : 0,
      suggestedDecision:passed === gates.length ? "ready" : "continue",
      nonCustodialNote:"Pilot validation measures TutoPay workflow evidence. Licensed payment partners remain responsible for regulated collections, payouts, refunds and settlement.",
    };
  }

  function safeRun(input, actor){
    const start = input.startAt ? new Date(input.startAt) : new Date();
    const end = input.endAt ? new Date(input.endAt) : new Date(start.getTime() + 7 * 86400000);
    if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || end <= start) return null;
    const now = nowIso();
    return {
      id:uuid(),
      label:clean(input.label || `Controlled pilot ${start.toISOString().slice(0,10)}`, 120),
      category:clean(input.category || "general marketplace", 80),
      location:clean(input.location || "Lusaka", 80),
      startAt:start.toISOString(),
      endAt:end.toISOString(),
      targetSellers:Math.max(1, Math.min(100, Math.round(number(input.targetSellers, 10)))),
      targetBuyers:Math.max(1, Math.min(500, Math.round(number(input.targetBuyers, 10)))),
      transactionsPerSeller:Math.max(1, Math.min(100, Math.round(number(input.transactionsPerSeller, 10)))),
      maxDisputeRate:Math.max(0, Math.min(100, number(input.maxDisputeRate, 10))),
      minFeedbackCoverage:Math.max(0, Math.min(100, number(input.minFeedbackCoverage, 70))),
      status:"active",
      checkpoints:[],
      createdAt:now,
      updatedAt:now,
      createdBy:actor,
    };
  }

  app.get("/api/admin/pilot/validation", requireAuth, requirePilotValidationStaff, async (req, res) => {
    await loadRuns().catch(() => {});
    const ordered = runs.slice().sort((a,b) => String(b.updatedAt || b.createdAt || "").localeCompare(String(a.updatedAt || a.createdAt || "")));
    const selected = ordered.find(run => run.status === "active") || ordered[0] || null;
    res.json({ ok:true, active:selected ? snapshot(selected) : null, runs:ordered.map(run => ({ id:run.id, label:run.label, status:run.status, startAt:run.startAt, endAt:run.endAt, updatedAt:run.updatedAt, checkpoints:(run.checkpoints || []).length })) });
  });

  app.post("/api/admin/pilot/validation/runs", requireAuth, requirePilotValidationAdmin, async (req, res) => {
    await loadRuns().catch(() => {});
    if (runs.some(run => run.status === "active")) return res.status(409).json({ error:"Close or place the active pilot cycle on hold before creating another." });
    const run = safeRun(req.body || {}, req.user.phone);
    if (!run) return res.status(400).json({ error:"Pilot end date must be later than its start date." });
    runs.push(run);
    await saveRun(run);
    logAudit(req, "pilot_validation_run_created", { runId:run.id, label:run.label, startAt:run.startAt, endAt:run.endAt });
    res.json({ ok:true, validation:snapshot(run) });
  });

  app.post("/api/admin/pilot/validation/runs/:id/checkpoint", requireAuth, requirePilotValidationAdmin, async (req, res) => {
    await loadRuns().catch(() => {});
    const run = runs.find(row => String(row.id) === String(req.params.id));
    if (!run) return res.status(404).json({ error:"Pilot validation cycle not found." });
    const decision = lower((req.body || {}).decision);
    if (!["continue","hold","ready","not_ready"].includes(decision)) return res.status(400).json({ error:"Select continue, hold, ready or not ready." });
    const note = clean((req.body || {}).note, 2000);
    if (note.length < 8) return res.status(400).json({ error:"Add a clear checkpoint note of at least 8 characters." });
    const evidence = snapshot(run);
    if (decision === "ready" && evidence.suggestedDecision !== "ready") {
      return res.status(409).json({ error:"This cycle cannot be marked ready until every validation gate has passed." });
    }
    const checkpoint = { id:uuid(), decision, note, score:evidence.score, gates:evidence.gates, at:nowIso(), byPhone:req.user.phone, byRole:req.user.role };
    run.checkpoints = Array.isArray(run.checkpoints) ? run.checkpoints : [];
    run.checkpoints.push(checkpoint);
    run.updatedAt = checkpoint.at;
    if (decision === "hold") run.status = "hold";
    if (decision === "ready") run.status = "completed";
    await saveRun(run);
    logAudit(req, "pilot_validation_checkpoint_recorded", { runId:run.id, decision, score:evidence.score });
    res.json({ ok:true, checkpoint, validation:snapshot(run) });
  });

  app.post("/api/admin/pilot/validation/runs/:id/status", requireAuth, requirePilotValidationAdmin, async (req, res) => {
    await loadRuns().catch(() => {});
    const run = runs.find(row => String(row.id) === String(req.params.id));
    if (!run) return res.status(404).json({ error:"Pilot validation cycle not found." });
    const status = lower((req.body || {}).status);
    if (!["active","hold","completed","cancelled"].includes(status)) return res.status(400).json({ error:"Invalid pilot-cycle status." });
    if (status === "active" && runs.some(row => row.id !== run.id && row.status === "active")) return res.status(409).json({ error:"Another pilot cycle is already active." });
    run.status = status;
    run.updatedAt = nowIso();
    run.updatedBy = req.user.phone;
    await saveRun(run);
    logAudit(req, "pilot_validation_status_changed", { runId:run.id, status });
    res.json({ ok:true, validation:snapshot(run) });
  });

  app.get("/api/admin/pilot/validation/export", requireAuth, requirePilotValidationStaff, async (req, res) => {
    await loadRuns().catch(() => {});
    const run = runs.find(row => String(row.id) === String(req.query && req.query.runId)) || runs.find(row => row.status === "active") || runs[0];
    if (!run) return res.status(404).json({ error:"No pilot validation cycle exists yet." });
    logAudit(req, "pilot_validation_exported", { runId:run.id });
    res.json({ ok:true, title:"TutoPay Controlled Pilot Validation Report", exportedAt:nowIso(), exportedBy:{ phone:req.user.phone, role:req.user.role }, validation:snapshot(run) });
  });

  console.log("[TutoPay] Controlled pilot validation API loaded");
})();

/* ===== Pilot launch runbook + Admin go/no-go gate =====
   Coordinates launch operations only. It cannot approve KYC, decide cases,
   reconcile records or initiate money movement.
*/
(() => {
  if (globalThis.__tpPilotLaunchRunbookApi) return;
  globalThis.__tpPilotLaunchRunbookApi = true;
  const recordId="pilot-launch-runbook-current";
  const memory=globalThis.__tpPilotLaunchRunbook || (globalThis.__tpPilotLaunchRunbook={
    id:recordId,label:"TutoPay controlled pilot launch",status:"draft",launchAt:null,
    coordinatorPhone:"",supportLeadPhone:"",notes:"",
    checks:{staffBriefing:false,supportCoverage:false,escalationRoute:false,paymentPathTested:false,participantCommunication:false,stopProcedure:false},
    decisions:[],updatedAt:null,updatedBy:""
  });
  let loaded=false;
  const clean=(value,max=1000)=>String(value==null?"":value).trim().slice(0,max);
  const lower=value=>clean(value,80).toLowerCase();
  const phone=value=>clean(value,40).replace(/\s+/g,"");
  const role=req=>lower(req&&req.user&&req.user.role);
  const staffGate=(req,res,next)=>(role(req)==="admin"||isInternalStaffRole(role(req)))?next():res.status(403).json({error:"Internal staff access required."});
  const adminGate=(req,res,next)=>role(req)==="admin"?next():res.status(403).json({error:"Admin approval required."});
  async function ensureStore(){
    if(!dbEnabled()||!_pgPool)return false;
    await _pgPool.query(`CREATE TABLE IF NOT EXISTS tutopay_pilot_records (id TEXT PRIMARY KEY,kind TEXT NOT NULL,code TEXT,phone TEXT,updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),data JSONB NOT NULL)`);
    return true;
  }
  async function load(){
    if(loaded)return;
    try{
      if(await ensureStore()){
        const result=await _pgPool.query(`SELECT data FROM tutopay_pilot_records WHERE id=$1 AND kind='launch_runbook' LIMIT 1`,[recordId]);
        if(result.rows&&result.rows[0]&&result.rows[0].data)Object.assign(memory,result.rows[0].data);
      }
    }catch(error){console.warn("[pilot-launch] load fallback:",error&&error.message?error.message:error);}
    loaded=true;
  }
  async function save(){
    try{
      if(await ensureStore())await _pgPool.query(`INSERT INTO tutopay_pilot_records(id,kind,data,updated_at) VALUES($1,'launch_runbook',$2::jsonb,NOW()) ON CONFLICT(id) DO UPDATE SET kind='launch_runbook',data=EXCLUDED.data,updated_at=NOW()`,[recordId,JSON.stringify(memory)]);
    }catch(error){console.warn("[pilot-launch] save fallback:",error&&error.message?error.message:error);}
  }
  function participants(){
    const map=new Map();
    for(const p of globalThis.__tpPilotParticipants||[])if(p&&phone(p.phone))map.set(phone(p.phone),Object.assign({},p));
    for(const user of users||[]){
      if(!user||!user.pilotOnboarding||!phone(user.phone))continue;
      map.set(phone(user.phone),Object.assign({},map.get(phone(user.phone))||{},user.pilotOnboarding,{phone:phone(user.phone),role:lower(user.role)}));
    }
    return Array.from(map.values()).filter(p=>!["withdrawn","suspended"].includes(lower(p.status)));
  }
  function openPilotCases(participantPhones){
    const store=globalThis.__tpIssueCaseStore;
    if(!store||typeof store.values!=="function")return [];
    const terminal=new Set(["completed","released","refunded","rejected","cancelled","canceled","closed","resolved"]);
    return Array.from(store.values()).filter(row=>{
      if(!row||terminal.has(lower(row.status)))return false;
      const tx=(transactions||[]).find(item=>String(item.id)===String(row.txId||""));
      const buyer=phone(row.buyerPhone||(tx&&(tx.buyerPhone||tx.fromPhone)));
      const seller=phone(row.sellerPhone||(tx&&(tx.sellerPhone||tx.toPhone)));
      return participantPhones.has(buyer)||participantPhones.has(seller);
    });
  }
  function snapshot(){
    const cohort=participants(), sellers=cohort.filter(p=>lower(p.role)==="seller"), buyers=cohort.filter(p=>lower(p.role)==="buyer");
    const phones=new Set(cohort.map(p=>phone(p.phone)));
    const ready=cohort.filter(p=>lower(p.activation&&p.activation.readinessStatus)==="ready");
    const consent=cohort.filter(p=>!!p.consentAccepted);
    const blockers=cohort.filter(p=>p.activation&&(lower(p.activation.blockerCode||"none")!=="none"||p.activation.followUpRequired));
    const cases=openPilotCases(phones);
    const c=memory.checks||{};
    const gates=[
      {key:"schedule",label:"Launch schedule and coordinator",passed:!!memory.launchAt&&!!phone(memory.coordinatorPhone),detail:memory.launchAt?`${memory.launchAt} · ${phone(memory.coordinatorPhone)||"coordinator missing"}`:"Launch date not set"},
      {key:"cohort",label:"Controlled participant cohort",passed:sellers.length>=1&&buyers.length>=3,detail:`${sellers.length} seller(s) · ${buyers.length} buyer(s)`},
      {key:"activation",label:"Participant activation",passed:cohort.length>0&&ready.length===cohort.length,detail:`${ready.length}/${cohort.length} marked ready`},
      {key:"consent",label:"Participant consent",passed:cohort.length>0&&consent.length===cohort.length,detail:`${consent.length}/${cohort.length} consent records`},
      {key:"blockers",label:"No unresolved activation blockers",passed:blockers.length===0,detail:`${blockers.length} participant blocker/follow-up record(s)`},
      {key:"cases",label:"No open pilot cases",passed:cases.length===0,detail:`${cases.length} open participant case(s)`},
      {key:"staff_briefing",label:"Staff launch briefing",passed:!!c.staffBriefing,detail:c.staffBriefing?"Confirmed":"Not confirmed"},
      {key:"support",label:"Support coverage assigned",passed:!!c.supportCoverage&&!!phone(memory.supportLeadPhone),detail:c.supportCoverage?`Lead: ${phone(memory.supportLeadPhone)||"missing"}`:"Not confirmed"},
      {key:"escalation",label:"Incident escalation route",passed:!!c.escalationRoute,detail:c.escalationRoute?"Confirmed":"Not confirmed"},
      {key:"payment_test",label:"Partner payment path tested",passed:!!c.paymentPathTested,detail:c.paymentPathTested?"Confirmed":"Not confirmed"},
      {key:"communication",label:"Participant launch communication",passed:!!c.participantCommunication,detail:c.participantCommunication?"Confirmed":"Not confirmed"},
      {key:"stop_procedure",label:"Pause/stop procedure briefed",passed:!!c.stopProcedure,detail:c.stopProcedure?"Confirmed":"Not confirmed"}
    ];
    const passed=gates.filter(g=>g.passed).length;
    return {ok:true,generatedAt:nowIso(),runbook:Object.assign({},memory,{checks:Object.assign({},c),decisions:(memory.decisions||[]).slice().reverse().slice(0,30)}),summary:{participants:cohort.length,sellers:sellers.length,buyers:buyers.length,readyParticipants:ready.length,openCases:cases.length,blockers:blockers.length,passedGates:passed,totalGates:gates.length,score:gates.length?Math.round(passed*100/gates.length):0,allPassed:passed===gates.length},gates,note:"This launch gate coordinates a controlled pilot. Licensed payment partners remain responsible for regulated funds movement."};
  }
  app.get("/api/admin/pilot/launch-runbook",requireAuth,staffGate,async(req,res)=>{await load();res.json(snapshot());});
  app.post("/api/admin/pilot/launch-runbook",requireAuth,adminGate,async(req,res)=>{
    await load();const body=req.body||{},launchAt=body.launchAt?new Date(body.launchAt):null;
    if(launchAt&&!Number.isFinite(launchAt.getTime()))return res.status(400).json({error:"Enter a valid pilot launch date."});
    const coordinatorPhone=phone(body.coordinatorPhone||"");
    const supportLeadPhone=phone(body.supportLeadPhone||"");
    for(const [label,value] of [["Coordinator",coordinatorPhone],["Support lead",supportLeadPhone]]){
      if(!value)continue;const user=findUserByPhone(value);
      if(!user||!isInternalStaffRole(lower(user.role)))return res.status(400).json({error:`${label} must be an internal staff account.`});
    }
    memory.label=clean(body.label||memory.label,160)||"TutoPay controlled pilot launch";
    memory.launchAt=launchAt?launchAt.toISOString():null;
    memory.coordinatorPhone=coordinatorPhone;memory.supportLeadPhone=supportLeadPhone;
    memory.notes=clean(body.notes||"",2500);
    const checks=body.checks||{};
    memory.checks={staffBriefing:checks.staffBriefing===true,supportCoverage:checks.supportCoverage===true,escalationRoute:checks.escalationRoute===true,paymentPathTested:checks.paymentPathTested===true,participantCommunication:checks.participantCommunication===true,stopProcedure:checks.stopProcedure===true};
    memory.updatedAt=nowIso();memory.updatedBy=req.user.phone;
    await save();logAudit(req,"pilot_launch_runbook_updated",{launchAt:memory.launchAt,coordinatorPhone,supportLeadPhone,checks:memory.checks});
    res.json(snapshot());
  });
  app.post("/api/admin/pilot/launch-runbook/decision",requireAuth,adminGate,async(req,res)=>{
    await load();const body=req.body||{},decision=lower(body.decision),note=clean(body.note||"",2000);
    if(!["hold","ready_to_launch","launched","closed"].includes(decision))return res.status(400).json({error:"Select hold, ready to launch, launched or closed."});
    if(note.length<8)return res.status(400).json({error:"Add a clear decision note of at least 8 characters."});
    const evidence=snapshot();
    if(["ready_to_launch","launched"].includes(decision)&&!evidence.summary.allPassed)return res.status(409).json({error:"The pilot cannot pass the final gate until every launch control passes."});
    if(decision==="launched"&&memory.status!=="ready_to_launch")return res.status(409).json({error:"Admin must first approve Ready to launch before confirming launch."});
    const entry={id:uuid(),decision,note,score:evidence.summary.score,gates:evidence.gates,at:nowIso(),byPhone:req.user.phone,byRole:req.user.role};
    memory.status=decision;memory.decisions=Array.isArray(memory.decisions)?memory.decisions:[];memory.decisions.push(entry);memory.updatedAt=entry.at;memory.updatedBy=req.user.phone;
    await save();logAudit(req,"pilot_launch_decision_recorded",{decision,score:entry.score});
    res.json({ok:true,decision:entry,readiness:snapshot()});
  });
  app.get("/api/admin/pilot/launch-runbook/export",requireAuth,staffGate,async(req,res)=>{await load();logAudit(req,"pilot_launch_runbook_exported",{status:memory.status});res.json(Object.assign({title:"TutoPay Controlled Pilot Launch Runbook",exportedAt:nowIso(),exportedBy:{phone:req.user.phone,role:req.user.role}},snapshot()));});
  globalThis.__tpPilotLaunchRunbookSnapshot=async()=>{await load();return snapshot();};
  console.log("[TutoPay] Pilot launch runbook API loaded");
})();

/* ===== Controlled Pilot Launch Kit =====
   A read-only operating pack generated from the existing launch runbook.
   It creates no new workflow state and cannot approve, restrict or move money.
*/
(() => {
  if(globalThis.__tpPilotLaunchKitApi)return;
  globalThis.__tpPilotLaunchKitApi=true;
  const clean=(value,max=1000)=>String(value==null?"":value).trim().slice(0,max);
  const lower=value=>clean(value,80).toLowerCase();
  const esc=value=>clean(value,10000).replace(/[&<>"']/g,ch=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
  const staffGate=(req,res,next)=>{
    const role=lower(req&&req.user&&req.user.role);
    return (role==="admin"||isInternalStaffRole(role))?next():res.status(403).json({error:"Internal staff access required."});
  };
  const launchText=value=>{
    if(!value)return "Not scheduled";
    const date=new Date(value);
    return Number.isNaN(date.getTime())?"Not scheduled":date.toLocaleString("en-ZM",{dateStyle:"medium",timeStyle:"short",timeZone:"Africa/Lusaka"});
  };
  async function build(req){
    const readiness=typeof globalThis.__tpPilotLaunchRunbookSnapshot==="function"
      ?await globalThis.__tpPilotLaunchRunbookSnapshot()
      :{runbook:{},summary:{},gates:[]};
    const runbook=readiness.runbook||{}, summary=readiness.summary||{};
    const coordinator=runbook.coordinatorPhone||"Not assigned";
    const supportLead=runbook.supportLeadPhone||"Not assigned";
    const launchAt=launchText(runbook.launchAt);
    const commonBoundary="TutoPay coordinates transaction workflow, evidence, confirmations and support. Licensed payment partners process, hold, settle, refund or reverse customer funds.";
    const guides=[
      {id:"seller",title:"Seller Pilot Guide",audience:"Enrolled pilot sellers",purpose:"List genuine items, answer buyer requests clearly and follow the controlled transaction process.",steps:[
        "Confirm your profile, KYC status, catalogue item details, price, stock and item images before sharing a link.",
        "Share only the item-specific TutoPay link supplied from your catalogue.",
        "Reply to each buyer request using the structured availability, delivery or collection and offer fields.",
        "Do not mark an item delivered or collected before the agreed handover actually occurs.",
        "Keep receipts, delivery proof and item-condition evidence available until the transaction is closed.",
        `Report transaction problems through TutoPay support. Pilot support lead: ${supportLead}.`
      ]},
      {id:"buyer",title:"Buyer Pilot Guide",audience:"Enrolled pilot buyers",purpose:"Use TutoPay links and confirmations carefully so every test transaction leaves reliable evidence.",steps:[
        "Open the seller's item-specific TutoPay link and confirm the seller, item, price and terms.",
        "Create or use your own TutoPay account; never use another participant's account.",
        "Send a request and review the seller's structured reply before starting a transaction.",
        "Follow only the payment instruction shown for the controlled pilot; never send money based on an unrelated message.",
        "Inspect the item before confirming collection or delivery.",
        `Raise an issue from the transaction record and attach clear evidence when something is wrong. Support lead: ${supportLead}.`
      ]},
      {id:"staff",title:"Staff Operating Procedure",audience:"Admin, Risk, Finance, Accounts and Compliance",purpose:"Keep the pilot controlled, traceable and role-separated.",steps:[
        `Opening lead confirms the launch window (${launchAt}), staff coverage and system availability.`,
        "Compliance confirms participant eligibility and records recommendations; Admin makes final restriction or approval decisions.",
        "Risk owns participant cases, evidence requests and recommendations; Admin makes final case decisions.",
        "Finance validates and executes only authorised financial instructions through configured partner controls.",
        "Accounts matches partner statements, records discrepancies and closes reconciliation.",
        "Every material action must carry an audit event, internal note or case-linked communication."
      ]},
      {id:"evidence",title:"Dispute and Evidence Guide",audience:"Participants and case staff",purpose:"Make evidence requests specific, attributable and reviewable.",steps:[
        "State exactly what fact is disputed and the outcome requested.",
        "Upload the clearest available original image or document and add a short explanation.",
        "Staff evidence requests must name the buyer, seller or both and include a response deadline.",
        "Participant responses remain linked to the case, author and request that produced them.",
        "Risk records findings and recommendation; Admin records the final decision and reason.",
        "Finance and Accounts act only on the resulting authorised instruction and partner evidence."
      ]}
    ];
    const openingChecklist=[
      "Confirm the final readiness gate and Admin launch status.",
      "Confirm coordinator, support lead and specialist staff coverage.",
      "Check participant activation, consent, KYC and unresolved blockers.",
      "Check PSP configuration or approved manual pilot payment procedure.",
      "Check open cases, overdue tasks, failed callbacks and unreconciled money events.",
      "Send the launch-day participant message and record the communication."
    ];
    const closingChecklist=[
      "Review transactions created, completed, cancelled and disputed during the day.",
      "Confirm payment, payout, refund and reconciliation exceptions are assigned.",
      "Review participant feedback and unresolved support messages.",
      "Record incidents, actions, owners and next response deadlines.",
      "Confirm evidence and audit records are available.",
      "Record continue, hold or stop recommendation for the next operating period."
    ];
    const escalation=[
      {trigger:"Participant safety, fraud indicator or account misuse",owner:"Risk",next:"Admin",target:"Immediate assignment"},
      {trigger:"KYC, sanctions, policy or identity concern",owner:"Compliance",next:"Admin",target:"Same operating day"},
      {trigger:"Collection, refund, payout or partner-rail failure",owner:"Finance",next:"Accounts / Admin",target:"Immediate containment"},
      {trigger:"Statement mismatch or missing partner reference",owner:"Accounts",next:"Finance / Admin",target:"Before financial closure"},
      {trigger:"System-wide outage, data exposure or repeated callback failure",owner:"Coordinator",next:"Admin and relevant specialists",target:"Pause affected pilot activity"}
    ];
    const templates=[
      {id:"seller_invite",title:"Seller invitation",text:`You have been selected for the TutoPay controlled pilot scheduled for ${launchAt}. Please complete your activation checklist, confirm your catalogue items and attend the participant briefing before sharing item links. Support: ${supportLead}.`},
      {id:"buyer_invite",title:"Buyer invitation",text:`You have been invited to test the TutoPay controlled marketplace workflow from ${launchAt}. Use only the item link supplied by an enrolled seller, review every term before proceeding and report problems through the transaction record. Support: ${supportLead}.`},
      {id:"staff_launch",title:"Staff launch notice",text:`Controlled pilot launch window: ${launchAt}. Coordinator: ${coordinator}. Support lead: ${supportLead}. Review assigned coverage, open tasks and the escalation matrix before the launch window begins.`},
      {id:"incident_update",title:"Participant incident update",text:"Your report has been received and linked to the relevant TutoPay record. The assigned team is reviewing the information. Please use the case request area for any additional evidence and do not create duplicate reports."},
      {id:"pause_notice",title:"Pilot pause notice",text:"The affected pilot activity has been paused while the team reviews an operational issue. Do not begin a new affected transaction until TutoPay sends a formal update. Existing records and evidence remain available for review."}
    ];
    return {
      ok:true,generatedAt:nowIso(),generatedBy:{phone:req.user.phone,role:req.user.role},
      title:"TutoPay Controlled Pilot Launch Kit",
      launch:{label:runbook.label||"TutoPay controlled pilot launch",status:runbook.status||"draft",launchAt,coordinatorPhone:coordinator,supportLeadPhone:supportLead,notes:runbook.notes||""},
      readiness:{score:summary.score||0,passedGates:summary.passedGates||0,totalGates:summary.totalGates||0,allPassed:!!summary.allPassed,participants:summary.participants||0,openCases:summary.openCases||0,blockers:summary.blockers||0},
      guides,checklists:{opening:openingChecklist,closing:closingChecklist},escalation,templates,
      boundaries:[commonBoundary,"This kit is operational guidance for a controlled pilot; it is not a licence, payment guarantee or substitute for PSP, legal or regulatory approval.","Admin retains final approval authority. Specialist staff act only within their assigned roles."]
    };
  }
  function printHtml(kit){
    const list=items=>`<ol>${items.map(item=>`<li>${esc(item)}</li>`).join("")}</ol>`;
    return `<!doctype html><html><head><meta charset="utf-8"><title>${esc(kit.title)}</title><style>body{font:14px/1.5 Arial,sans-serif;color:#111827;max-width:920px;margin:0 auto;padding:32px}h1,h2{color:#0b1b2b}h1{border-bottom:4px solid #eab308;padding-bottom:10px}.meta,.box{border:1px solid #cbd5e1;border-radius:10px;padding:14px;margin:12px 0}.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}table{width:100%;border-collapse:collapse}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;vertical-align:top}.tag{display:inline-block;border:1px solid #94a3b8;border-radius:99px;padding:3px 8px;font-weight:bold}@media print{body{padding:0}.page{break-before:page}.no-print{display:none}}@media(max-width:700px){.grid{grid-template-columns:1fr}}</style></head><body><button class="no-print" onclick="print()">Print / Save as PDF</button><h1>${esc(kit.title)}</h1><div class="meta"><b>${esc(kit.launch.label)}</b><br>Launch: ${esc(kit.launch.launchAt)}<br>Status: <span class="tag">${esc(kit.launch.status)}</span><br>Coordinator: ${esc(kit.launch.coordinatorPhone)} · Support: ${esc(kit.launch.supportLeadPhone)}<br>Readiness: ${esc(kit.readiness.score)}% (${esc(kit.readiness.passedGates)}/${esc(kit.readiness.totalGates)} gates)</div>${kit.guides.map((guide,index)=>`<section class="${index?"page":""}"><h2>${esc(guide.title)}</h2><p><b>Audience:</b> ${esc(guide.audience)}<br><b>Purpose:</b> ${esc(guide.purpose)}</p>${list(guide.steps)}</section>`).join("")}<section class="page"><h2>Daily Operating Checklists</h2><div class="grid"><div class="box"><h3>Opening</h3>${list(kit.checklists.opening)}</div><div class="box"><h3>Closing</h3>${list(kit.checklists.closing)}</div></div><h2>Escalation Matrix</h2><table><thead><tr><th>Trigger</th><th>Owner</th><th>Next</th><th>Target</th></tr></thead><tbody>${kit.escalation.map(row=>`<tr><td>${esc(row.trigger)}</td><td>${esc(row.owner)}</td><td>${esc(row.next)}</td><td>${esc(row.target)}</td></tr>`).join("")}</tbody></table></section><section class="page"><h2>Communication Templates</h2>${kit.templates.map(row=>`<div class="box"><h3>${esc(row.title)}</h3><p>${esc(row.text)}</p></div>`).join("")}<h2>Operating Boundaries</h2>${list(kit.boundaries)}</section></body></html>`;
  }
  app.get("/api/admin/pilot/launch-kit",requireAuth,staffGate,async(req,res)=>{
    const kit=await build(req);res.json(kit);
  });
  app.get("/api/admin/pilot/launch-kit/export",requireAuth,staffGate,async(req,res)=>{
    const kit=await build(req);logAudit(req,"pilot_launch_kit_exported",{format:"json",status:kit.launch.status});res.json(kit);
  });
  app.get("/api/admin/pilot/launch-kit/print",requireAuth,staffGate,async(req,res)=>{
    const kit=await build(req);logAudit(req,"pilot_launch_kit_exported",{format:"html",status:kit.launch.status});
    res.setHeader("Content-Type","text/html; charset=utf-8");
    res.setHeader("Content-Disposition",'attachment; filename="tutopay-controlled-pilot-launch-kit.html"');
    res.end(printHtml(kit));
  });
  console.log("[TutoPay] Controlled pilot launch kit API loaded");
})();


/* ===== TutoPay v1.8: PSP Integration Test Console + Settlement Simulation backend ===== */
(function TP_PSP_INTEGRATION_BACKEND_V18(){
  const pspTestRuns = [];

  function pspRoleAllowed(role){
    const r = String(role || '').toLowerCase();
    return r === 'admin' || r === 'accounts_agent' || r === 'accounts' || r === 'finance_agent' || r === 'compliance_agent' || r === 'compliance_officer';
  }
  function requirePspStaff(req, res, next){
    if (!req.user || !pspRoleAllowed(req.user.role)) return res.status(403).json({ error: 'Admin, Accounts, Finance or Compliance access required.' });
    return next();
  }
  function clean(v, max=500){ return String(v == null ? '' : v).trim().slice(0, max); }
  function num(v, fallback=0){ const n = Number(v); return Number.isFinite(n) ? n : fallback; }
  function money(v){ const n = Number(v || 0); return Math.round(n * 100) / 100; }
  function boolEnv(name){ return !!String(process.env[name] || '').trim(); }
  function statusText(ok){ return ok ? 'configured' : 'missing'; }
  function csvCell(v){ const s=String(v == null ? '' : v); return /[",\n]/.test(s) ? '"'+s.replace(/"/g,'""')+'"' : s; }
  function latestRuns(limit=15){ return pspTestRuns.slice().reverse().slice(0, limit); }
  function safeTxMini(tx){
    if(!tx) return null;
    ensureTxReconDefaults(tx);
    return {
      id: tx.id,
      itemCode: tx.itemCode || tx.code || '',
      amount: money(tx.amount),
      currency: tx.currency || MOMO_CURRENCY || 'ZMW',
      buyerPhone: tx.buyerPhone || tx.fromPhone || '',
      sellerPhone: tx.sellerPhone || tx.toPhone || '',
      status: tx.status || '',
      paymentStatus: tx.paymentStatus || '',
      paymentProvider: tx.paymentProvider || '',
      paymentRef: tx.paymentRef || '',
      collectionReconciled: !!tx.collectionReconciled,
      payoutReconciled: !!tx.payoutReconciled,
      disbursementStatus: tx.disbursement && tx.disbursement.status || '',
      createdAt: tx.createdAt || tx.startedAt || null,
      updatedAt: tx.updatedAt || tx.reconUpdatedAt || null
    };
  }
  function txTimeMs(t){ return Date.parse(t.updatedAt || t.createdAt || t.startedAt || t.paidAt || 0) || 0; }
  function envOverview(){
    const mtnCollection = boolEnv('MTN_COLLECTION_SUB_KEY') && boolEnv('MTN_COLLECTION_APIUSER') && boolEnv('MTN_COLLECTION_APIKEY');
    const mtnDisbursement = boolEnv('MTN_DISBURSEMENT_SUB_KEY') && boolEnv('MTN_DISBURSEMENT_APIUSER') && boolEnv('MTN_DISBURSEMENT_APIKEY');
    const airtelCollection = boolEnv('AIRTEL_CLIENT_ID') && boolEnv('AIRTEL_CLIENT_SECRET');
    const callbackSecret = !!(String(MTN_CALLBACK_SECRET || '').trim() || String(AIRTEL_CALLBACK_SECRET || '').trim() || String(process.env.CALLBACK_SHARED_SECRET || '').trim());
    const publicHttps = !!PUBLIC_API_BASE && /^https:\/\//i.test(String(PUBLIC_API_BASE));
    const strictDb = !!STRICT_DB_MODE;
    const railMode = String(PAYMENTS_MODE || 'demo').toLowerCase();
    return {
      appStage: APP_STAGE || 'unset',
      demoMode: !!DEMO_MODE,
      paymentsMode: railMode,
      currency: MOMO_CURRENCY || 'ZMW',
      publicApiBase: PUBLIC_API_BASE || '',
      publicApiHttps: publicHttps,
      dbReady: !!dbReady,
      dbEnabled: dbEnabled(),
      strictDbMode: strictDb,
      callbackUrls: {
        mtnCollection: `${PUBLIC_API_BASE}/api/callbacks/mtn/collection`,
        mtnDisbursement: `${PUBLIC_API_BASE}/api/callbacks/mtn/disbursement`,
        airtelCollection: `${PUBLIC_API_BASE}/api/callbacks/airtel/collection`
      },
      railStatus: {
        mtnCollection: { ready: mtnCollection, status: statusText(mtnCollection), baseUrl: MOMO_BASE_URL || '', subscriptionKey: statusText(boolEnv('MTN_COLLECTION_SUB_KEY')), apiUser: statusText(boolEnv('MTN_COLLECTION_APIUSER')), apiKey: statusText(boolEnv('MTN_COLLECTION_APIKEY')) },
        mtnDisbursement: { ready: mtnDisbursement, status: statusText(mtnDisbursement), baseUrl: MOMO_BASE_URL || '', subscriptionKey: statusText(boolEnv('MTN_DISBURSEMENT_SUB_KEY')), apiUser: statusText(boolEnv('MTN_DISBURSEMENT_APIUSER')), apiKey: statusText(boolEnv('MTN_DISBURSEMENT_APIKEY')) },
        airtelCollection: { ready: airtelCollection, status: statusText(airtelCollection), baseUrl: AIRTEL_BASE_URL || '', clientId: statusText(boolEnv('AIRTEL_CLIENT_ID')), clientSecret: statusText(boolEnv('AIRTEL_CLIENT_SECRET')), country: AIRTEL_COUNTRY || 'ZM', currency: AIRTEL_CURRENCY || 'ZMW' },
        callbackSecurity: { ready: callbackSecret, status: callbackSecret ? 'protected' : 'missing secret', mtnSecret: statusText(!!String(MTN_CALLBACK_SECRET || '').trim()), airtelSecret: statusText(!!String(AIRTEL_CALLBACK_SECRET || '').trim()), sharedSecret: statusText(boolEnv('CALLBACK_SHARED_SECRET')) }
      }
    };
  }
  function financeSnapshot(){
    const txs = (transactions || []).map(t => ensureTxReconDefaults(t || {}));
    const paid = txs.filter(t => ['paid','successful','success'].includes(String(t.paymentStatus || '').toLowerCase()) || !!t.paidAt);
    const completed = txs.filter(t => ['completed','released','seller_paid'].includes(String(t.status || '').toLowerCase()) || ['successful','success'].includes(String(t.disbursement && t.disbursement.status || '').toLowerCase()));
    const unreconciledCollections = paid.filter(t => !t.collectionReconciled).length;
    const unreconciledPayouts = completed.filter(t => !t.payoutReconciled).length;
    const totalValue = txs.reduce((a,t)=>a+num(t.amount,0),0);
    const paidValue = paid.reduce((a,t)=>a+num(t.amount,0),0);
    const completedValue = completed.reduce((a,t)=>a+num(t.amount,0),0);
    const recent = txs.slice().sort((a,b)=>txTimeMs(b)-txTimeMs(a)).slice(0,10).map(safeTxMini);
    return { transactions: txs.length, paid: paid.length, completed: completed.length, totalValue: money(totalValue), paidValue: money(paidValue), completedValue: money(completedValue), unreconciledCollections, unreconciledPayouts, ledgerEvents: ledgerEntries.length, recentTransactions: recent };
  }
  function readinessFlags(){
    const env = envOverview();
    const fin = financeSnapshot();
    const flags = [
      { key:'public_https', label:'HTTPS public API base', ok:!!env.publicApiHttps, detail:env.publicApiBase || 'unset', action:'Set PUBLIC_API_BASE to your HTTPS API domain.' },
      { key:'callback_secret', label:'Callback security configured', ok:!!env.railStatus.callbackSecurity.ready, detail:env.railStatus.callbackSecurity.status, action:'Set MTN_CALLBACK_SECRET/AIRTEL_CALLBACK_SECRET or CALLBACK_SHARED_SECRET.' },
      { key:'collection_config', label:'At least one collection rail configured', ok:!!(env.railStatus.mtnCollection.ready || env.railStatus.airtelCollection.ready || env.paymentsMode === 'demo'), detail:`Mode=${env.paymentsMode}; MTN=${env.railStatus.mtnCollection.status}; Airtel=${env.railStatus.airtelCollection.status}`, action:'Configure MTN/Airtel sandbox credentials or keep demo mode clearly labelled.' },
      { key:'disbursement_config', label:'Payout/disbursement path configured or documented', ok:!!(env.railStatus.mtnDisbursement.ready || env.paymentsMode === 'demo'), detail:`MTN disbursement=${env.railStatus.mtnDisbursement.status}`, action:'Configure disbursement credentials or use documented PSP-led settlement procedure.' },
      { key:'database', label:'Database/startup readiness', ok:!!(env.dbReady && (env.dbEnabled || !env.strictDbMode)), detail:`dbReady=${env.dbReady}; dbEnabled=${env.dbEnabled}; strict=${env.strictDbMode}`, action:'Use Postgres + STRICT_DB_MODE=true before live money movement.' },
      { key:'ledger', label:'Ledger/reconciliation activity', ok:!!(fin.ledgerEvents > 0 || fin.transactions === 0), detail:`${fin.ledgerEvents} ledger events; ${fin.transactions} transactions`, action:'Run controlled transactions and reconcile them against PSP statements.' },
      { key:'unreconciled', label:'No unreconciled PSP money events', ok:fin.unreconciledCollections === 0 && fin.unreconciledPayouts === 0, detail:`${fin.unreconciledCollections} collection and ${fin.unreconciledPayouts} payout checks pending`, action:'Accounts/Finance should reconcile outstanding payment events.' },
      { key:'test_runs', label:'PSP test run history exists', ok:pspTestRuns.length > 0, detail:`${pspTestRuns.length} test/simulation events`, action:'Run at least one config, callback and settlement simulation.' }
    ];
    return flags;
  }
  function score(flags){ if(!flags.length) return 0; return Math.round(flags.filter(f=>f.ok).length / flags.length * 100); }
  function overview(){
    const flags = readinessFlags();
    const sc = score(flags);
    return {
      ok:true,
      generatedAt: nowIso(),
      score: sc,
      band: sc >= 85 ? 'PSP test posture strong' : sc >= 70 ? 'PSP test posture moderate' : sc >= 50 ? 'PSP test posture early' : 'PSP test posture weak',
      nonCustodialStatement:'TutoPay does not hold customer funds. Licensed PSP/mobile-money/bank partners execute collection, settlement, payout, refund and reversal movement; TutoPay tracks workflow, references, callbacks, evidence and reconciliation metadata.',
      environment: envOverview(),
      finance: financeSnapshot(),
      flags,
      gaps: flags.filter(f=>!f.ok).map(f=>({ label:f.label, detail:f.detail, action:f.action })),
      recentRuns: latestRuns(20)
    };
  }
  function addRun(req, type, status, details){
    const run = { id: uuid(), createdAt: nowIso(), type: clean(type,80), status: clean(status,40), actorPhone: req.user && req.user.phone, actorRole: req.user && req.user.role, details: details || {} };
    pspTestRuns.push(run);
    if (pspTestRuns.length > 500) pspTestRuns.splice(0, pspTestRuns.length - 500);
    logAudit(req, 'psp_integration_test_run', { type: run.type, status: run.status, runId: run.id, detailSummary: run.details && run.details.summary });
    return run;
  }
  function settlementStages(tx){
    const hasTx = !!tx;
    const paid = tx && (['paid','successful','success'].includes(String(tx.paymentStatus || '').toLowerCase()) || !!tx.paidAt);
    const payout = tx && (tx.disbursement || ['completed','released','seller_paid'].includes(String(tx.status || '').toLowerCase()));
    const disp = (tx && tx.disbursement) || {};
    return [
      { stage:'Collection initiated', status: hasTx ? (tx.paymentRef ? 'evidence present' : 'not evidenced') : 'simulated', reference: hasTx ? (tx.paymentRef || tx.id) : 'SIM-COLLECTION-REF' },
      { stage:'Collection confirmed by PSP callback/requery', status: paid ? 'confirmed' : 'simulated / pending', reference: hasTx ? (tx.paymentMeta && tx.paymentMeta.referenceId || tx.paymentRef || '') : 'SIM-CALLBACK' },
      { stage:'Workflow hold active', status: paid && !['completed','refunded','cancelled'].includes(String(tx.status||'').toLowerCase()) ? 'active' : (hasTx ? String(tx.status || 'not active') : 'simulated hold') },
      { stage:'Release/refund decision', status: hasTx ? (tx.decision || tx.releaseStatus || tx.status || 'not decided') : 'simulated release decision' },
      { stage:'Payout/refund instruction to licensed partner', status: payout ? (disp.status || 'instruction evidenced') : 'simulated / not initiated', reference: disp.referenceId || '' },
      { stage:'Payout/refund confirmed', status: ['successful','success'].includes(String(disp.status || '').toLowerCase()) ? 'confirmed' : 'simulated / pending', reference: disp.referenceId || '' },
      { stage:'Collection reconciled by Accounts', status: hasTx ? (tx.collectionReconciled ? 'reconciled' : 'pending reconciliation') : 'simulated reconciled' },
      { stage:'Payout reconciled by Finance', status: hasTx ? (tx.payoutReconciled ? 'reconciled' : 'pending reconciliation') : 'simulated reconciled' }
    ];
  }

  app.get('/api/admin/psp-integration/overview', requireAuth, requirePspStaff, (req,res)=>{ const o=overview(); logAudit(req, 'psp_integration_overview_viewed', { score:o.score }); res.json(o); });
  app.post('/api/admin/psp-integration/test/config', requireAuth, requirePspStaff, (req,res)=>{ const o=overview(); const run=addRun(req,'configuration_check', o.gaps.length ? 'gaps_found' : 'passed', { score:o.score, gaps:o.gaps, summary:`PSP config check score ${o.score}%` }); res.json({ ok:true, run, overview:o }); });
  app.post('/api/admin/psp-integration/test/callback', requireAuth, requirePspStaff, (req,res)=>{ const body=req.body||{}; const provider=clean(body.provider || 'mtn',30).toLowerCase(); const env=envOverview(); const url = provider === 'airtel' ? env.callbackUrls.airtelCollection : (provider === 'mtn_disbursement' ? env.callbackUrls.mtnDisbursement : env.callbackUrls.mtnCollection); const protectedRoute = !!env.railStatus.callbackSecurity.ready; const run=addRun(req,'callback_receiver_test','simulated_pass',{ provider, callbackUrl:url, protectedRoute, summary:`Callback receiver route mapped for ${provider}` }); res.json({ ok:true, run, callback:{ provider, callbackUrl:url, protectedRoute, message:'Synthetic callback receiver test passed. No external provider was called and no money moved.' } }); });
  app.post('/api/admin/psp-integration/test/collection-dry-run', requireAuth, requirePspStaff, (req,res)=>{ const body=req.body||{}; const provider=clean(body.provider || 'mtn',30).toLowerCase(); const amount=money(num(body.amount, 1)); const phone=clean(body.phone || '0970000000',30); const reference=`TP-DRY-${Date.now()}`; const env=envOverview(); const ready = provider === 'airtel' ? env.railStatus.airtelCollection.ready : env.railStatus.mtnCollection.ready; const payload = provider === 'airtel' ? { provider:'airtel', subscriber:{ country:AIRTEL_COUNTRY, currency:AIRTEL_CURRENCY, msisdn: airtelMsisdnFromPhone(phone) }, transaction:{ amount:String(amount), currency:AIRTEL_CURRENCY, id:reference } } : { provider:'mtn', amount:String(amount), currency:MOMO_CURRENCY, externalId:reference, payer:{ partyIdType:'MSISDN', partyId:String(phone).replace(/\D/g,'') }, callbackUrl:MOMO_CALLBACK_URL };
    const run=addRun(req,'collection_dry_run', ready ? 'ready' : 'config_gap', { provider, ready, amount, phone, reference, payload, summary:`Collection dry-run for ${provider}: ${ready?'ready':'missing config'}` });
    res.json({ ok:true, run, dryRun:{ provider, ready, reference, amount, currency: provider==='airtel' ? AIRTEL_CURRENCY : MOMO_CURRENCY, payloadPreview:payload, message:'Dry-run only. This did not call MTN/Airtel and did not request money from the phone.' } }); });
  app.post('/api/admin/psp-integration/test/settlement-simulation', requireAuth, requirePspStaff, (req,res)=>{ const body=req.body||{}; const txId=clean(body.txId || '',120); const tx = txId ? transactions.find(t => String(t.id) === txId || String(t.paymentRef||'') === txId) : null; if(txId && !tx) return res.status(404).json({ error:'Transaction/reference not found for simulation.' }); const stages=settlementStages(tx); const status = stages.some(s => /pending|not evidenced|not active|not initiated/i.test(String(s.status))) ? 'simulation_with_pending_steps' : 'simulation_complete'; const run=addRun(req,'settlement_simulation',status,{ txId:tx && tx.id || null, stages, tx:safeTxMini(tx), summary: tx ? `Settlement lifecycle simulated for transaction ${tx.id}` : 'Generic settlement lifecycle simulation completed' }); res.json({ ok:true, run, simulation:{ tx:safeTxMini(tx), stages, message:'Simulation only. No transaction, ledger, payout, refund or PSP record was changed.' } }); });
  app.get('/api/admin/psp-integration/report', requireAuth, requirePspStaff, (req,res)=>{ const o=overview(); logAudit(req,'psp_integration_report_exported',{score:o.score, runs:o.recentRuns.length}); res.json({ ok:true, title:'TutoPay PSP Integration Test + Settlement Simulation Report', generatedAt:nowIso(), generatedBy:{phone:req.user.phone, role:req.user.role}, overview:o, recommendedNextSteps:['Configure sandbox keys and callback secrets for the chosen PSP partner.','Run dry-run collection and callback receiver tests before external demos.','Run controlled sandbox transactions and reconcile collections/payouts against PSP statements.','Attach this report to the Partner Pack for PSP/BoZ pre-engagement.'] }); });
  app.get('/api/admin/psp-integration/report.csv', requireAuth, requirePspStaff, (req,res)=>{ const o=overview(); const rows=[['section','item','status','detail','action']]; for(const f of o.flags) rows.push(['readiness',f.label,f.ok?'ready':'gap',f.detail,f.action]); for(const r of o.recentRuns) rows.push(['test_run',r.type,r.status,r.createdAt, r.details && r.details.summary || '']); res.setHeader('Content-Type','text/csv'); res.setHeader('Content-Disposition','attachment; filename="tutopay-psp-integration-report.csv"'); res.end(rows.map(r=>r.map(csvCell).join(',')).join('\n')); });
})();



/* ===== TutoPay v14.4.0: User Ratings + Trust/Risk Intelligence Backend ===== */
(function TP_TRUST_RATINGS_BACKEND_V1440(){
  function trustStaffAllowed(role){
    const r = String(role || '').toLowerCase();
    return ['admin','risk_agent','fraud_agent','compliance_agent','compliance_officer','accounts_agent','finance_agent','accounts'].includes(r);
  }
  function requireTrustStaff(req, res, next){
    if (!req.user || !trustStaffAllowed(req.user.role)) return res.status(403).json({ error: 'Internal staff access required.' });
    return next();
  }
  function cleanTrust(v, max=500){ return String(v == null ? '' : v).trim().slice(0, max); }
  function trustPhone(v){ return String(v || '').replace(/\D/g,'').replace(/^260/,'0'); }
  function trustNum(v, fallback=0){ const n = Number(v); return Number.isFinite(n) ? n : fallback; }
  function trustMoney(v){ const n = Number(v || 0); return Math.round(n * 100) / 100; }
  function clamp(n, min, max){ n = trustNum(n, min); return Math.max(min, Math.min(max, n)); }
  function clampStar(n){ return Math.round(clamp(n, 1, 5)); }
  function pct(n){ return Math.round(clamp(n, 0, 1) * 100); }
  function trustCsv(v){ const s = String(v == null ? '' : v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g,'""') + '"' : s; }
  function txBuyer(tx){ return trustPhone(tx && (tx.fromPhone || tx.buyerPhone)); }
  function txSeller(tx){ return trustPhone(tx && (tx.toPhone || tx.sellerPhone)); }
  function txIsCompleted(tx){
    const s = String((tx && tx.status) || '').toLowerCase();
    const ds = String((tx && tx.disbursement && tx.disbursement.status) || '').toLowerCase();
    return ['completed','released','seller_paid','closed'].includes(s) || ['successful','success'].includes(ds) || !!(tx && tx.completedAt);
  }
  function txIsDisputed(tx){ return !!(tx && (tx.disputeActive || String(tx.status || '').toLowerCase().includes('dispute'))); }
  function txIsCancelled(tx){
    const s = String((tx && tx.status) || '').toLowerCase();
    return s.includes('cancel') || s.includes('abort') || !!(tx && (tx.cancelledAt || tx.abortedAt));
  }
  function ensureRatings(tx){ if(!tx) return []; if(!Array.isArray(tx.trustRatings)) tx.trustRatings = []; return tx.trustRatings; }
  function allRatings(){
    const out = [];
    for (const tx of (transactions || [])) {
      for (const r of ensureRatings(tx)) out.push(Object.assign({ txId: tx.id, txAmount: tx.amount || 0, txStatus: tx.status || '' }, r));
    }
    return out;
  }
  function userByPhoneLoose(ph){ const p = trustPhone(ph); return (users || []).find(u => trustPhone(u && u.phone) === p) || null; }
  function publicUserLabel(ph){ const u = userByPhoneLoose(ph); return (u && (u.displayName || u.name || u.businessName || u.fullName)) || ''; }
  function computeKycLevel(user){
    if (!user) return { level:'none', score:0, label:'No KYC record' };
    const status = String(user.kycStatus || '').toLowerCase();
    const level = String(user.kycLevel || 'basic').toLowerCase();
    if (status !== 'verified') return { level: level || 'basic', score: level === 'full' ? 8 : level === 'enhanced' ? 6 : 3, label:`KYC ${status || 'unsubmitted'}` };
    if (level === 'full') return { level:'full', score:15, label:'Full KYC verified' };
    if (level === 'enhanced') return { level:'enhanced', score:12, label:'Enhanced KYC verified' };
    return { level:'basic', score:8, label:'Basic KYC verified' };
  }
  function criteriaAvg(r){
    const keys = ['itemAccuracy','communication','handover','paymentSeriousness','cooperation','reliability'];
    const vals = keys.map(k=>trustNum(r && r[k], 0)).filter(v=>v>0);
    return vals.length ? vals.reduce((a,b)=>a+b,0)/vals.length : trustNum(r && (r.trustLevel || r.rating), 0);
  }
  function roleBehaviorFor(p){
    const related = (transactions || []).filter(tx => txBuyer(tx) === p || txSeller(tx) === p);
    const completed = related.filter(txIsCompleted);
    const disputed = related.filter(txIsDisputed);
    const cancelled = related.filter(txIsCancelled);
    const cancellations = cancelled.length;
    const disputeRate = related.length ? disputed.length / related.length : 0;
    const cancellationRate = related.length ? cancellations / related.length : 0;
    return { related, completed, disputed, cancelled, disputeRate, cancellationRate };
  }
  function bandForScore(score){
    if (score >= 85) return { riskBand:'Green', band:'Strong trust record', recommendation:'Recommended user. Normal trading allowed.' };
    if (score >= 70) return { riskBand:'Light Green', band:'Good trust record', recommendation:'Good user. Monitor normal marketplace behaviour.' };
    if (score >= 50) return { riskBand:'Yellow', band:'Early / watch record', recommendation:'Allow trading but keep standard monitoring active.' };
    if (score >= 35) return { riskBand:'Orange', band:'Review advised', recommendation:'Risk review advised before higher-value transactions.' };
    return { riskBand:'Red', band:'Restricted / weak evidence', recommendation:'Limit exposure and review before enabling higher-risk actions.' };
  }
  function kycRecommendationFor(user, completed, totalValue, score, disputedCount){
    const k = computeKycLevel(user);
    if (disputedCount >= 2) return 'Risk-led KYC review recommended because of repeat disputes.';
    if (totalValue >= 10000 && k.level !== 'full') return 'Upgrade to full KYC before higher-value pilot trading.';
    if (completed >= 5 && k.level === 'basic') return 'Upgrade to enhanced KYC; user has meaningful pilot activity.';
    if (score >= 80 && k.level !== 'full') return 'Eligible for KYC upgrade consideration after admin review.';
    return k.label;
  }
  function sanctionRecommendationFor(profileBase){
    const { score, disputedTransactions, cancellationRate, ratingCount, averageRating } = profileBase;
    if (disputedTransactions >= 3 || score < 30) return 'Escalate to risk/compliance review; consider temporary restriction.';
    if (ratingCount >= 2 && averageRating > 0 && averageRating < 2.5) return 'Issue warning and monitor next transactions.';
    if (cancellationRate >= 0.35) return 'Limit negotiation privileges if cancellations continue.';
    if (score < 50) return 'Soft watchlist only; avoid automatic punishment.';
    return 'No sanction recommended.';
  }
  function statsForPhone(ph){
    const p = trustPhone(ph);
    const user = userByPhoneLoose(p);
    const { related, completed, disputed, cancelled, disputeRate, cancellationRate } = roleBehaviorFor(p);
    const received = allRatings().filter(r => trustPhone(r.targetPhone) === p);
    const given = allRatings().filter(r => trustPhone(r.raterPhone) === p);
    const avg = received.length ? received.reduce((a,r)=>a+trustNum(r.rating,0),0) / received.length : 0;
    const criteria = received.length ? received.reduce((a,r)=>a+criteriaAvg(r),0)/received.length : 0;
    const wouldYes = received.filter(r => r.wouldTradeAgain === true || String(r.wouldTradeAgain).toLowerCase() === 'yes').length;
    const completionRate = related.length ? completed.length / related.length : 0;
    const tradeAgainRate = received.length ? wouldYes / received.length : 0;
    const kyc = computeKycLevel(user);

    // 100-point pilot trust score.
    let score = 0;
    score += received.length ? (avg / 5) * 22 : 0;                         // user feedback
    score += received.length ? (criteria / 5) * 18 : 0;                    // detailed criteria
    score += completionRate * 18;                                          // completed workflow evidence
    score += Math.min(17, completed.length * 2.5);                         // volume evidence, capped
    score += tradeAgainRate * 10;                                          // future-trade confidence
    score += kyc.score;                                                    // KYC confidence
    score -= Math.min(20, disputeRate * 45);                               // dispute risk
    score -= Math.min(15, cancellationRate * 30);                          // cancellation/abort risk
    score = Math.max(0, Math.min(100, Math.round(score)));
    const band = bandForScore(score);

    const base = {
      phone: p,
      role: (user && user.role) || '',
      displayName: publicUserLabel(p),
      score,
      band: band.band,
      riskBand: band.riskBand,
      recommendation: band.recommendation,
      ratingCount: received.length,
      averageRating: received.length ? Math.round(avg * 10) / 10 : 0,
      averageCriteria: received.length ? Math.round(criteria * 10) / 10 : 0,
      wouldTradeAgainPercent: received.length ? pct(tradeAgainRate) : 0,
      transactions: related.length,
      completedTransactions: completed.length,
      disputedTransactions: disputed.length,
      cancelledTransactions: cancelled.length,
      disputeRatePercent: pct(disputeRate),
      cancellationRatePercent: pct(cancellationRate),
      cancellationRate,
      totalValue: trustMoney(related.reduce((a,t)=>a+trustNum(t.amount,0),0)),
      completedValue: trustMoney(completed.reduce((a,t)=>a+trustNum(t.amount,0),0)),
      ratingsGiven: given.length,
      kycLevel: kyc.level,
      kycStatus: (user && user.kycStatus) || 'none',
      kycLabel: kyc.label,
      lastRatingAt: received.slice().sort((a,b)=>Date.parse(b.createdAt||0)-Date.parse(a.createdAt||0))[0]?.createdAt || null
    };
    base.kycRecommendation = kycRecommendationFor(user, base.completedTransactions, base.completedValue, score, base.disputedTransactions);
    base.sanctionRecommendation = sanctionRecommendationFor(base);
    base.badges = [];
    if (base.kycStatus === 'verified') base.badges.push('Verified');
    if (base.score >= 80) base.badges.push('Trusted');
    if (base.completedTransactions >= 5) base.badges.push('Active trader');
    if (base.disputedTransactions === 0 && base.completedTransactions >= 3) base.badges.push('Low dispute');
    if (base.averageRating >= 4.5 && base.ratingCount >= 3) base.badges.push('Highly rated');
    return base;
  }
  function safeRating(r){
    return {
      id: r.id, txId: r.txId, createdAt: r.createdAt, raterPhone: r.raterPhone, raterRole: r.raterRole,
      targetPhone: r.targetPhone, targetRole: r.targetRole, rating: r.rating, trustLevel: r.trustLevel,
      itemAccuracy: r.itemAccuracy || null, communication: r.communication || null, handover: r.handover || null,
      paymentSeriousness: r.paymentSeriousness || null, cooperation: r.cooperation || null, reliability: r.reliability || null,
      wouldTradeAgain: r.wouldTradeAgain, comment: r.comment || '', txStatus: r.txStatus || '', txAmount: trustMoney(r.txAmount || 0)
    };
  }
  function eligibleForUser(req){
    const p = trustPhone(req.user && req.user.phone);
    return (transactions || [])
      .filter(tx => (txBuyer(tx) === p || txSeller(tx) === p) && txIsCompleted(tx) && !txIsDisputed(tx))
      .map(tx => {
        const ratings = ensureRatings(tx);
        const alreadyRated = ratings.some(r => trustPhone(r.raterPhone) === p);
        const targetPhone = txBuyer(tx) === p ? txSeller(tx) : txBuyer(tx);
        return { id: tx.id, itemCode: tx.itemCode || tx.code || (tx.itemSnapshot && tx.itemSnapshot.code) || '', amount: trustMoney(tx.amount || 0), status: tx.status || '', completedAt: tx.completedAt || tx.updatedAt || null, targetPhone, targetRole: txBuyer(tx) === p ? 'seller' : 'buyer', alreadyRated };
      });
  }
  function eligibleUnratedTransactionsCount(){
    let n = 0;
    for (const tx of (transactions || [])) {
      if (!txIsCompleted(tx) || txIsDisputed(tx)) continue;
      const ratings = ensureRatings(tx);
      const buyerRated = ratings.some(r => trustPhone(r.raterPhone) === txBuyer(tx));
      const sellerRated = ratings.some(r => trustPhone(r.raterPhone) === txSeller(tx));
      if (!buyerRated) n += 1;
      if (!sellerRated) n += 1;
    }
    return n;
  }
  function overviewTrust(){
    const marketUsers = (users || []).filter(u => ['buyer','seller'].includes(String(u && u.role || '').toLowerCase()));
    const profiles = marketUsers.map(u => statsForPhone(u.phone)).sort((a,b)=>b.score-a.score || b.ratingCount-a.ratingCount).slice(0,150);
    const ratings = allRatings().map(safeRating).sort((a,b)=>Date.parse(b.createdAt||0)-Date.parse(a.createdAt||0));
    const avgScore = profiles.length ? Math.round(profiles.reduce((a,p)=>a+(p.score||0),0)/profiles.length) : 0;
    const completed = (transactions || []).filter(txIsCompleted).length;
    const unratedCompleted = eligibleUnratedTransactionsCount();
    const riskCounts = profiles.reduce((a,p)=>{ a[p.riskBand] = (a[p.riskBand]||0)+1; return a; }, {});
    const kycUpgradeCandidates = profiles.filter(p => /upgrade|full kyc|enhanced/i.test(p.kycRecommendation || '')).slice(0,50);
    const sanctionCandidates = profiles.filter(p => !/^No sanction/i.test(p.sanctionRecommendation || '')).slice(0,50);
    const flags = [
      { label:'Trust profiles exist', ok: profiles.some(p=>p.ratingCount>0), detail:`${ratings.length} rating records`, action:'Ask buyers/sellers to rate completed transactions.' },
      { label:'Completed transaction pool exists', ok: completed > 0, detail:`${completed} completed transactions`, action:'Run controlled transactions to create rating opportunities.' },
      { label:'Unrated completed transactions followed up', ok: unratedCompleted === 0 || ratings.length === 0, detail:`${unratedCompleted} rating opportunities still unused`, action:'Send reminders to users after successful completion.' },
      { label:'Risk bands generated', ok: profiles.length > 0, detail:`Green ${riskCounts.Green||0}, Yellow ${riskCounts.Yellow||0}, Orange ${riskCounts.Orange||0}, Red ${riskCounts.Red||0}`, action:'Use risk bands as internal review support, not automatic punishment.' },
      { label:'KYC upgrade analysis active', ok: true, detail:`${kycUpgradeCandidates.length} KYC upgrade candidate(s)`, action:'Review active/high-value users for enhanced or full KYC.' },
      { label:'Sanction ladder active', ok: true, detail:`${sanctionCandidates.length} user(s) needing warning/review`, action:'Apply soft warning → watchlist → temporary limits → suspension only after review.' }
    ];
    const score = flags.length ? Math.round(flags.filter(f=>f.ok).length / flags.length * 100) : 0;
    return { ok:true, generatedAt: nowIso(), score, band: score>=85?'Trust evidence strong':score>=70?'Trust evidence moderate':score>=50?'Trust evidence early':'Trust evidence weak', counts:{ users: marketUsers.length, profiles: profiles.length, ratings: ratings.length, completedTransactions: completed, unratedCompletedTransactions: unratedCompleted, averageTrustScore: avgScore, green:riskCounts.Green||0, yellow:riskCounts.Yellow||0, orange:riskCounts.Orange||0, red:riskCounts.Red||0, kycUpgradeCandidates:kycUpgradeCandidates.length, sanctionCandidates:sanctionCandidates.length }, profiles, recentRatings: ratings.slice(0,40), flags, kycUpgradeCandidates, sanctionCandidates, note:'Trust scores are internal pilot indicators, not credit scores. They support safer marketplace matching, risk review, KYC upgrades, recommendations and proportionate sanctions.' };
  }

  app.get('/api/trust/me', requireAuth, (req,res)=>{
    if (!['buyer','seller'].includes(String(req.user.role||'').toLowerCase())) return res.status(403).json({ error:'Buyer/seller account required.' });
    const p = trustPhone(req.user.phone);
    const ratings = allRatings();
    res.json({ ok:true, generatedAt:nowIso(), profile:statsForPhone(p), eligibleTransactions:eligibleForUser(req), receivedRatings:ratings.filter(r=>trustPhone(r.targetPhone)===p).map(safeRating).slice(0,30), givenRatings:ratings.filter(r=>trustPhone(r.raterPhone)===p).map(safeRating).slice(0,30) });
  });

  app.get('/api/trust/profile/:phone', requireAuth, (req,res)=>{
    const target = trustPhone(req.params.phone || '');
    const mine = trustPhone(req.user.phone || '');
    const isStaff = trustStaffAllowed(req.user.role);
    const involved = (transactions || []).some(tx => (txBuyer(tx) === mine || txSeller(tx) === mine) && (txBuyer(tx) === target || txSeller(tx) === target));
    if (!isStaff && !involved && target !== mine) return res.status(403).json({ error:'You can only view trust profiles connected to your transactions.' });
    res.json({ ok:true, profile:statsForPhone(target) });
  });

  app.post('/api/trust/rate', requireAuth, async (req,res)=>{
    const role = String(req.user.role || '').toLowerCase();
    if (!['buyer','seller'].includes(role)) return res.status(403).json({ error:'Only buyer/seller accounts can rate transactions.' });
    const body = req.body || {};
    const txId = cleanTrust(body.txId, 120);
    const tx = (transactions || []).find(t => String(t.id) === txId);
    if (!tx) return res.status(404).json({ error:'Transaction not found.' });
    const me = trustPhone(req.user.phone);
    const isBuyer = txBuyer(tx) === me && role === 'buyer';
    const isSeller = txSeller(tx) === me && role === 'seller';
    if (!isBuyer && !isSeller) return res.status(403).json({ error:'You can only rate your own completed transactions.' });
    if (!txIsCompleted(tx)) return res.status(400).json({ error:'You can only rate after the transaction is completed.' });
    if (txIsDisputed(tx)) return res.status(400).json({ error:'Ratings are paused for disputed transactions until review is complete.' });
    const ratings = ensureRatings(tx);
    if (ratings.some(r => trustPhone(r.raterPhone) === me)) return res.status(400).json({ error:'You have already rated this transaction.' });

    const rating = clampStar(body.rating);
    if (!rating) return res.status(400).json({ error:'Rating must be between 1 and 5.' });
    const targetPhone = isBuyer ? txSeller(tx) : txBuyer(tx);
    const targetRole = isBuyer ? 'seller' : 'buyer';

    const rec = {
      id: uuid(),
      createdAt: nowIso(),
      txId: tx.id,
      raterPhone: me,
      raterRole: role,
      targetPhone,
      targetRole,
      rating,
      trustLevel: clampStar(body.trustLevel || body.rating),
      wouldTradeAgain: !!body.wouldTradeAgain,
      comment: cleanTrust(body.comment || '', 500),
      itemAccuracy: isBuyer ? clampStar(body.itemAccuracy || body.accuracy || rating) : null,
      communication: clampStar(body.communication || rating),
      handover: clampStar(body.handover || body.delivery || rating),
      paymentSeriousness: isSeller ? clampStar(body.paymentSeriousness || rating) : null,
      cooperation: isSeller ? clampStar(body.cooperation || body.collectionCooperation || rating) : null,
      reliability: clampStar(body.reliability || rating)
    };
    ratings.push(rec);
    tx.trustRatings = ratings;
    tx.trustSummary = { ratingCount: ratings.length, buyerRated: ratings.some(r=>r.raterRole==='buyer'), sellerRated: ratings.some(r=>r.raterRole==='seller'), updatedAt: nowIso() };
    logAudit(req, 'trust_rating_submitted', { txId: tx.id, targetPhone, targetRole, rating, trustLevel: rec.trustLevel, wouldTradeAgain: rec.wouldTradeAgain });
    if (dbEnabled()) { try { await dbUpsertTransaction(tx); } catch(_) {} }
    res.json({ ok:true, rating:safeRating(Object.assign({ txAmount:tx.amount, txStatus:tx.status }, rec)), myProfile:statsForPhone(me), targetProfile:statsForPhone(targetPhone) });
  });

  app.get('/api/admin/trust/overview', requireAuth, requireTrustStaff, (req,res)=>{ const o=overviewTrust(); logAudit(req,'trust_overview_viewed',{score:o.score, ratings:o.counts.ratings}); res.json(o); });

  app.get('/api/admin/trust/export.csv', requireAuth, requireTrustStaff, (req,res)=>{
    const o = overviewTrust();
    const rows = [['phone','role','display_name','trust_score','risk_band','band','rating_count','average_rating','average_criteria','would_trade_again_percent','transactions','completed_transactions','disputed_transactions','cancelled_transactions','dispute_rate_percent','cancellation_rate_percent','kyc_level','kyc_status','kyc_recommendation','sanction_recommendation','recommendation','badges','total_value_zmw','last_rating_at']];
    for (const p of o.profiles) rows.push([p.phone,p.role,p.displayName,p.score,p.riskBand,p.band,p.ratingCount,p.averageRating,p.averageCriteria,p.wouldTradeAgainPercent,p.transactions,p.completedTransactions,p.disputedTransactions,p.cancelledTransactions,p.disputeRatePercent,p.cancellationRatePercent,p.kycLevel,p.kycStatus,p.kycRecommendation,p.sanctionRecommendation,p.recommendation,(p.badges||[]).join('|'),p.totalValue,p.lastRatingAt||'']);
    res.setHeader('Content-Type','text/csv');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-trust-risk-ratings.csv"');
    res.end(rows.map(r=>r.map(trustCsv).join(',')).join('\n'));
  });
})();


/* ===== TutoPay v2.0: Notifications + Transaction Receipts + Activity Timelines ===== */
(function TP_NOTIFICATIONS_RECEIPTS_V20(){
  if (globalThis.__tpNotificationsReceiptsV20) return;
  globalThis.__tpNotificationsReceiptsV20 = true;

  const notifAcks = globalThis.__tpNotificationAcks || (globalThis.__tpNotificationAcks = []);

  function nrClean(v, max=500){ return String(v == null ? '' : v).trim().slice(0, max); }
  function nrRole(r){ return String(r || '').toLowerCase(); }
  function nrPhone(p){ return String(p || '').trim(); }
  function nrMoney(n){ const x = Number(n || 0); return Number.isFinite(x) ? Math.round(x * 100) / 100 : 0; }
  function nrDate(v){ try { return v ? new Date(v).toISOString() : null; } catch { return null; } }
  function nrIsStaff(role){ return nrRole(role) === 'admin' || (typeof isInternalStaffRole === 'function' && isInternalStaffRole(role)); }
  function nrTxBuyer(tx){ return nrPhone(tx && (tx.fromPhone || tx.buyerPhone || tx.buyer)); }
  function nrTxSeller(tx){ return nrPhone(tx && (tx.toPhone || tx.sellerPhone || tx.seller)); }
  function nrItemTitle(tx){ return nrClean((tx && tx.itemSnapshot && (tx.itemSnapshot.title || tx.itemSnapshot.name)) || tx.itemTitle || tx.title || tx.itemCode || 'Transaction', 160); }
  function nrTxAccess(req, tx){
    if (!req || !req.user || !tx) return false;
    if (nrIsStaff(req.user.role)) return true;
    const me = nrPhone(req.user.phone);
    return me && (me === nrTxBuyer(tx) || me === nrTxSeller(tx));
  }
  function nrCsv(v){ const s=String(v==null?'':v); return /[",\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s; }
  function nrAcked(phone, id){ return notifAcks.some(a => nrPhone(a.phone) === nrPhone(phone) && String(a.id) === String(id)); }
  function nrAck(phone, id){
    const p = nrPhone(phone); const k = nrClean(id, 220);
    if (!p || !k) return null;
    const old = notifAcks.find(a => nrPhone(a.phone) === p && String(a.id) === k);
    if (old) { old.readAt = old.readAt || nowIso(); return old; }
    const rec = { id:k, phone:p, readAt:nowIso() };
    notifAcks.push(rec);
    if (notifAcks.length > 10000) notifAcks.splice(0, notifAcks.length - 10000);
    return rec;
  }
  function nrNotif(id, audiencePhone, payload){
    const rec = Object.assign({
      id: nrClean(id, 220),
      audiencePhone: nrPhone(audiencePhone),
      title: 'TutoPay notification',
      message: '',
      severity: 'info',
      category: 'transaction',
      txId: null,
      createdAt: nowIso(),
      actionLabel: '',
      actionHint: '',
    }, payload || {});
    rec.read = nrAcked(audiencePhone, rec.id);
    return rec;
  }
  function nrTxStage(tx){
    const s = nrRole(tx && tx.status);
    if (s === 'pending_payment') return 'Payment pending';
    if (s === 'pending') return 'Payment confirmed / awaiting seller action';
    if (s === 'held') return 'Item held for collection';
    if (s === 'in_transit') return 'Delivery in progress';
    if (s === 'delivered') return 'Delivered / awaiting buyer confirmation';
    if (s === 'completed') return 'Completed';
    if (s === 'disputed') return 'Disputed';
    if (s === 'refunded') return 'Refunded';
    return s || 'Recorded';
  }
  function nrBaseTxNote(tx){ return `${nrItemTitle(tx)} · K${nrMoney(tx && tx.amount)} · ${nrTxStage(tx)}`; }

  function nrNotificationsFor(req){
    const role = nrRole(req.user && req.user.role);
    const me = nrPhone(req.user && req.user.phone);
    const list = [];

    for (const tx of (transactions || [])) {
      const buyer = nrTxBuyer(tx); const seller = nrTxSeller(tx);
      const isBuyer = me && me === buyer;
      const isSeller = me && me === seller;
      const staff = nrIsStaff(role);
      if (!isBuyer && !isSeller && !staff) continue;
      const txId = tx.id;
      const stage = nrTxStage(tx);
      if(isBuyer||isSeller||staff){const o=tx.serviceOverrun70;if(o){if(staff&&tx.disputeActive&&o.reviewDueAt&&Date.now()>=Date.parse(o.reviewDueAt))list.push(nrNotif(`tx:${txId}:v070:staff-overdue`,me,{title:'Service review deadline exceeded',message:'This referred service is overdue for staff review. No automatic money movement has occurred.',severity:'warn',category:'staff_alert',txId,createdAt:o.reviewDueAt,actionLabel:'Open issues desk'}));for(const n of (o.notices||[]))list.push(nrNotif(`tx:${txId}:v070:${n.key}:${isBuyer?'buyer':isSeller?'provider':'staff'}`,me,{title:n.title,message:n.message,severity:'warn',category:'service',txId,createdAt:n.at,actionLabel:'View service'}));}}

      if (isSeller && tx.status === 'pending_payment') {
        list.push(nrNotif(`tx:${txId}:seller:new`, me, { title:'New buyer transaction started', message:`A buyer started a transaction for ${nrBaseTxNote(tx)}. Wait for payment confirmation before holding/releasing the item.`, severity:'info', category:'transaction', txId, createdAt:tx.createdAt||nowIso(), actionLabel:'Open transaction' }));
      }
      if ((isBuyer || isSeller) && tx.paymentStatus === 'paid') {
        list.push(nrNotif(`tx:${txId}:payment:confirmed:${isBuyer?'buyer':'seller'}`, me, { title:'Payment confirmed on partner rail', message:`Payment is marked paid for ${nrBaseTxNote(tx)}. TutoPay is tracking workflow status; licensed partner rails handle the funds.`, severity:'ok', category:'payment', txId, createdAt:tx.paidAt||tx.createdAt||nowIso(), actionLabel:'View receipt' }));
      }
      if (isBuyer && ['held','in_transit','delivered'].includes(nrRole(tx.status))) {
        list.push(nrNotif(`tx:${txId}:buyer:action-needed:${tx.status}`, me, { title:'Transaction update', message:`${stage}: ${nrBaseTxNote(tx)}. Confirm only after you have received/collected the item, or raise an issue if something is wrong.`, severity:tx.status==='delivered'?'warn':'info', category:'transaction', txId, createdAt:tx.updatedAt||tx.holdStartedAt||tx.transitStartedAt||nowIso(), actionLabel:'View timeline' }));
      }
      if (isSeller && tx.status === 'completed') {
        list.push(nrNotif(`tx:${txId}:seller:completed`, me, { title:'Buyer confirmed completion', message:`The buyer has confirmed completion for ${nrBaseTxNote(tx)}. Finance/accounts can now review payout/reconciliation evidence.`, severity:'ok', category:'settlement', txId, createdAt:tx.completedAt||nowIso(), actionLabel:'View receipt' }));
      }
      if ((isBuyer || isSeller) && tx.status === 'completed') {
        const ratings = Array.isArray(tx.trustRatings) ? tx.trustRatings : [];
        const alreadyRated = ratings.some(r => nrPhone(r.raterPhone) === me);
        if (!alreadyRated) list.push(nrNotif(`tx:${txId}:rating:request:${isBuyer?'buyer':'seller'}`, me, { title:'Rate this completed trade', message:`Please rate your transaction experience for ${nrBaseTxNote(tx)}. This helps build TutoPay trust evidence during the pilot.`, severity:'info', category:'trust', txId, createdAt:tx.completedAt||nowIso(), actionLabel:'Rate transaction' }));
      }
      if ((isBuyer || isSeller) && tx.disputeActive) {
        list.push(nrNotif(`tx:${txId}:dispute:active:${isBuyer?'buyer':'seller'}`, me, { title:'Dispute/issue active', message:`An issue is active on ${nrBaseTxNote(tx)}. Normal release/refund actions may be frozen until review is complete.`, severity:'warn', category:'dispute', txId, createdAt:(tx.dispute && tx.dispute.openedAt)||nowIso(), actionLabel:'View issue' }));
      }

      if (staff) {
        if (tx.disputeActive && ['admin','risk_agent','fraud_agent','compliance_agent','compliance_officer'].includes(role)) {
          list.push(nrNotif(`staff:${role}:tx:${txId}:open-dispute`, me, { title:'Open dispute needs review', message:`Open issue: ${nrBaseTxNote(tx)}. Risk/compliance should review evidence and update the case.`, severity:'warn', category:'staff_alert', txId, createdAt:(tx.dispute && tx.dispute.openedAt)||nowIso(), actionLabel:'Open issues desk' }));
        }
        if (tx.paymentStatus === 'paid' && !tx.collectionReconciled && ['admin','accounts_agent','accounts','finance_agent'].includes(role)) {
          list.push(nrNotif(`staff:${role}:tx:${txId}:collection-unreconciled`, me, { title:'Collection needs reconciliation', message:`Paid collection not reconciled: ${nrBaseTxNote(tx)}. Match against PSP statement/reference.`, severity:'warn', category:'reconciliation', txId, createdAt:tx.paidAt||tx.createdAt||nowIso(), actionLabel:'Open accounts/finance' }));
        }
        if (tx.status === 'completed' && !tx.payoutReconciled && ['admin','finance_agent','accounts_agent','accounts'].includes(role)) {
          list.push(nrNotif(`staff:${role}:tx:${txId}:payout-unreconciled`, me, { title:'Payout/settlement needs finance review', message:`Completed transaction still needs payout/settlement reconciliation: ${nrBaseTxNote(tx)}.`, severity:'warn', category:'settlement', txId, createdAt:tx.completedAt||nowIso(), actionLabel:'Open finance console' }));
        }
      }
    }

    if (['admin','compliance_agent','compliance_officer'].includes(role)) {
      for (const u of (users || [])) {
        const st = nrRole(u.kycStatus || u.kycReviewStatus);
        if (['pending','submitted','under_review'].includes(st)) {
          list.push(nrNotif(`kyc:${u.phone}:pending`, me, { title:'KYC pending review', message:`User ${nrPhone(u.phone)} has KYC status ${st}. Compliance should review before higher limits or pilot scale-up.`, severity:'info', category:'kyc', txId:null, createdAt:u.kycSubmittedAt||u.updatedAt||u.createdAt||nowIso(), actionLabel:'Open compliance' }));
        }
        if (u.complianceRestricted || u.restrictedForCompliance) {
          list.push(nrNotif(`compliance:${u.phone}:restricted`, me, { title:'Restricted user under review', message:`User ${nrPhone(u.phone)} is restricted for compliance review. Keep restrictions documented and resolved.`, severity:'warn', category:'compliance', txId:null, createdAt:u.restrictedAt||u.updatedAt||nowIso(), actionLabel:'Open compliance' }));
        }
      }
    }

    list.sort((a,b)=>String(b.createdAt||'').localeCompare(String(a.createdAt||'')));
    return list;
  }

  function nrTimeline(tx){
    const rows = [];
    const add = (at, label, detail, source='system') => { if (at || label) rows.push({ at: nrDate(at) || nowIso(), label, detail:nrClean(detail, 400), source }); };
    add(tx.createdAt, 'Transaction created', `Buyer ${nrTxBuyer(tx)} started transaction with seller ${nrTxSeller(tx)} for K${nrMoney(tx.amount)}.`, 'transaction');
    if (tx.paymentRef) add((tx.paymentMeta && tx.paymentMeta.initiatedAt) || tx.createdAt, 'Payment initiated', `Provider/reference: ${tx.paymentProvider || 'partner rail'} / ${tx.paymentRef}.`, 'payment');
    if (tx.paidAt || tx.paymentStatus === 'paid') add(tx.paidAt || tx.createdAt, 'Payment confirmed', 'Collection/payment is marked confirmed by demo/sandbox/callback/re-query evidence.', 'payment');
    if (tx.holdStartedAt) add(tx.holdStartedAt, 'Seller held item', `Hold expires: ${tx.holdExpiresAt || 'not set'}.`, 'workflow');
    if (tx.transitStartedAt) add(tx.transitStartedAt, 'Delivery started', tx.deliveryPoint ? `Delivery point: ${tx.deliveryPoint}` : '', 'workflow');
    if (tx.status === 'delivered') add(tx.updatedAt || tx.transitStartedAt || nowIso(), 'Seller marked delivered', 'Awaiting buyer confirmation.', 'workflow');
    if (tx.completedAt || tx.status === 'completed') add(tx.completedAt || tx.updatedAt || nowIso(), 'Transaction completed', 'Buyer confirmed collection/delivery. Release/payout workflow can be reviewed.', 'workflow');
    if (tx.dispute && tx.dispute.openedAt) add(tx.dispute.openedAt, 'Dispute/issue opened', `${tx.dispute.type || 'issue'} · ${tx.dispute.reasonText || tx.dispute.reasonCode || ''}`, 'dispute');
    if (tx.dispute && tx.dispute.resolvedAt) add(tx.dispute.resolvedAt, 'Dispute/issue resolved', tx.dispute.status || '', 'dispute');
    if (tx.disbursement && tx.disbursement.initiatedAt) add(new Date(Number(tx.disbursement.initiatedAt)).toISOString(), 'Payout initiated', `Reference: ${tx.disbursement.referenceId || ''}`, 'payout');
    if (tx.disbursement && tx.disbursement.completedAt) add(new Date(Number(tx.disbursement.completedAt)).toISOString(), 'Payout completed', `Reference: ${tx.disbursement.referenceId || ''}`, 'payout');

    for (const le of (ledgerEntries || []).filter(e => String(e.txId) === String(tx.id))) {
      add(le.timestamp, `Ledger: ${le.eventType}`, `${le.provider || ''}${le.reference ? ' · ref '+le.reference : ''}${le.notes ? ' · '+le.notes : ''}`, 'ledger');
    }
    const seen = new Set();
    return rows.sort((a,b)=>String(a.at).localeCompare(String(b.at))).filter(r=>{ const k=`${r.at}|${r.label}|${r.detail}`; if(seen.has(k)) return false; seen.add(k); return true; });
  }

  function nrReceipt(tx){
    const timeline = nrTimeline(tx);
    const status = nrTxStage(tx);
    const receiptNo = `TP-RCPT-${String(tx.id || '').slice(0,8).toUpperCase()}`;
    const issuedAt = nowIso();
    const buyer = nrTxBuyer(tx); const seller = nrTxSeller(tx);
    const item = nrItemTitle(tx);
    const amount = nrMoney(tx.amount);
    const nonCustodialNote = 'TutoPay records the transaction workflow, evidence, confirmations, disputes, receipts and reconciliation metadata. Customer funds are processed, held, settled, refunded or reversed by licensed PSP/mobile-money/banking partners.';
    const text = [
      'TUTOPAY TRANSACTION RECEIPT',
      `Receipt No: ${receiptNo}`,
      `Issued At: ${issuedAt}`,
      `Transaction ID: ${tx.id}`,
      `Status: ${status}`,
      `Buyer: ${buyer}`,
      `Seller: ${seller}`,
      `Item: ${item}`,
      `Amount: ZMW ${amount}`,
      `Payment Rail/Provider: ${tx.paymentProvider || 'licensed partner rail'}`,
      `Payment Reference: ${tx.paymentRef || 'not assigned'}`,
      `Payment Status: ${tx.paymentStatus || 'unknown'}`,
      `Created: ${tx.createdAt || ''}`,
      `Paid/Confirmed: ${tx.paidAt || ''}`,
      `Completed: ${tx.completedAt || ''}`,
      `Collection Reconciled: ${tx.collectionReconciled ? 'Yes' : 'No'}`,
      `Payout Reconciled: ${tx.payoutReconciled ? 'Yes' : 'No'}`,
      '',
      'Timeline:',
      ...timeline.map(t => `- ${t.at} | ${t.label}${t.detail ? ' | '+t.detail : ''}`),
      '',
      `Non-custodial note: ${nonCustodialNote}`,
    ].join('\n');
    return { receiptNo, issuedAt, txId:tx.id, status, buyerPhone:buyer, sellerPhone:seller, item, amount, currency:tx.currency || 'ZMW', paymentProvider:tx.paymentProvider || 'licensed_partner', paymentRef:tx.paymentRef || null, paymentStatus:tx.paymentStatus || '', createdAt:tx.createdAt || null, paidAt:tx.paidAt || null, completedAt:tx.completedAt || null, collectionReconciled:!!tx.collectionReconciled, payoutReconciled:!!tx.payoutReconciled, nonCustodialNote, timeline, text };
  }

  function nrStaffOverview(req){
    const all = nrNotificationsFor(req);
    const unread = all.filter(n=>!n.read);
    const byCat = all.reduce((m,n)=>{m[n.category]=(m[n.category]||0)+1; return m;},{});
    const txs = transactions || [];
    return {
      ok:true,
      generatedAt:nowIso(),
      user:{phone:req.user.phone, role:req.user.role},
      counts:{total:all.length, unread:unread.length, openDisputes:txs.filter(t=>t.disputeActive).length, unreconciledCollections:txs.filter(t=>t.paymentStatus==='paid'&&!t.collectionReconciled).length, unreconciledPayouts:txs.filter(t=>t.status==='completed'&&!t.payoutReconciled).length},
      byCategory:byCat,
      alerts:all.slice(0,100),
      note:'Notifications are generated from live transaction, KYC, dispute, rating and reconciliation records. Receipts are evidence records, not proof that TutoPay held funds.'
    };
  }

  app.get('/api/notifications', requireAuth, (req,res)=>{
    const all = nrNotificationsFor(req);
    const unreadOnly = String((req.query && req.query.unread) || '') === '1';
    const limit = Math.max(1, Math.min(200, Number((req.query && req.query.limit) || 80)));
    res.json({ ok:true, generatedAt:nowIso(), unreadCount:all.filter(n=>!n.read).length, notifications:(unreadOnly?all.filter(n=>!n.read):all).slice(0,limit) });
  });

  app.post('/api/notifications/:id/read', requireAuth, (req,res)=>{
    const rec = nrAck(req.user.phone, req.params.id);
    logAudit(req, 'notification_mark_read', { id:req.params.id });
    res.json({ ok:true, ack:rec });
  });

  app.post('/api/notifications/read-all', requireAuth, (req,res)=>{
    const all = nrNotificationsFor(req);
    all.forEach(n => nrAck(req.user.phone, n.id));
    logAudit(req, 'notification_mark_all_read', { count:all.length });
    res.json({ ok:true, count:all.length });
  });

  app.get('/api/transactions/:id/timeline', requireAuth, (req,res)=>{
    const tx = (transactions || []).find(t => String(t.id) === String(req.params.id));
    if (!tx) return res.status(404).json({ error:'Transaction not found' });
    if (!nrTxAccess(req, tx)) return res.status(403).json({ error:'Not allowed to view this transaction timeline.' });
    res.json({ ok:true, txId:tx.id, status:nrTxStage(tx), timeline:nrTimeline(tx) });
  });

  app.get('/api/transactions/:id/receipt', requireAuth, (req,res)=>{
    const tx = (transactions || []).find(t => String(t.id) === String(req.params.id));
    if (!tx) return res.status(404).json({ error:'Transaction not found' });
    if (!nrTxAccess(req, tx)) return res.status(403).json({ error:'Not allowed to view this transaction receipt.' });
    const receipt = nrReceipt(tx);
    logAudit(req, 'transaction_receipt_viewed', { txId:tx.id, receiptNo:receipt.receiptNo });
    res.json({ ok:true, receipt });
  });

  app.get('/api/transactions/:id/receipt.txt', requireAuth, (req,res)=>{
    const tx = (transactions || []).find(t => String(t.id) === String(req.params.id));
    if (!tx) return res.status(404).send('Transaction not found');
    if (!nrTxAccess(req, tx)) return res.status(403).send('Not allowed to view this transaction receipt.');
    const receipt = nrReceipt(tx);
    logAudit(req, 'transaction_receipt_txt_downloaded', { txId:tx.id, receiptNo:receipt.receiptNo });
    res.setHeader('Content-Type','text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${receipt.receiptNo}.txt"`);
    res.end(receipt.text);
  });

  app.get('/api/admin/notifications/overview', requireAuth, (req,res)=>{
    if (!nrIsStaff(req.user.role)) return res.status(403).json({ error:'Internal staff only' });
    const o = nrStaffOverview(req);
    logAudit(req, 'notifications_overview_viewed', { unread:o.counts.unread, total:o.counts.total });
    res.json(o);
  });

  app.get('/api/admin/notifications/export.csv', requireAuth, (req,res)=>{
    if (!nrIsStaff(req.user.role)) return res.status(403).json({ error:'Internal staff only' });
    const o = nrStaffOverview(req);
    const rows = [['id','created_at','severity','category','tx_id','title','message','read']];
    for (const n of o.alerts) rows.push([n.id,n.createdAt,n.severity,n.category,n.txId||'',n.title,n.message,n.read?'yes':'no']);
    res.setHeader('Content-Type','text/csv');
    res.setHeader('Content-Disposition','attachment; filename="tutopay-notifications-alerts.csv"');
    res.end(rows.map(r=>r.map(nrCsv).join(',')).join('\n'));
  });
})();


const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`TutoPay API running on port ${PORT} [stage=${APP_STAGE}]`);
});



app.post("/api/admin/staff-accounts", requireAuth, (req, res) => {
  if (!req.user || req.user.role !== "admin") return res.status(403).json({ error: "Admin only" });

  const { phone, pin, role } = req.body || {};
  const normalizedPhone = String(phone || "").trim();
  const pinVal = String(pin || "").trim();
  const roleNorm = String(role || "").trim().toLowerCase();

  if (!normalizedPhone || !pinVal) return res.status(400).json({ error: "Phone and PIN are required." });

  const allowed = ["risk_agent", "accounts_agent", "finance_agent", "compliance_agent"];
  if (!allowed.includes(roleNorm)) return res.status(400).json({ error: "Invalid staff role." });

  let user = findUserByPhone(normalizedPhone);
  if (user) return res.status(400).json({ error: "User already exists with this phone" });

  user = {
    id: uuid(),
    phone: normalizedPhone,
    role: roleNorm,
    pinHash: hashPin(pinVal),
    createdAt: nowIso(),
    createdBy: req.user.phone,
    kycLevel: "staff",
    kycStatus: "verified",
    kycHistory: [],
  };

  users.push(user);
  if (dbEnabled()) { dbUpsertUser(user).catch(() => {}); }

  logAudit(req, "staff_account_create", { phone: normalizedPhone, role: roleNorm });
  return res.json({ ok: true, user: { id: user.id, phone: user.phone, role: user.role } });
});

// Run DB init in background. In strict/production mode, exit if Postgres never becomes ready.
dbInit()
  .then(async (ok) => {
    if(!dbEnabled()) for(const user of users) tp75EnsureMaster(user);
    if(dbEnabled()&&globalThis.__tp65ClassicEngine)await globalThis.__tp65ClassicEngine.load();
    dbReady = dbEnabled() || !STRICT_DB_MODE;
    console.log(`[DB] Ready. enabled=${dbEnabled()} strict=${STRICT_DB_MODE} mode=${dbEnabled() ? 'postgres+memory-cache' : 'memory-only'}`);
    if (STRICT_DB_MODE && !dbEnabled()) {
      console.error('[DB] Strict mode active and Postgres is not ready. Exiting.');
      process.exit(1);
    }
  })
  .catch((err) => {
    dbInitError = err;
    dbReady = !STRICT_DB_MODE;
    console.error('[DB] Init failed:', err);
    if (STRICT_DB_MODE) {
      console.error('[DB] Strict mode active. Exiting.');
      process.exit(1);
    }
  });

// Graceful Railway/local shutdown: stop HTTP first, then close Postgres cleanly.
let shutdownStarted = false;
function shutdown(signal) {
  if (shutdownStarted) return;
  shutdownStarted = true;
  console.log(`[SYS] ${signal} received, closing server...`);
  const forceTimer = setTimeout(() => process.exit(1), 10000);
  forceTimer.unref?.();
  server.close(async () => {
    try {
      if (_pgPool) await _pgPool.end();
    } catch (error) {
      console.error("[SYS] Database shutdown error:", error && error.message ? error.message : error);
    }
    process.exit(0);
  });
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
/* =======================================================================
   TutoPay Request-First + Negotiated Discount Flow v13
   APPEND THIS BLOCK AT THE VERY END OF server.js, then redeploy Railway.

   Works with tutopay-request-discount-flow-v13.js.

   Adds:
   - PATCH /api/items/:id/pricing
   - GET   /api/public/item/:id/pricing
   - POST  /api/requests/:id/discount-offer
   - POST  /api/requests/:id/discount-response
   - GET   /api/requests/:id/negotiation

   It is intentionally additive and pilot-safe. It does not replace PSP/gateway logic.
   ======================================================================= */
try {
  const TP_NEGOTIATION_LIMIT = 3;

  function tpV13NowIso() {
    try { if (typeof nowIso === "function") return nowIso(); } catch (_) {}
    return new Date().toISOString();
  }

  function tpV13Uuid(prefix) {
    try { if (typeof uuid === "function") return uuid(); } catch (_) {}
    return String(prefix || "id") + "_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2);
  }

  function tpV13Clean(v, max) {
    return String(v == null ? "" : v).trim().slice(0, max || 300);
  }

  function tpV13Role(req) {
    return String(req && req.user ? req.user.role || "" : "").toLowerCase();
  }

  function tpV13IsStaff(req) {
    const r = tpV13Role(req);
    try { if (typeof isInternalStaffRole === "function" && isInternalStaffRole(r)) return true; } catch (_) {}
    return ["admin", "accounts_agent", "accounts", "finance_agent", "risk_agent", "fraud_agent", "compliance_agent", "compliance_officer"].includes(r);
  }

  function tpV13FindItem(idOrCode) {
    const key = String(idOrCode || "");
    let item = null;
    try { if (typeof findItem === "function") item = findItem(key); } catch (_) {}
    if (!item) {
      try { item = (Array.isArray(items) ? items : []).find((x) => String(x.id || "") === key || String(x.code || x.itemCode || "") === key); } catch (_) {}
    }
    return item || null;
  }

  function tpV13FindRequest(id) {
    const key = String(id || "");
    try { return (Array.isArray(requests) ? requests : []).find((x) => String(x.id || "") === key) || null; } catch (_) {}
    return null;
  }

  function tpV13PublicPricing(item) {
    const rules = tpItemPricingRules(item);
    return {
      mode: tpPricingMode(rules.mode),
      discountKind: rules.discountKind || "percent",
      discountValue: Number(rules.discountValue || 0) || 0,
      dmpMinQty: Number(rules.dmpMinQty || 2) || 2,
      note: rules.note || "",
      discountPricePreview: tpPricingDiscountedPrice(item && item.price, rules, Number(rules.dmpMinQty || 2) || 2),
      updatedAt: rules.updatedAt || item.pricingUpdatedAt || null
    };
  }

  function tpV13SaveItem(item) {
    try { if (typeof dbUpsertItem === "function") dbUpsertItem(item).catch(() => {}); } catch (_) {}
  }

  function tpV13SaveRequest(rq) {
    try { if (typeof dbUpsertRequest === "function") dbUpsertRequest(rq).catch(() => {}); } catch (_) {}
  }

  function tpV13Notify(phone, payload) {
    try {
      if (typeof createNotification === "function") {
        createNotification(phone, payload);
      }
    } catch (_) {}
  }

  app.patch("/api/items/:id/pricing", requireAuth, (req, res) => {
    const item = tpV13FindItem(req.params.id);
    if (!item) return res.status(404).json({ error: "Item not found." });

    const isOwner = tpV13Role(req) === "seller" && String(req.user.phone || "") === String(item.sellerPhone || "");
    const isAdmin = tpV13Role(req) === "admin";
    if (!isOwner && !isAdmin) return res.status(403).json({ error: "Only the seller or admin can update item pricing terms." });

    const rules = tpPricingRulesFromBody(req.body || {}, Number(item.price || 0));
    tpApplyPricingRulesToItem(item, rules);

    tpV13SaveItem(item);
    try { if (typeof logAudit === "function") logAudit(req, "item_pricing_terms_updated", { itemCode: item.code, pricingRules: item.pricingRules }); } catch (_) {}
    res.json({ ok: true, item, pricingRules: item.pricingRules });
  });

  app.post("/api/items/bulk-pricing", requireAuth, async (req, res) => {
    const role = tpV13Role(req);
    if (role !== "seller" && role !== "admin") return res.status(403).json({ error: "Only seller or admin can apply bulk pricing." });
    const sellerPhone = role === "admin" && req.body && req.body.sellerPhone ? String(req.body.sellerPhone) : String(req.user.phone || "");
    const excludeUnavailable = String((req.body || {}).excludeUnavailable || "true").toLowerCase() !== "false";
    const sellerItems = (Array.isArray(items) ? items : []).filter((it) => {
      if (String(it.sellerPhone || "") !== sellerPhone) return false;
      if (excludeUnavailable && String(it.availability || "available") !== "available") return false;
      return true;
    });
    let updated = 0;
    for (const item of sellerItems) {
      const rules = tpPricingRulesFromBody(req.body || {}, Number(item.price || 0));
      tpApplyPricingRulesToItem(item, rules);
      updated++;
      try { await dbUpsertItem(item); } catch (_) {}
    }
    try { if (typeof logAudit === "function") logAudit(req, "bulk_item_pricing_terms_updated", { sellerPhone, updated, mode: (req.body || {}).mode || (req.body || {}).pricingMode }); } catch (_) {}
    res.json({ ok: true, updated, items: sellerItems });
  });

  app.get("/api/public/item/:id/pricing", (req, res) => {
    const item = tpV13FindItem(req.params.id);
    if (!item) return res.status(404).json({ error: "Item not found." });
    res.json({ ok: true, itemCode: item.code || req.params.id, pricingTerms: tpV13PublicPricing(item) });
  });

  app.post("/api/requests/:id/discount-offer", requireAuth, (req, res) => {
    const rq = tpV13FindRequest(req.params.id);
    if (!rq) return res.status(404).json({ error: "Request not found." });

    const isSeller = tpV13Role(req) === "seller" && tpRequestPhoneMatches(req.user.phone, rq.toPhone);
    const isAdmin = tpV13Role(req) === "admin";
    if (!isSeller && !isAdmin) return res.status(403).json({ error: "Only the seller or admin can send a discount offer." });
    if (!tpPricingNegotiationAllowed(rq)) return res.status(409).json({ error: "This item is not marked negotiable. Enable N on the item to negotiate." });

    const originalAmount = Number(req.body && req.body.originalAmount || 0);
    const discountAmount = Number(req.body && req.body.discountAmount || 0);
    if (!originalAmount || originalAmount <= 0) return res.status(400).json({ error: "Enter valid original amount." });
    if (discountAmount < 0 || discountAmount >= originalAmount) return res.status(400).json({ error: "Discount must be less than the original amount." });

    const finalAmount = Math.max(0, Number(req.body && req.body.finalAmount || (originalAmount - discountAmount)));
    const prev = rq.discountOffer || {};
    const offer = {
      id: tpV13Clean(req.body && req.body.id || "", 120) || tpV13Uuid("offer"),
      requestId: rq.id,
      originalAmount,
      discountAmount,
      finalAmount,
      note: tpV13Clean(req.body && req.body.note || "", 500),
      status: "pending",
      counterAttempts: Number(prev.counterAttempts || 0),
      counters: Array.isArray(prev.counters) ? prev.counters : [],
      createdAt: tpV13NowIso(),
      createdBy: req.user.phone || "",
      updatedAt: tpV13NowIso()
    };

    rq.discountOffer = offer;
    rq.status = "discount_offer_pending";
    rq.updatedAt = tpV13NowIso();
    tpV13SaveRequest(rq);

    tpV13Notify(rq.fromPhone, {
      type: "discount_offer",
      title: "Seller sent a discount offer",
      message: `Seller offered final amount K${finalAmount}`,
      requestId: rq.id,
      itemCode: rq.itemCode
    });

    try { if (typeof logAudit === "function") logAudit(req, "request_discount_offer_sent", { requestId: rq.id, finalAmount }); } catch (_) {}
    res.status(201).json({ ok: true, request: rq, discountOffer: offer });
  });

  app.post("/api/requests/:id/discount-response", requireAuth, (req, res) => {
    const rq = tpV13FindRequest(req.params.id);
    if (!rq) return res.status(404).json({ error: "Request not found." });

    const isBuyer = tpV13Role(req) === "buyer" && tpRequestPhoneMatches(req.user.phone, rq.fromPhone);
    const isAdmin = tpV13Role(req) === "admin";
    if (!isBuyer && !isAdmin) return res.status(403).json({ error: "Only the buyer or admin can respond to this offer." });

    const offer = rq.discountOffer;
    if (!offer) return res.status(404).json({ error: "No discount offer found on this request." });

    const action = tpV13Clean(req.body && req.body.action || "", 40).toLowerCase();
    if (!["accept", "counter", "decline", "refund"].includes(action)) return res.status(400).json({ error: "Invalid discount response action." });

    if (action === "accept") {
      offer.status = "accepted";
      offer.acceptedAt = tpV13NowIso();
      offer.acceptedBy = req.user.phone || "";
      rq.status = "buyer_accepted_discount";
      rq.agreedAmount = Number(offer.finalAmount || 0);
    }

    if (action === "counter") {
      if (Number(offer.counterAttempts || 0) >= TP_NEGOTIATION_LIMIT) {
        return res.status(409).json({ error: "Counter-offer limit reached.", negotiationLimitReached: true });
      }
      const counterAmount = Number(req.body && req.body.counterAmount || 0);
      if (!counterAmount || counterAmount <= 0) return res.status(400).json({ error: "Enter valid counter-offer amount." });

      offer.counterAttempts = Number(offer.counterAttempts || 0) + 1;
      offer.counters = Array.isArray(offer.counters) ? offer.counters : [];
      offer.counters.push({
        amount: counterAmount,
        by: req.user.phone || "",
        at: tpV13NowIso()
      });
      offer.status = offer.counterAttempts >= TP_NEGOTIATION_LIMIT ? "counter_limit_reached" : "countered";
      offer.lastCounterAmount = counterAmount;
      rq.status = offer.status === "counter_limit_reached" ? "negotiation_limit_reached" : "buyer_countered_discount";
    }

    if (action === "decline") {
      offer.status = "declined";
      offer.declinedAt = tpV13NowIso();
      offer.declinedBy = req.user.phone || "";
      rq.status = "discount_declined";
    }

    if (action === "refund") {
      offer.status = "refund_requested";
      offer.refundRequestedAt = tpV13NowIso();
      offer.refundRequestedBy = req.user.phone || "";
      rq.status = "refund_requested_after_negotiation";
    }

    offer.updatedAt = tpV13NowIso();
    rq.discountOffer = offer;
    rq.updatedAt = tpV13NowIso();
    tpV13SaveRequest(rq);

    tpV13Notify(rq.toPhone, {
      type: "discount_response",
      title: "Buyer responded to discount offer",
      message: `Buyer response: ${action}`,
      requestId: rq.id,
      itemCode: rq.itemCode
    });

    try { if (typeof logAudit === "function") logAudit(req, "request_discount_response", { requestId: rq.id, action, status: rq.status }); } catch (_) {}
    res.json({ ok: true, request: rq, discountOffer: offer, negotiationLimitReached: Number(offer.counterAttempts || 0) >= TP_NEGOTIATION_LIMIT });
  });

  app.get("/api/requests/:id/negotiation", requireAuth, (req, res) => {
    const rq = tpV13FindRequest(req.params.id);
    if (!rq) return res.status(404).json({ error: "Request not found." });

    const owns = tpRequestPhoneMatches(req.user.phone, rq.fromPhone) || tpRequestPhoneMatches(req.user.phone, rq.toPhone);
    if (!owns && !tpV13IsStaff(req)) return res.status(403).json({ error: "Not allowed." });

    res.json({
      ok: true,
      requestId: rq.id,
      status: rq.status,
      agreedAmount: rq.agreedAmount || null,
      discountOffer: rq.discountOffer || null,
      counterLimit: TP_NEGOTIATION_LIMIT
    });
  });

  console.log("[TutoPay] Request-First + Negotiated Discount Flow v13 server addon loaded");
} catch (e) {
  console.error("[TutoPay] Request-First + Negotiated Discount Flow v13 addon failed:", e && e.message ? e.message : e);
}


/* =======================================================================
   TutoPay Canonical Negotiation Core v14.3.0
   -----------------------------------------------------------------------
   Stable shared source of truth for 3-round buyer/seller negotiation.
   Stores negotiation state directly on the request record (rq.negotiation),
   so the frontend no longer has to infer logic from helper text, table cells,
   or browser localStorage.
   ======================================================================= */
try {
  const TP_NEG_LIMIT_V143 = 3;

  function tp143NowIso() {
    try { if (typeof nowIso === "function") return nowIso(); } catch (_) {}
    return new Date().toISOString();
  }

  function tp143Role(req) {
    return String(req && req.user ? req.user.role || "" : "").toLowerCase();
  }

  function tp143FindRequest(id) {
    const key = String(id || "");
    try { return (Array.isArray(requests) ? requests : []).find((x) => String(x.id || "") === key) || null; } catch (_) {}
    return null;
  }

  function tp143SaveRequest(rq) {
    rq.updatedAt = tp143NowIso();
    try { if (typeof dbUpsertRequest === "function") dbUpsertRequest(rq).catch(() => {}); } catch (_) {}
  }

  function tp143Notify(phone, payload) {
    try { if (typeof createNotification === "function") createNotification(phone, payload); } catch (_) {}
  }

  function tp143MoneyAmount(v) {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? Number(n.toFixed(2)) : 0;
  }

  function tp143BaseAmount(rq) {
    const candidates = [
      rq && rq.reply && rq.reply.price,
      rq && rq.itemSnapshot && rq.itemSnapshot.price,
      rq && rq.amount,
      rq && rq.price,
    ];
    for (const c of candidates) {
      const n = tp143MoneyAmount(c);
      if (n > 0) return n;
    }
    return 0;
  }

  function tp143EnsureNegotiation(rq) {
    if (!rq.negotiation || typeof rq.negotiation !== "object" || !Array.isArray(rq.negotiation.history)) {
      rq.negotiation = {
        version: "v14.3.0",
        status: "not_started",
        round: 0,
        maxRounds: TP_NEG_LIMIT_V143,
        baseAmount: tp143BaseAmount(rq) || null,
        lockedAmount: null,
        paymentAmount: null,
        history: [],
        lastAction: null,
        cancellationsAfterAcceptance: 0,
        updatedAt: tp143NowIso(),
      };
    }

    const neg = rq.negotiation;
    neg.version = "v14.3.0";
    neg.maxRounds = TP_NEG_LIMIT_V143;
    if (!Array.isArray(neg.history)) neg.history = [];
    if (!neg.baseAmount) neg.baseAmount = tp143BaseAmount(rq) || null;
    neg.history = neg.history.slice(0, TP_NEG_LIMIT_V143).map((row, idx) => ({
      round: Number(row.round || idx + 1),
      sellerOffer: row.sellerOffer != null ? tp143MoneyAmount(row.sellerOffer) : null,
      sellerAt: row.sellerAt || null,
      buyerCounter: row.buyerCounter != null ? tp143MoneyAmount(row.buyerCounter) : null,
      buyerAt: row.buyerAt || null,
      sellerDecision: row.sellerDecision || null,
      sellerDecisionAt: row.sellerDecisionAt || null,
    }));
    neg.round = Math.max(0, ...neg.history.map((r) => Number(r.round || 0)));
    return neg;
  }

  function tp143LatestRow(neg) {
    if (!neg || !Array.isArray(neg.history) || !neg.history.length) return null;
    return neg.history[neg.history.length - 1];
  }

  function tp143SetLast(neg, actor, action, amount, extra) {
    neg.lastAction = Object.assign({
      actor,
      action,
      amount: amount != null ? Number(amount) : null,
      at: tp143NowIso(),
    }, extra || {});
    neg.updatedAt = tp143NowIso();
  }

  function tp143CanView(req, rq) {
    const role = tp143Role(req);
    const phone = String(req.user && req.user.phone || "");
    if (role === "admin") return true;
    try { if (typeof isInternalStaffRole === "function" && isInternalStaffRole(role)) return true; } catch (_) {}
    return tpRequestPhoneMatches(phone, rq.fromPhone) || tpRequestPhoneMatches(phone, rq.toPhone);
  }

  function tp143Actor(req, rq) {
    const role = tp143Role(req);
    const phone = String(req.user && req.user.phone || "");
    if (role === "admin") return "admin";
    if (role === "seller" && tpRequestPhoneMatches(phone, rq.toPhone)) return "seller";
    if (role === "buyer" && tpRequestPhoneMatches(phone, rq.fromPhone)) return "buyer";
    return "";
  }

  function tp143NormalizeAction(action, actor) {
    let a = String(action || "").trim().toLowerCase().replace(/[\s-]+/g, "_");
    const sellerMap = {
      offer: "seller_offer",
      send_offer: "seller_offer",
      discount_offer: "seller_offer",
      new_offer: "seller_decline_with_offer",
      decline_new_offer: "seller_decline_with_offer",
      decline_with_offer: "seller_decline_with_offer",
      decline_with_new_offer: "seller_decline_with_offer",
      accept: "seller_accept_counter",
      accept_counter: "seller_accept_counter",
      decline: "seller_decline_counter",
      decline_counter: "seller_decline_counter",
    };
    const buyerMap = {
      counter: "buyer_counter",
      counter_offer: "buyer_counter",
      decline_with_counter: "buyer_counter",
      decline_with_counter_offer: "buyer_counter",
      accept: "buyer_accept_seller_offer",
      accept_offer: "buyer_accept_seller_offer",
      accept_seller_offer: "buyer_accept_seller_offer",
      abort: "buyer_abort",
      cancel: "buyer_abort",
      start_payment: "buyer_start_payment",
      payment_started: "buyer_start_payment",
      cancel_after_accept: "buyer_cancel_after_accept",
    };
    if (actor === "seller" || actor === "admin") a = sellerMap[a] || a;
    if (actor === "buyer" || actor === "admin") a = buyerMap[a] || a;
    return a;
  }

  app.post("/api/requests/:id/negotiation/action", requireAuth, (req, res) => {
    try {
      const rq = tp143FindRequest(req.params.id);
      if (!rq) return res.status(404).json({ error: "Request not found." });

      const actor = tp143Actor(req, rq);
      if (!actor) return res.status(403).json({ error: "Not allowed on this request." });

      const neg = tp143EnsureNegotiation(rq);
      let action = tp143NormalizeAction(req.body && req.body.action, actor);
      const amount = tp143MoneyAmount(
        (req.body && (req.body.amount ?? req.body.offerAmount ?? req.body.counterAmount ?? req.body.finalAmount))
      );
      const note = String((req.body && req.body.note) || "").trim().slice(0, 500);
      if (!tpPricingNegotiationAllowed(rq) && !["buyer_abort"].includes(action)) {
        return res.status(409).json({ error: "Negotiation is locked for this item. Seller must enable Negotiable (N) first." });
      }
      const now = tp143NowIso();
      let row = tp143LatestRow(neg);

      if (action === "seller_offer") {
        if (actor !== "seller" && actor !== "admin") return res.status(403).json({ error: "Only seller can send an offer." });
        if (!amount) return res.status(400).json({ error: "Enter valid offer amount." });
        if (neg.history.length >= TP_NEG_LIMIT_V143 && (!row || row.sellerOffer)) return res.status(409).json({ error: "Seller offer limit reached." });
        if (neg.history.length && !["not_started", "aborted", "buyer_aborted", "discount_declined"].includes(String(neg.status || ""))) {
          return res.status(409).json({ error: "Use decline with new offer after a buyer counter." });
        }
        row = { round: 1, sellerOffer: amount, sellerAt: now, buyerCounter: null, buyerAt: null };
        neg.history = [row];
        neg.round = 1;
        neg.status = "seller_offer_pending";
        neg.lockedAmount = null;
        neg.paymentAmount = null;
        tp143SetLast(neg, "seller", "seller_offer", amount, { round: 1, note });
        rq.status = "negotiation_seller_offer_pending";
      }

      else if (action === "buyer_counter") {
        if (actor !== "buyer" && actor !== "admin") return res.status(403).json({ error: "Only buyer can counter." });
        if (!amount) return res.status(400).json({ error: "Enter valid counter-offer amount." });
        row = tp143LatestRow(neg);
        if (!row || !row.sellerOffer) return res.status(409).json({ error: "No active seller offer to counter." });

        // If seller declined a previous counter without a new offer, allow buyer to use the next row with the same seller offer.
        if (row.buyerCounter && String(neg.status || "") === "seller_declined_counter_no_offer") {
          if (neg.history.length >= TP_NEG_LIMIT_V143) return res.status(409).json({ error: "Counter-offer limit reached." });
          const nextRound = neg.history.length + 1;
          row = { round: nextRound, sellerOffer: row.sellerOffer, sellerAt: now, buyerCounter: null, buyerAt: null, carriedSellerOffer: true };
          neg.history.push(row);
        }

        if (row.buyerCounter) return res.status(409).json({ error: "This seller offer already has a buyer counter." });
        row.buyerCounter = amount;
        row.buyerAt = now;
        row.sellerDecision = null;
        row.sellerDecisionAt = null;
        neg.round = Number(row.round || neg.history.length);
        neg.status = neg.round >= TP_NEG_LIMIT_V143 ? "final_counter_pending" : "buyer_counter_pending";
        neg.lockedAmount = null;
        neg.paymentAmount = null;
        tp143SetLast(neg, "buyer", neg.status === "final_counter_pending" ? "buyer_final_counter" : "buyer_counter", amount, { round: neg.round, note });
        rq.status = "negotiation_buyer_counter_pending";
      }

      else if (action === "seller_decline_with_offer") {
        if (actor !== "seller" && actor !== "admin") return res.status(403).json({ error: "Only seller can decline with new offer." });
        if (!amount) return res.status(400).json({ error: "Enter valid new seller offer." });
        row = tp143LatestRow(neg);
        if (!row || !row.buyerCounter) return res.status(409).json({ error: "No buyer counter to decline." });
        const currentRound = Number(row.round || neg.history.length || 1);
        if (currentRound >= TP_NEG_LIMIT_V143) return res.status(409).json({ error: "Final seller offer already reached. Accept or decline only." });
        row.sellerDecision = "declined_with_new_offer";
        row.sellerDecisionAt = now;
        const nextRound = currentRound + 1;
        const next = { round: nextRound, sellerOffer: amount, sellerAt: now, buyerCounter: null, buyerAt: null };
        neg.history.push(next);
        neg.round = nextRound;
        neg.status = "seller_offer_pending";
        neg.lockedAmount = null;
        neg.paymentAmount = null;
        tp143SetLast(neg, "seller", nextRound >= TP_NEG_LIMIT_V143 ? "seller_final_offer" : "seller_decline_with_new_offer", amount, { round: nextRound, previousCounter: row.buyerCounter, note });
        rq.status = "negotiation_seller_offer_pending";
      }

      else if (action === "seller_accept_counter") {
        if (actor !== "seller" && actor !== "admin") return res.status(403).json({ error: "Only seller can accept counter." });
        row = tp143LatestRow(neg);
        if (!row || !row.buyerCounter) return res.status(409).json({ error: "No buyer counter to accept." });
        row.sellerDecision = "accepted_counter";
        row.sellerDecisionAt = now;
        neg.round = Number(row.round || neg.history.length);
        neg.status = "seller_accepted_counter";
        neg.lockedAmount = Number(row.buyerCounter);
        neg.paymentAmount = Number(row.buyerCounter);
        rq.agreedAmount = Number(row.buyerCounter);
        rq.negotiatedPaymentAmount = Number(row.buyerCounter);
        tp143SetLast(neg, "seller", neg.round >= TP_NEG_LIMIT_V143 ? "seller_accepted_final_counter" : "seller_accepted_counter", row.buyerCounter, { round: neg.round, note });
        rq.status = "negotiation_seller_accepted_counter";
      }

      else if (action === "seller_decline_counter") {
        if (actor !== "seller" && actor !== "admin") return res.status(403).json({ error: "Only seller can decline counter." });
        row = tp143LatestRow(neg);
        if (!row || !row.buyerCounter) return res.status(409).json({ error: "No buyer counter to decline." });
        row.sellerDecision = "declined_counter";
        row.sellerDecisionAt = now;
        neg.round = Number(row.round || neg.history.length);
        if (neg.round >= TP_NEG_LIMIT_V143) {
          neg.status = "seller_declined_final_counter";
          neg.lockedAmount = null;
          neg.paymentAmount = null;
          tp143SetLast(neg, "seller", "seller_declined_final_counter", row.buyerCounter, { round: neg.round, sellerFinalOffer: row.sellerOffer, note });
          rq.status = "negotiation_seller_declined_final_counter";
        } else {
          neg.status = "seller_declined_counter_no_offer";
          neg.lockedAmount = null;
          neg.paymentAmount = null;
          tp143SetLast(neg, "seller", "seller_declined_counter_no_offer", row.buyerCounter, { round: neg.round, sellerOffer: row.sellerOffer, note });
          rq.status = "negotiation_seller_declined_counter";
        }
      }

      else if (action === "buyer_accept_seller_offer") {
        if (actor !== "buyer" && actor !== "admin") return res.status(403).json({ error: "Only buyer can accept seller offer." });
        row = tp143LatestRow(neg);
        if (!row || !row.sellerOffer) return res.status(409).json({ error: "No seller offer to accept." });
        neg.round = Number(row.round || neg.history.length);
        neg.status = "buyer_accepted_seller_offer";
        neg.lockedAmount = Number(row.sellerOffer);
        neg.paymentAmount = Number(row.sellerOffer);
        rq.agreedAmount = Number(row.sellerOffer);
        rq.negotiatedPaymentAmount = Number(row.sellerOffer);
        tp143SetLast(neg, "buyer", "buyer_accepted_seller_offer", row.sellerOffer, { round: neg.round, note });
        rq.status = "negotiation_buyer_accepted_seller_offer";
      }

      else if (action === "buyer_start_payment") {
        if (actor !== "buyer" && actor !== "admin") return res.status(403).json({ error: "Only buyer can start payment." });
        const locked = tp143MoneyAmount(neg.paymentAmount || neg.lockedAmount || rq.agreedAmount || 0);
        if (!locked) return res.status(409).json({ error: "No agreed amount is locked for payment." });
        neg.status = "buyer_started_payment";
        neg.paymentAmount = locked;
        rq.agreedAmount = locked;
        rq.negotiatedPaymentAmount = locked;
        tp143SetLast(neg, "buyer", "buyer_started_payment", locked, { round: neg.round, note });
        rq.status = "negotiation_buyer_started_payment";
      }

      else if (action === "buyer_cancel_after_accept") {
        if (actor !== "buyer" && actor !== "admin") return res.status(403).json({ error: "Only buyer can cancel." });
        neg.cancellationsAfterAcceptance = Number(neg.cancellationsAfterAcceptance || 0) + 1;
        neg.status = "buyer_cancelled_after_acceptance";
        neg.lockedAmount = null;
        neg.paymentAmount = null;
        tp143SetLast(neg, "buyer", "buyer_cancelled_after_acceptance", null, { round: neg.round, cancellationsAfterAcceptance: neg.cancellationsAfterAcceptance, note });
        rq.status = "negotiation_buyer_cancelled_after_acceptance";
      }

      else if (action === "buyer_abort") {
        if (actor !== "buyer" && actor !== "admin") return res.status(403).json({ error: "Only buyer can abort." });
        neg.status = "buyer_aborted";
        neg.lockedAmount = null;
        neg.paymentAmount = null;
        tp143SetLast(neg, "buyer", "buyer_aborted", null, { round: neg.round, note });
        rq.status = "negotiation_buyer_aborted";
      }

      else {
        return res.status(400).json({ error: "Invalid negotiation action." });
      }

      rq.negotiation = neg;
      tp143SaveRequest(rq);

      const notifyPhone = actor === "buyer" ? rq.toPhone : rq.fromPhone;
      tp143Notify(notifyPhone, {
        type: "negotiation_update",
        title: "Negotiation updated",
        message: `Negotiation action: ${neg.lastAction && neg.lastAction.action ? neg.lastAction.action : action}`,
        requestId: rq.id,
        itemCode: rq.itemCode,
        status: neg.status,
      });

      try { if (typeof logAudit === "function") logAudit(req, "request_negotiation_action", { requestId: rq.id, action, status: neg.status, round: neg.round }); } catch (_) {}
      return res.json({ ok: true, request: rq, negotiation: neg });
    } catch (err) {
      console.error("[TutoPay] negotiation action error:", err);
      return res.status(500).json({ error: "Negotiation action failed." });
    }
  });

  app.get("/api/requests/:id/negotiation-v143", requireAuth, (req, res) => {
    const rq = tp143FindRequest(req.params.id);
    if (!rq) return res.status(404).json({ error: "Request not found." });
    if (!tp143CanView(req, rq)) return res.status(403).json({ error: "Not allowed." });
    const neg = tp143EnsureNegotiation(rq);
    return res.json({ ok: true, requestId: rq.id, status: neg.status, negotiation: neg });
  });

  console.log("[TutoPay] Canonical Negotiation Core v14.3.0 loaded");
} catch (e) {
  console.error("[TutoPay] Canonical Negotiation Core v14.3.0 failed:", e && e.message ? e.message : e);
}

/* ===== Clean Cases Stage 2: transaction-backed staff actions ===== */
(function TP_CLEAN_CASE_ACTIONS_STAGE2(){
  if (globalThis.__tpCleanCaseActionsStage2) return;
  globalThis.__tpCleanCaseActionsStage2 = true;

  function caseRole(value){
    const r = String(value || '').toLowerCase();
    if (r === 'fraud_agent' || r === 'fraud') return 'risk_agent';
    return r;
  }
  function requireCaseStaff(req,res,next){
    const r = caseRole(req.user && req.user.role);
    if (!['admin','risk_agent'].includes(r)) return res.status(403).json({ error:'Admin or Risk staff only' });
    next();
  }
  function caseTx(id){ return (transactions || []).find(t => String(t.id) === String(id)); }
  function ensureCaseReview(tx){
    tx.caseReview = tx.caseReview && typeof tx.caseReview === 'object' ? tx.caseReview : {};
    tx.caseReview.status = tx.caseReview.status || (tx.disputeActive ? 'staff_review' : 'resolved');
    tx.caseReview.requests = Array.isArray(tx.caseReview.requests) ? tx.caseReview.requests : [];
    tx.caseReview.actions = Array.isArray(tx.caseReview.actions) ? tx.caseReview.actions : [];
    return tx.caseReview;
  }
  function participantRole(tx, phone){
    if (String(tx.fromPhone || '') === String(phone || '')) return 'buyer';
    if (String(tx.toPhone || '') === String(phone || '')) return 'seller';
    return null;
  }
  function restorePreDisputeStatus(tx){
    const previous = String((tx.dispute && tx.dispute.previousTxStatus) || '').toLowerCase();
    if (previous && previous !== 'disputed') return previous;
    if (tx.completedAt) return 'completed';
    if (tx.deliveredAt) return 'delivered';
    if (tx.transitStartedAt) return 'in_transit';
    if (tx.holdStartedAt) return 'held';
    return tx.paymentStatus === 'paid' ? 'pending' : 'pending_payment';
  }
  async function saveCaseTx(tx){
    if (dbEnabled()) { try { await dbUpsertTransaction(tx); } catch (_) {} }
  }
  function actionEntry(req, action, note, extra={}){
    return {
      id:uuid(), action, note:String(note || '').trim(), at:nowIso(),
      byPhone:req.user.phone, byRole:caseRole(req.user.role), ...extra
    };
  }

  app.post('/api/transactions/:id/case-action', requireAuth, requireCaseStaff, async (req,res) => {
    const tx = caseTx(req.params.id);
    if (!tx || !tx.dispute) return res.status(404).json({ error:'Case transaction not found' });
    const review = ensureCaseReview(tx);
    const body = req.body || {};
    const action = String(body.action || '').toLowerCase().trim();
    const note = String(body.note || '').trim();
    const role = caseRole(req.user.role);
    if (role === 'risk_agent') {
      const assignmentStore = globalThis.__tpIssueCaseStore;
      const assignment = assignmentStore && typeof assignmentStore.get === 'function' ? assignmentStore.get(`CASE-${tx.id}`) : null;
      if (!assignment || !assignment.assignedTo) return res.status(409).json({ error:'Assign this case to yourself before taking a Risk action.' });
      if (String(assignment.assignedTo) !== String(req.user.phone || '')) return res.status(403).json({ error:`This case is assigned to ${assignment.assignedTo}.` });
    }
    const riskActions = new Set(['request_evidence','recommend_refund','recommend_reject','internal_note']);
    const adminActions = new Set(['request_evidence','admin_approve_refund','admin_reject_claim','admin_return_review','internal_note']);
    const allowed = role === 'admin' ? adminActions : riskActions;
    if (!allowed.has(action)) return res.status(403).json({ error:'This action is not available for your role.' });
    if (!note) return res.status(400).json({ error:'Add a clear reason or instruction.' });

    const entry = actionEntry(req, action, note);
    if (action === 'request_evidence') {
      const target = String(body.targetParty || '').toLowerCase();
      if (!['buyer','seller','both'].includes(target)) return res.status(400).json({ error:'Choose Buyer, Seller, or Both.' });
      const parties = target === 'both' ? ['buyer','seller'] : [target];
      const dueAt = new Date(Date.now() + Math.max(1, Math.min(168, Number(body.dueHours || 48))) * 3600000).toISOString();
      for (const party of parties) {
        review.requests.push({
          id:uuid(), targetParty:party, targetPhone:party === 'buyer' ? tx.fromPhone : tx.toPhone,
          instruction:note, status:'open', requestedAt:entry.at, dueAt,
          requestedByPhone:req.user.phone, requestedByRole:role,
          response:null, evidenceIds:[]
        });
      }
      review.status = target === 'both' ? 'awaiting_both' : `awaiting_${target}`;
      entry.targetParty = target;
      entry.dueAt = dueAt;
    } else if (action === 'recommend_refund' || action === 'recommend_reject') {
      const outcome = action === 'recommend_refund' ? 'refund' : 'reject';
      review.recommendation = { outcome, note, at:entry.at, byPhone:req.user.phone, byRole:role };
      review.status = 'awaiting_admin_decision';
    } else if (action === 'admin_approve_refund') {
      if (!review.recommendation || review.recommendation.outcome !== 'refund') return res.status(409).json({ error:'Risk must first submit a refund recommendation.' });
      if (String(review.recommendation.byPhone || '') === String(req.user.phone || '')) return res.status(403).json({ error:'The recommending officer cannot approve the same case.' });
      tx.dispute.adminDecision = { outcome:'refund', note, decidedAt:entry.at, byPhone:req.user.phone };
      tx.dispute.status = 'refund_authorized';
      tx.dispute.decisionAt = entry.at;
      tx.dispute.resolvedAt = null;
      tx.disputeActive = false;
      tx.status = 'refund_authorized';
      tx.refundReconciled = false;
      review.status = 'awaiting_finance_execution';
      review.decision = { outcome:'refund', note, at:entry.at, byPhone:req.user.phone, byRole:role };
      const financeAction = authorizeRefundFinancialAction(req, tx, {
        note,
        source:'clean_cases_admin_decision',
        sourceKey:`clean-refund:${String(tx.id)}:${String((review.recommendation && review.recommendation.at) || entry.at)}`,
        recommendation:review.recommendation || null,
      });
      tx.financeActionId = financeAction.actionId;
      try { markPartnerProcessing(tx, { outcome:'refund', partnerActionRequired:true, refundStatus:'authorized_pending_finance_validation', lastOutcomeAt:entry.at }); } catch (_) {}
      try { recordLedger(req, tx, 'refund_authorized', { notes:'Admin approved refund; Finance validation and partner execution are pending', meta:{ financeActionId:financeAction.actionId } }); } catch (_) {}
    } else if (action === 'admin_reject_claim') {
      tx.dispute.adminDecision = { outcome:'reject', note, decidedAt:entry.at, byPhone:req.user.phone };
      tx.dispute.status = 'admin_rejected_claim';
      tx.dispute.resolvedAt = entry.at;
      tx.disputeActive = false;
      tx.status = restorePreDisputeStatus(tx);
      review.status = 'resolved';
      review.decision = { outcome:'reject', note, at:entry.at, byPhone:req.user.phone, byRole:role };
      try { markPartnerProcessing(tx, { outcome:'reject', partnerActionRequired:false, lastOutcomeAt:entry.at }); } catch (_) {}
      try { recordLedger(req, tx, 'dispute_rejected', { notes:'Admin rejected claim through Clean Cases' }); } catch (_) {}
    } else if (action === 'admin_return_review') {
      review.status = 'staff_review';
      review.returnInstruction = { note, at:entry.at, byPhone:req.user.phone };
    }

    review.actions.push(entry);
    if (review.actions.length > 300) review.actions.splice(0, review.actions.length - 300);
    review.updatedAt = entry.at;
    await saveCaseTx(tx);
    logAudit(req, 'clean_case_action', { txId:tx.id, action, targetParty:entry.targetParty || null, caseStatus:review.status });
    res.json({ ok:true, transaction:tx, caseReview:review });
  });

  app.post('/api/transactions/:id/case-response/upload', requireAuth, (req,res) => {
    disputeUpload.single('file')(req, res, async (err) => {
      if (err) {
        if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
          return res.status(413).json({ error:'File too large (max 10 MB)' });
        }
        return res.status(400).json({ error:err.message || 'Evidence upload failed.' });
      }

      const removeRejectedFile = () => {
        if (!req.file || !req.file.path) return;
        try { fs.unlinkSync(req.file.path); } catch (_) {}
      };
      const tx = caseTx(req.params.id);
      if (!tx || !tx.dispute) {
        removeRejectedFile();
        return res.status(404).json({ error:'Case transaction not found.' });
      }
      const party = participantRole(tx, req.user.phone);
      if (!party) {
        removeRejectedFile();
        return res.status(403).json({ error:'Only the buyer or seller on this transaction can upload case evidence.' });
      }
      const review = ensureCaseReview(tx);
      const requestId = String((req.body || {}).requestId || '').trim();
      const request = review.requests.find(row => String(row.id) === requestId && row.status === 'open' && row.targetParty === party && String(row.targetPhone) === String(req.user.phone));
      if (!request) {
        removeRejectedFile();
        return res.status(404).json({ error:'No open evidence request was found for your account.' });
      }
      if (!req.file) return res.status(400).json({ error:'Choose an evidence file to upload.' });

      let storage;
      try {
        storage = await persistEvidenceUpload(req.file, { folder:'tutopay/evidence', prefix:'case-response' });
      } catch (storageError) {
        console.error("[evidence] requested durable upload failed:", storageError && storageError.cause && storageError.cause.message ? storageError.cause.message : storageError.message);
        return res.status(storageError && storageError.code === "EVIDENCE_STORAGE_UNAVAILABLE" ? 503 : 500).json({ error:storageError.message || "Evidence storage failed." });
      }
      const { urlPath, finalUrl, cloudinaryMeta } = storage;

      const doc = {
        id:uuid(), filename:req.file.filename, originalname:req.file.originalname,
        name:req.file.originalname, mimetype:req.file.mimetype, size:req.file.size,
        uploadedAt:nowIso(), uploadedByPhone:String(req.user.phone),
        uploadedByRole:party, caseRequestId:request.id,
        evidenceSource:'staff_request_response', urlPath, url:finalUrl,
        cloudinary:cloudinaryMeta ? {
          publicId:cloudinaryMeta.publicId, resourceType:cloudinaryMeta.resourceType,
          bytes:cloudinaryMeta.bytes, format:cloudinaryMeta.format,
        } : null,
        storage:storage.durable ? 'cloudinary' : 'local_temporary',
      };
      tx.disputeDocs = Array.isArray(tx.disputeDocs) ? tx.disputeDocs : [];
      tx.disputeDocs.push(doc);
      request.uploadedEvidenceIds = Array.isArray(request.uploadedEvidenceIds) ? request.uploadedEvidenceIds : [];
      if (!request.uploadedEvidenceIds.includes(doc.id)) request.uploadedEvidenceIds.push(doc.id);
      review.updatedAt = doc.uploadedAt;
      await saveCaseTx(tx);
      logAudit(req, 'clean_case_requested_evidence_upload', { txId:tx.id, requestId:request.id, party, docId:doc.id, filename:doc.name, cloudinary:!!cloudinaryMeta });
      return res.json({ ok:true, doc, requestId:request.id });
    });
  });

  app.post('/api/transactions/:id/case-response', requireAuth, async (req,res) => {
    const tx = caseTx(req.params.id);
    if (!tx || !tx.dispute) return res.status(404).json({ error:'Case transaction not found' });
    const party = participantRole(tx, req.user.phone);
    if (!party) return res.status(403).json({ error:'Only the buyer or seller on this transaction can respond.' });
    const review = ensureCaseReview(tx);
    const requestId = String((req.body || {}).requestId || '').trim();
    const note = String((req.body || {}).note || '').trim().slice(0, 4000);
    const evidenceIds = Array.isArray((req.body || {}).evidenceIds) ? [...new Set(req.body.evidenceIds.map(String))] : [];
    const request = review.requests.find(r => String(r.id) === requestId && r.targetParty === party && String(r.targetPhone) === String(req.user.phone));
    if (!request) return res.status(404).json({ error:'Evidence request not found for your account.' });
    if (request.status !== 'open') return res.status(409).json({ error:'This request has already been answered.' });
    if (!note) return res.status(400).json({ error:'Add a short response.' });
    const caseDocs = Array.isArray(tx.disputeDocs) ? tx.disputeDocs : [];
    // A file upload and the written response are deliberately separate HTTP
    // calls. Include any files already staged for this same request/account so
    // a refresh or a retry between those calls cannot orphan valid evidence.
    const stagedEvidenceIds = Array.isArray(request.uploadedEvidenceIds) ? request.uploadedEvidenceIds.map(String) : [];
    const submittedEvidenceIds = [...new Set([...evidenceIds, ...stagedEvidenceIds])];
    const validEvidenceIds = submittedEvidenceIds.filter(id => caseDocs.some(doc => String(doc.id) === id && String(doc.caseRequestId || '') === requestId && String(doc.uploadedByPhone || '') === String(req.user.phone)));
    if (validEvidenceIds.length !== submittedEvidenceIds.length) return res.status(400).json({ error:'One or more evidence files are not attached to this request. Please upload them again.' });
    request.status = 'answered';
    const respondedAt = nowIso();
    const reviewDueAt = new Date(Date.parse(respondedAt) + 48 * 3600000).toISOString();
    request.response = { note, at:respondedAt, reviewDueAt, byPhone:req.user.phone, byRole:party };
    request.evidenceIds = validEvidenceIds;
    const open = review.requests.filter(r => r.status === 'open');
    if (!open.length) review.status = 'staff_review';
    review.updatedAt = request.response.at;
    review.nextUserUpdateDueAt = reviewDueAt;
    const entry = { id:uuid(), action:'participant_response', note, at:request.response.at, byPhone:req.user.phone, byRole:party, requestId:request.id, evidenceIds:validEvidenceIds };
    review.actions.push(entry);
    await saveCaseTx(tx);
    logAudit(req, 'clean_case_participant_response', { txId:tx.id, requestId:request.id, party, evidenceCount:validEvidenceIds.length });
    res.json({ ok:true, transaction:tx, request, caseReview:review });
  });

  console.log('[TutoPay] Clean Cases Stage 2 actions loaded');
})();

/* ===== Finance Workflow Phase 1: authorisation, assignment and validation ===== */
const FINANCE_ACTION_TYPES = new Set([
  'collection','payout','refund','partial_refund','reversal','payout_retry',
  'duplicate_payment','unmatched_payment','chargeback','fee_variance',
  'manual_adjustment','settlement_batch'
]);
const FINANCE_OPEN_STATUSES = new Set(['authorized','assigned','validated','on_hold','awaiting_admin_clarification','processing','failed','awaiting_reconciliation']);
const FINANCE_EXECUTION_MODE = (() => {
  const value = String(process.env.FINANCE_EXECUTION_MODE || 'disabled').toLowerCase().trim();
  return ['disabled','sandbox_simulation','mtn_sandbox'].includes(value) ? value : 'disabled';
})();
const FINANCE_RAIL_TYPES = new Set(['payout','payout_retry','refund','partial_refund','reversal']);
const FINANCE_REFUND_SANDBOX_ROUTE = String(process.env.FINANCE_REFUND_SANDBOX_ROUTE || 'disabled').toLowerCase().trim();

function financeExecutionProfile() {
  if (FINANCE_EXECUTION_MODE === 'disabled') {
    return {enabled:false,mode:'disabled',sandboxOnly:true,supportedTypes:[],reason:'Partner execution is disabled until FINANCE_EXECUTION_MODE is explicitly configured.'};
  }
  if (FINANCE_EXECUTION_MODE === 'sandbox_simulation') {
    return {enabled:true,mode:'sandbox_simulation',sandboxOnly:true,supportedTypes:Array.from(FINANCE_RAIL_TYPES),reason:'Controlled simulation; no external partner is called and no money moves.'};
  }
  const target = String(process.env.MOMO_TARGET_ENV || 'sandbox').toLowerCase().trim();
  const base = String(process.env.MOMO_BASE_URL || MOMO_BASE_URL || '').toLowerCase();
  const sandboxSafe = target === 'sandbox' && base.includes('sandbox');
  const supported = ['payout','payout_retry'];
  if (FINANCE_REFUND_SANDBOX_ROUTE === 'disbursement') supported.push('refund','partial_refund','reversal');
  return {
    enabled:sandboxSafe, mode:'mtn_sandbox', sandboxOnly:true, supportedTypes:supported,
    reason:sandboxSafe ? 'MTN sandbox partner execution is enabled.' : 'MTN sandbox mode requires MOMO_TARGET_ENV=sandbox and a sandbox MOMO_BASE_URL.'
  };
}

function financeRole(value) {
  return String(value || '').toLowerCase().trim();
}
function financeCanRead(req) {
  return ['admin','finance_agent','accounts_agent','accounts'].includes(financeRole(req.user && req.user.role));
}
function financeCanOperate(req) {
  return financeRole(req.user && req.user.role) === 'finance_agent';
}
function financeCaseIdForTx(tx) {
  return String(
    (tx && tx.caseReview && tx.caseReview.caseId) ||
    (tx && tx.dispute && (tx.dispute.caseId || tx.dispute.id)) ||
    (tx && tx.caseId) ||
    (tx && tx.id ? `CASE-${tx.id}` : '')
  );
}
function financeProviderForTx(tx, type) {
  if (type === 'payout' || type === 'payout_retry') {
    return String((tx.disbursement && tx.disbursement.provider) || (tx.partnerProcessing && tx.partnerProcessing.provider) || 'mtn_momo_disbursement');
  }
  return String(tx.paymentProvider || (tx.partnerProcessing && tx.partnerProcessing.provider) || PAYMENTS_MODE || 'unassigned');
}
function financeActionEvent(action, status, actor, note, meta={}) {
  action.history = Array.isArray(action.history) ? action.history : [];
  const event = {
    id:uuid(), status:String(status || action.status || 'updated'), at:nowIso(),
    byPhone:String((actor && actor.phone) || 'system'),
    byRole:String((actor && actor.role) || 'system'),
    note:String(note || ''), meta:meta && typeof meta === 'object' ? meta : {},
  };
  action.history.push(event);
  if (action.history.length > 300) action.history.splice(0, action.history.length - 300);
  action.updatedAt = event.at;
  return event;
}
function findFinancialActionById(id) {
  return financialActions.find(row => String(row.actionId) === String(id || '')) || null;
}
function findFinancialActionBySource(sourceKey) {
  return financialActions.find(row => sourceKey && String(row.sourceKey || '') === String(sourceKey)) || null;
}
function findOpenFinancialAction(txId, type) {
  return financialActions.find(row => String(row.txId) === String(txId) && String(row.type) === String(type) && FINANCE_OPEN_STATUSES.has(String(row.status))) || null;
}
function persistFinancialAction(action) {
  if (_pgPool) dbUpsertFinancialAction(action).catch(error => console.warn('[finance] action save failed:', error && error.message ? error.message : error));
  return action;
}
function ensureFinancialAction(tx, opts={}) {
  const type = String(opts.type || '').toLowerCase();
  if (!tx || !tx.id) throw new Error('A transaction is required for a financial action.');
  if (!FINANCE_ACTION_TYPES.has(type)) throw new Error(`Unsupported financial action type: ${type}`);
  const sourceKey = String(opts.sourceKey || `${type}:${tx.id}`);
  let action = findFinancialActionBySource(sourceKey) || findOpenFinancialAction(tx.id, type);
  if (action) return action;
  const createdAt = opts.createdAt || nowIso();
  action = {
    actionId:`FIN-${new Date().getUTCFullYear()}-${uuid().slice(0,8).toUpperCase()}`,
    txId:String(tx.id), caseId:String(opts.caseId || financeCaseIdForTx(tx)),
    type, status:String(opts.status || 'authorized'), priority:String(opts.priority || (type === 'refund' ? 'high' : 'normal')),
    amount:Number(opts.amount != null ? opts.amount : tx.amount || 0) || 0,
    currency:String(opts.currency || tx.currency || 'ZMW'),
    beneficiaryParty:String(opts.beneficiaryParty || (type.includes('refund') || type === 'reversal' ? 'buyer' : 'seller')),
    beneficiaryPhone:String(opts.beneficiaryPhone || (type.includes('refund') || type === 'reversal' ? tx.fromPhone : tx.toPhone) || ''),
    provider:String(opts.provider || financeProviderForTx(tx, type)),
    source:String(opts.source || 'transaction_policy'), sourceKey,
    authorization:opts.authorization || null,
    recommendation:opts.recommendation || null,
    assignedTo:null, assignedAt:null, validatedAt:null, validation:null,
    holds:[], notes:[], partnerReference:null, reconciliationStatus:'not_started',
    executionEnabled:false,
    createdAt, updatedAt:createdAt, history:[],
  };
  financialActions.push(action);
  financeActionEvent(action, action.status, opts.actor || {phone:'system',role:'system'}, opts.historyNote || 'Financial action created.');
  persistFinancialAction(action);
  tx.financialActionIds = Array.isArray(tx.financialActionIds) ? tx.financialActionIds : [];
  if (!tx.financialActionIds.includes(action.actionId)) tx.financialActionIds.push(action.actionId);
  return action;
}
function authorizeRefundFinancialAction(req, tx, opts={}) {
  const decidedAt = (tx.dispute && tx.dispute.adminDecision && tx.dispute.adminDecision.decidedAt) || nowIso();
  return ensureFinancialAction(tx, {
    type:'refund', status:'authorized', priority:'high',
    source:opts.source || 'admin_dispute_decision',
    sourceKey:opts.sourceKey || `refund:${tx.id}:${decidedAt}`,
    beneficiaryParty:'buyer', beneficiaryPhone:tx.fromPhone,
    authorization:{
      mode:'admin_decision', byPhone:String(req.user.phone), byRole:String(req.user.role),
      at:decidedAt, note:String(opts.note || ''), outcome:'refund'
    },
    recommendation:opts.recommendation || null,
    actor:req.user,
    historyNote:'Admin authorised refund. Awaiting Finance assignment and validation.'
  });
}
function financeTxSnapshot(tx) {
  if (!tx) return null;
  const snap = tx.itemSnapshot || {};
  const catalogItem = items.find(item => String(item && item.code || '') === String(tx.itemCode || snap.code || '')) || null;
  const imageCandidate = tx.itemImage || snap.imageUrl ||
    (Array.isArray(snap.imageUrls) && snap.imageUrls[0]) ||
    (Array.isArray(snap.images) && snap.images[0]) ||
    (catalogItem && (catalogItem.imageUrl ||
      (Array.isArray(catalogItem.imageUrls) && catalogItem.imageUrls[0]) ||
      (Array.isArray(catalogItem.images) && catalogItem.images[0]))) || null;
  return {
    id:tx.id, recordNo:tx.recordNo || null, itemCode:tx.itemCode || (tx.itemSnapshot && tx.itemSnapshot.code) || null,
    itemTitle:snap.title || (catalogItem && (catalogItem.title || catalogItem.name)) || null,
    itemImage:imageCandidate,
    buyerPhone:tx.fromPhone || null, sellerPhone:tx.toPhone || null,
    amount:Number(tx.amount || 0) || 0, currency:tx.currency || 'ZMW',
    status:tx.status || null, paymentStatus:tx.paymentStatus || null,
    paymentProvider:tx.paymentProvider || null, paymentReference:tx.paymentRef || null,
    payoutStatus:(tx.disbursement && tx.disbursement.status) || 'not_started',
    payoutReference:(tx.disbursement && tx.disbursement.referenceId) || null,
    disputeActive:!!tx.disputeActive, riskHold:!!tx.riskHold, complianceHold:!!tx.complianceHold,
    collectionReconciled:!!tx.collectionReconciled, payoutReconciled:!!tx.payoutReconciled,
    refundReconciled:!!tx.refundReconciled,
    refundReference:(tx.refundExecution && tx.refundExecution.referenceId) || null,
    createdAt:tx.createdAt || null, paidAt:tx.paidAt || null, completedAt:tx.completedAt || null,
  };
}
function financeActionView(action) {
  const tx = transactions.find(row => String(row.id) === String(action.txId));
  return Object.assign({}, action, { transaction:financeTxSnapshot(tx) });
}
function syncFinancialActionsFromTransactions() {
  for (const tx of transactions) {
    if (!tx || !tx.id) continue;
    const refundSignal = String(tx.status || '') === 'refund_authorized' ||
      String(tx.dispute && tx.dispute.status || '') === 'refund_authorized' ||
      ['authorized_pending_partner_execution','authorized_pending_finance_validation'].includes(String(tx.partnerProcessing && tx.partnerProcessing.refundStatus || ''));
    if (refundSignal) {
      if (String(tx.status) === 'refunded' && String(tx.partnerProcessing && tx.partnerProcessing.refundStatus || '').startsWith('authorized_pending_')) {
        tx.status = 'refund_authorized';
        tx.refundReconciled = false;
        if (_pgPool) dbUpsertTransaction(tx).catch(()=>{});
      }
      const decision = tx.dispute && tx.dispute.adminDecision;
      ensureFinancialAction(tx, {
        type:'refund', status:'authorized', priority:'high', source:'admin_dispute_decision',
        sourceKey:`refund:${tx.id}:${String((decision && decision.decidedAt) || 'legacy')}`,
        beneficiaryParty:'buyer', beneficiaryPhone:tx.fromPhone,
        authorization:decision ? {mode:'admin_decision',byPhone:decision.byPhone,byRole:'admin',at:decision.decidedAt,note:decision.note,outcome:'refund'} : null,
        historyNote:'Refund authorisation imported into Finance queue.'
      });
    }

    const payoutStatus = String(tx.disbursement && tx.disbursement.status || '').toLowerCase();
    let observedStatus = null;
    if (payoutStatus === 'successful') observedStatus = tx.payoutReconciled ? 'reconciled' : 'awaiting_reconciliation';
    else if (payoutStatus === 'pending') observedStatus = 'processing';
    else if (payoutStatus === 'failed') observedStatus = 'failed';
    else if (String(tx.status || '').toLowerCase() === 'completed' && String(tx.paymentStatus || '').toLowerCase() === 'paid' && !tx.disputeActive) observedStatus = 'authorized';
    if (observedStatus) {
      const action = ensureFinancialAction(tx, {
        type:'payout', status:observedStatus, source:'routine_release_policy', sourceKey:`payout:${tx.id}`,
        beneficiaryParty:'seller', beneficiaryPhone:tx.toPhone,
        authorization:{mode:'policy',byPhone:'system',byRole:'system',at:tx.completedAt || tx.updatedAt || nowIso(),note:'Routine payout eligibility derived from completed paid transaction.'},
        historyNote:'Routine seller payout entered Finance workflow.'
      });
      if (['processing','failed','awaiting_reconciliation','reconciled'].includes(observedStatus) && String(action.status) !== observedStatus) {
        action.status = observedStatus;
        action.partnerReference = (tx.disbursement && tx.disbursement.referenceId) || action.partnerReference;
        financeActionEvent(action, observedStatus, {phone:'system',role:'system'}, 'Status synchronized from partner payout record.');
        persistFinancialAction(action);
      }
    }
  }
}
function financeValidationChecks(action, tx) {
  const exceptional = !['payout','collection','settlement_batch'].includes(String(action.type));
  const duplicates = financialActions.filter(row => row.actionId !== action.actionId && row.txId === action.txId && row.type === action.type && FINANCE_OPEN_STATUSES.has(String(row.status)));
  const openActionHolds = (Array.isArray(action.holds) ? action.holds : []).filter(row => String(row.status || 'open') === 'open');
  return [
    {key:'service_adjustment',label:'Service adjusted settlement reviewed',ok:!tx||['collection','settlement_batch'].includes(String(action.type))||!(tx.serviceOverrun70?.settlementReviewRequired||globalThis.__tp65ClassicEngine?.bookings.find(b=>String(b.id)===String(tx.serviceBookingId))?.overrun70?.settlementReviewRequired),detail:'Adjusted services require a separate reconciled settlement; the routine payout route is disabled.'},
    {key:'authorization',label:'Valid authorisation' ,ok:!exceptional || !!(action.authorization && action.authorization.byPhone),detail:exceptional ? 'Admin authorisation is required for this exceptional action.' : 'Routine policy authorisation is permitted.'},
    {key:'amount',label:'Valid amount',ok:Number(action.amount) > 0 && (!tx || Number(action.amount) <= Number(tx.amount || action.amount)),detail:`${action.currency || 'ZMW'} ${Number(action.amount || 0).toFixed(2)}`},
    {key:'beneficiary',label:'Beneficiary available',ok:!!String(action.beneficiaryPhone || '').trim(),detail:String(action.beneficiaryPhone || 'Missing phone')},
    {key:'collection',label:'Original collection confirmed',ok:!tx || String(tx.paymentStatus || '').toLowerCase() === 'paid',detail:tx ? `paymentStatus=${tx.paymentStatus || 'unknown'}` : 'Transaction unavailable'},
    {key:'holds',label:'No active operational hold',ok:!tx || (!tx.riskHold && !tx.complianceHold),detail:tx && (tx.riskHold || tx.complianceHold) ? 'Risk or Compliance hold is active.' : 'No hold recorded.'},
    {key:'finance_holds',label:'No unresolved Finance hold',ok:openActionHolds.length === 0,detail:openActionHolds.length ? `${openActionHolds.length} Finance hold(s) must be resolved before execution.` : 'No Finance hold recorded.'},
    {key:'duplicate',label:'No duplicate instruction',ok:duplicates.length === 0,detail:duplicates.length ? `${duplicates.length} other open action(s) detected.` : 'No duplicate open action.'},
    {key:'provider',label:'Partner route identified',ok:!!String(action.provider || '').trim() && action.provider !== 'unassigned',detail:String(action.provider || 'Unassigned')},
  ];
}

function findFinancialActionByPartnerReference(reference) {
  const ref = String(reference || '').trim();
  if (!ref) return null;
  return financialActions.find(row => String(row.partnerReference || '') === ref ||
    String(row.partnerExecution && row.partnerExecution.referenceId || '') === ref) || null;
}
function financePartnerPayload(raw) {
  if (!raw || typeof raw !== 'object') return raw || null;
  const safe = {};
  ['status','reason','financialTransactionId','externalId','referenceId'].forEach(key => {
    if (raw[key] != null) safe[key] = raw[key];
  });
  return safe;
}
function applyFinancePartnerResult(action, tx, rawStatus, reference, raw, actor={phone:'system',role:'system'}) {
  if (!action || !tx) return null;
  const normalized = normalizeCallbackStatus(rawStatus, 'mtn');
  const previous = String(action.status || '');
  const next = normalized === 'SUCCESSFUL' ? 'awaiting_reconciliation' : (normalized === 'FAILED' ? 'failed' : 'processing');
  const at = nowIso();
  action.status = next;
  action.partnerReference = String(reference || action.partnerReference || '');
  action.partnerResult = {status:normalized,at,referenceId:action.partnerReference,raw:financePartnerPayload(raw)};
  action.reconciliationStatus = normalized === 'SUCCESSFUL' ? 'pending' : 'not_started';

  if (['payout','payout_retry'].includes(String(action.type))) {
    tx.disbursement = Object.assign({}, tx.disbursement || {}, {
      referenceId:action.partnerReference,
      status:normalized === 'SUCCESSFUL' ? 'successful' : (normalized === 'FAILED' ? 'failed' : 'pending'),
      financeActionId:action.actionId,
      updatedAt:Date.now(),
    });
    tx.payoutReconciled = false;
    markPartnerProcessing(tx, {
      payoutStatus:normalized, lastPayoutReference:action.partnerReference,
      lastPayoutCheckAt:at, settlementStatus:normalized === 'SUCCESSFUL' ? 'awaiting_reconciliation' : normalized.toLowerCase()
    });
  } else if (['refund','partial_refund','reversal'].includes(String(action.type))) {
    tx.refundExecution = Object.assign({}, tx.refundExecution || {}, {
      referenceId:action.partnerReference, financeActionId:action.actionId,
      status:normalized === 'SUCCESSFUL' ? 'successful' : (normalized === 'FAILED' ? 'failed' : 'pending'),
      updatedAt:at,
    });
    tx.refundReconciled = false;
    markPartnerProcessing(tx, {
      refundStatus:normalized === 'SUCCESSFUL' ? 'successful_pending_reconciliation' : normalized.toLowerCase(),
      lastRefundReference:action.partnerReference, lastRefundCheckAt:at
    });
    if (normalized === 'SUCCESSFUL') {
      tx.status = String(action.type) === 'partial_refund' ? 'partially_refunded' : 'refunded';
      if (tx.dispute) {
        tx.dispute.status = 'refund_executed_pending_reconciliation';
        tx.dispute.refundExecutedAt = at;
        tx.dispute.refundReference = action.partnerReference;
      }
      if (tx.caseReview) tx.caseReview.status = 'refund_executed_pending_reconciliation';
    }
  }

  if (previous !== next || String(action.partnerResult && action.partnerResult.status || '') !== normalized) {
    financeActionEvent(action, next, actor, normalized === 'SUCCESSFUL'
      ? 'Licensed-partner result confirmed. Awaiting Accounts reconciliation.'
      : (normalized === 'FAILED' ? 'Licensed-partner execution failed; Finance review is required.' : 'Licensed partner is processing the instruction.'),
      {partnerReference:action.partnerReference,partnerStatus:normalized});
    recordLedger(null, tx, 'finance_partner_result', {
      reference:action.partnerReference, provider:action.provider, amount:action.amount, currency:action.currency,
      actorPhone:String(actor.phone || 'system'), actorRole:String(actor.role || 'system'),
      notes:`Finance action ${action.actionId} partner status ${normalized}`,
      meta:{actionId:action.actionId,type:action.type,status:normalized}
    });
  }
  persistFinancialAction(action);
  if (dbEnabled()) dbUpsertTransaction(tx).catch(()=>{});
  return action;
}
async function executeFinancePartnerAction(action, tx) {
  if(tx&&(tx.serviceOverrun70?.settlementReviewRequired||globalThis.__tp65ClassicEngine?.bookings.find(b=>String(b.id)===String(tx.serviceBookingId))?.overrun70?.settlementReviewRequired))throw Object.assign(new Error('Adjusted service requires separate reconciled settlement. Ordinary financial execution is disabled.'),{statusCode:409});
  const profile = financeExecutionProfile();
  if (!profile.enabled) {
    const error = new Error(profile.reason); error.statusCode = 409; throw error;
  }
  if (!profile.supportedTypes.includes(String(action.type))) {
    const error = new Error(`The ${action.type} adapter is not enabled in ${profile.mode} mode.`); error.statusCode = 409; throw error;
  }
  if (profile.mode === 'sandbox_simulation') {
    return {referenceId:String(action.executionAttempt && action.executionAttempt.referenceId || `SIM-${uuid()}`),adapter:'sandbox_simulation',raw:{status:'PENDING'}};
  }
  const result = await momoDisburseTransfer({
    amount:action.amount, currency:action.currency,
    payeeMsisdn:action.beneficiaryPhone,
    externalId:String(action.actionId),
    payerMessage:`TutoPay ${String(action.type).replace(/_/g,' ')} ${action.actionId}`,
    payeeNote:`TutoPay ${String(action.type).replace(/_/g,' ')} for ${tx.id}`,
    referenceId:action.executionAttempt && action.executionAttempt.referenceId,
  });
  return {referenceId:result.referenceId,adapter:'mtn_sandbox_disbursement',raw:result.response || null};
}
async function checkFinancePartnerAction(action) {
  const profile = financeExecutionProfile();
  if (!profile.enabled) {
    const error = new Error(profile.reason); error.statusCode = 409; throw error;
  }
  if (profile.mode === 'sandbox_simulation') {
    const status = String(process.env.FINANCE_SIMULATION_RESULT || 'SUCCESSFUL').toUpperCase();
    return {status:['SUCCESSFUL','FAILED','PENDING'].includes(status) ? status : 'SUCCESSFUL',raw:{status,simulation:true}};
  }
  const raw = await momoGetTransferStatus(action.partnerReference);
  return {status:String(raw && raw.status || 'PENDING').toUpperCase(),raw};
}

(function TP_FINANCE_WORKFLOW_PHASE1_API(){
  function requireFinanceRead(req,res,next){ if (!financeCanRead(req)) return res.status(403).json({error:'Finance, Accounts or Admin access required.'}); next(); }
  function requireFinanceOperator(req,res,next){ if (!financeCanOperate(req)) return res.status(403).json({error:'Finance Agent access required.'}); next(); }
  function assignedToCurrent(action, req){ return String(action.assignedTo || '') === String(req.user.phone || ''); }
  function summary(rows, me){
    const count = status => rows.filter(row => status.includes(String(row.status))).length;
    return {
      total:rows.length, authorized:count(['authorized']), validated:count(['validated']),
      processing:count(['processing']), failed:count(['failed','on_hold']),
      awaitingAdminClarification:count(['awaiting_admin_clarification']),
      awaitingReconciliation:count(['awaiting_reconciliation']), completed:count(['reconciled','completed']),
      unassigned:rows.filter(row => !row.assignedTo && FINANCE_OPEN_STATUSES.has(String(row.status))).length,
      mine:rows.filter(row => String(row.assignedTo || '') === String(me || '') && FINANCE_OPEN_STATUSES.has(String(row.status))).length,
      value:rows.reduce((sum,row)=>sum + Number(row.amount || 0),0),
    };
  }

  app.get('/api/finance/actions', requireAuth, requireFinanceRead, (req,res)=>{
    syncFinancialActionsFromTransactions();
    let rows = financialActions.slice();
    const q = String(req.query.q || '').trim().toLowerCase();
    const type = String(req.query.type || '').trim().toLowerCase();
    const status = String(req.query.status || '').trim().toLowerCase();
    if (type) rows = rows.filter(row => String(row.type) === type);
    if (status) rows = rows.filter(row => String(row.status) === status);
    if (q) rows = rows.filter(row => [row.actionId,row.txId,row.caseId,row.type,row.status,row.beneficiaryPhone,row.provider].some(value => String(value || '').toLowerCase().includes(q)));
    rows.sort((a,b)=>Date.parse(b.updatedAt || b.createdAt || 0) - Date.parse(a.updatedAt || a.createdAt || 0));
    const executionProfile = financeExecutionProfile();
    res.json({ok:true, phase:'partner_execution_and_reconciliation', executionEnabled:executionProfile.enabled, executionProfile, summary:summary(rows, req.user.phone), actions:rows.slice(0,1000).map(financeActionView)});
  });

  app.get('/api/finance/actions/:actionId', requireAuth, requireFinanceRead, (req,res)=>{
    syncFinancialActionsFromTransactions();
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    const executionProfile = financeExecutionProfile();
    res.json({ok:true, executionEnabled:executionProfile.enabled, executionProfile, action:financeActionView(action)});
  });

  app.post('/api/finance/actions/:actionId/assign', requireAuth, requireFinanceOperator, async (req,res)=>{
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    if (!FINANCE_OPEN_STATUSES.has(String(action.status))) return res.status(409).json({error:'This action is no longer assignable.'});
    if (action.assignedTo && String(action.assignedTo) !== String(req.user.phone)) return res.status(409).json({error:`Already assigned to ${action.assignedTo}.`});
    action.assignedTo = String(req.user.phone); action.assignedAt = action.assignedAt || nowIso();
    if (action.status === 'authorized') action.status = 'assigned';
    financeActionEvent(action, action.status, req.user, 'Finance action assigned.');
    await dbUpsertFinancialAction(action).catch(()=>{});
    logAudit(req,'finance_action_assigned',{actionId:action.actionId,txId:action.txId});
    res.json({ok:true,action:financeActionView(action)});
  });

  app.post('/api/finance/actions/:actionId/release-assignment', requireAuth, requireFinanceOperator, async (req,res)=>{
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    if (!assignedToCurrent(action,req)) return res.status(403).json({error:'Only the assigned Finance Agent can release this action.'});
    action.assignedTo = null; action.assignedAt = null;
    if (['assigned','validated','on_hold'].includes(String(action.status))) action.status = 'authorized';
    financeActionEvent(action, action.status, req.user, String((req.body||{}).note || 'Assignment released.'));
    await dbUpsertFinancialAction(action).catch(()=>{});
    logAudit(req,'finance_action_assignment_released',{actionId:action.actionId,txId:action.txId});
    res.json({ok:true,action:financeActionView(action)});
  });

  app.post('/api/finance/actions/:actionId/hold', requireAuth, requireFinanceOperator, async (req,res)=>{
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    if (!assignedToCurrent(action,req)) return res.status(403).json({error:'Only the assigned Finance Agent can place this instruction on hold.'});
    if (action.partnerReference || ['processing','awaiting_reconciliation','reconciled','completed'].includes(String(action.status))) {
      return res.status(409).json({error:'This instruction has already entered partner processing and cannot be placed on a pre-execution hold.'});
    }
    const body = req.body || {};
    const category = String(body.category || 'other').toLowerCase();
    const note = String(body.note || '').trim();
    const allowedCategories = ['authorization_ambiguous','amount_mismatch','beneficiary_mismatch','duplicate_risk','partner_route','compliance','other'];
    if (!allowedCategories.includes(category)) return res.status(400).json({error:'Select a valid hold category.'});
    if (note.length < 8) return res.status(400).json({error:'Explain the hold reason in at least 8 characters.'});
    action.holds = Array.isArray(action.holds) ? action.holds : [];
    const hold = {id:uuid(),reason:'finance_manual_hold',category,note,at:nowIso(),byPhone:req.user.phone,byRole:req.user.role,status:'open',resumableByFinance:true};
    action.holds.push(hold);
    action.status = 'on_hold';
    action.validatedAt = null;
    financeActionEvent(action,'on_hold',req.user,`Finance hold: ${note}`,{holdId:hold.id,category});
    const tx = transactions.find(row => String(row.id) === String(action.txId));
    if (tx && tx.caseReview) {
      tx.caseReview.status = 'finance_on_hold';
      tx.caseReview.actions = Array.isArray(tx.caseReview.actions) ? tx.caseReview.actions : [];
      tx.caseReview.actions.push({id:uuid(),action:'finance_hold',note,at:hold.at,byPhone:req.user.phone,byRole:req.user.role,financeActionId:action.actionId,category});
      tx.caseReview.updatedAt = hold.at;
    }
    await dbUpsertFinancialAction(action).catch(()=>{});
    if (tx && dbEnabled()) await dbUpsertTransaction(tx).catch(()=>{});
    logAudit(req,'finance_action_held',{actionId:action.actionId,txId:action.txId,category,note});
    res.json({ok:true,hold,action:financeActionView(action)});
  });

  app.post('/api/finance/actions/:actionId/request-admin-clarification', requireAuth, requireFinanceOperator, async (req,res)=>{
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    if (!assignedToCurrent(action,req)) return res.status(403).json({error:'Only the assigned Finance Agent can request clarification.'});
    if (action.partnerReference || ['processing','awaiting_reconciliation','reconciled','completed'].includes(String(action.status))) {
      return res.status(409).json({error:'Clarification must be requested before partner execution starts.'});
    }
    if (action.clarificationRequest && String(action.clarificationRequest.status) === 'open') {
      return res.status(409).json({error:'An Admin clarification request is already open.'});
    }
    const body = req.body || {};
    const category = String(body.category || 'authorization_ambiguous').toLowerCase();
    const question = String(body.question || body.note || '').trim();
    const allowedCategories = ['authorization_ambiguous','amount_mismatch','beneficiary_mismatch','case_outcome','partner_route','other'];
    if (!allowedCategories.includes(category)) return res.status(400).json({error:'Select a valid clarification category.'});
    if (question.length < 8) return res.status(400).json({error:'Ask a clear question of at least 8 characters.'});
    const request = {id:uuid(),status:'open',category,question,requestedAt:nowIso(),requestedByPhone:req.user.phone,requestedByRole:req.user.role,response:null};
    action.clarificationHistory = Array.isArray(action.clarificationHistory) ? action.clarificationHistory : [];
    action.clarificationHistory.push(request);
    action.clarificationRequest = request;
    action.status = 'awaiting_admin_clarification';
    action.validatedAt = null;
    financeActionEvent(action,'awaiting_admin_clarification',req.user,question,{clarificationId:request.id,category});
    const tx = transactions.find(row => String(row.id) === String(action.txId));
    if (tx && tx.caseReview) {
      tx.caseReview.status = 'awaiting_admin_finance_clarification';
      tx.caseReview.actions = Array.isArray(tx.caseReview.actions) ? tx.caseReview.actions : [];
      tx.caseReview.actions.push({id:uuid(),action:'finance_clarification_requested',note:question,at:request.requestedAt,byPhone:req.user.phone,byRole:req.user.role,financeActionId:action.actionId,category});
      tx.caseReview.updatedAt = request.requestedAt;
    }
    await dbUpsertFinancialAction(action).catch(()=>{});
    if (tx && dbEnabled()) await dbUpsertTransaction(tx).catch(()=>{});
    logAudit(req,'finance_admin_clarification_requested',{actionId:action.actionId,txId:action.txId,clarificationId:request.id,category,question});
    res.json({ok:true,request,action:financeActionView(action)});
  });

  app.post('/api/finance/actions/:actionId/admin-clarification', requireAuth, async (req,res)=>{
    if (financeRole(req.user && req.user.role) !== 'admin') return res.status(403).json({error:'Admin access required.'});
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    const request = action.clarificationRequest;
    if (!request || String(request.status) !== 'open') return res.status(409).json({error:'No open Finance clarification request exists for this instruction.'});
    const body = req.body || {};
    const direction = String(body.direction || '').toLowerCase();
    const note = String(body.note || '').trim();
    if (!['confirm_proceed','keep_on_hold'].includes(direction)) return res.status(400).json({error:'Choose confirm_proceed or keep_on_hold.'});
    if (note.length < 8) return res.status(400).json({error:'Add a clear Admin response of at least 8 characters.'});
    const respondedAt = nowIso();
    request.status = 'answered';
    request.response = {direction,note,at:respondedAt,byPhone:req.user.phone,byRole:req.user.role};
    action.clarificationRequest = request;
    action.validatedAt = null;
    action.holds = Array.isArray(action.holds) ? action.holds : [];
    if (direction === 'confirm_proceed') {
      action.holds.forEach(hold => {
        if (String(hold.status || 'open') === 'open' && (hold.category === request.category || hold.resumableByFinance === false)) {
          hold.status = 'resolved'; hold.resolvedAt = respondedAt; hold.resolvedByPhone = req.user.phone; hold.resolutionNote = note;
        }
      });
      action.status = action.assignedTo ? 'assigned' : 'authorized';
    } else {
      action.status = 'on_hold';
      action.holds.push({id:uuid(),reason:'admin_direction',category:request.category,note,at:respondedAt,byPhone:req.user.phone,byRole:req.user.role,status:'open',resumableByFinance:false});
    }
    financeActionEvent(action,action.status,req.user,note,{clarificationId:request.id,direction});
    const tx = transactions.find(row => String(row.id) === String(action.txId));
    if (tx && tx.caseReview) {
      tx.caseReview.status = direction === 'confirm_proceed' ? 'awaiting_finance_execution' : 'finance_on_hold';
      tx.caseReview.actions = Array.isArray(tx.caseReview.actions) ? tx.caseReview.actions : [];
      tx.caseReview.actions.push({id:uuid(),action:'admin_finance_clarification_response',note,at:respondedAt,byPhone:req.user.phone,byRole:req.user.role,financeActionId:action.actionId,direction});
      tx.caseReview.updatedAt = respondedAt;
    }
    await dbUpsertFinancialAction(action).catch(()=>{});
    if (tx && dbEnabled()) await dbUpsertTransaction(tx).catch(()=>{});
    logAudit(req,'finance_admin_clarification_answered',{actionId:action.actionId,txId:action.txId,clarificationId:request.id,direction,note});
    res.json({ok:true,request,action:financeActionView(action)});
  });

  app.post('/api/finance/actions/:actionId/validate', requireAuth, requireFinanceOperator, async (req,res)=>{
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    if (!assignedToCurrent(action,req)) return res.status(403).json({error:'Assign this action to yourself before validation.'});
    if (String(action.status) === 'awaiting_admin_clarification') return res.status(409).json({error:'Wait for Admin to answer the open clarification request.'});
    const body = req.body || {};
    if (String(action.status) === 'on_hold') {
      if (body.resume !== true) return res.status(409).json({error:'Confirm that you are resuming this held instruction before revalidation.'});
      const resumeNote = String(body.note || '').trim();
      if (resumeNote.length < 8) return res.status(400).json({error:'Add a clear resume note of at least 8 characters.'});
      const blockingAdminHolds = (Array.isArray(action.holds) ? action.holds : []).filter(row => String(row.status || 'open') === 'open' && row.resumableByFinance === false);
      if (blockingAdminHolds.length) return res.status(409).json({error:'Admin kept this instruction on hold. Request a new Admin clarification before resuming.'});
      (Array.isArray(action.holds) ? action.holds : []).forEach(hold => {
        if (String(hold.status || 'open') === 'open' && hold.resumableByFinance !== false) {
          hold.status = 'resolved'; hold.resolvedAt = nowIso(); hold.resolvedByPhone = req.user.phone; hold.resolutionNote = resumeNote;
        }
      });
    }
    const tx = transactions.find(row => String(row.id) === String(action.txId));
    const checks = financeValidationChecks(action,tx);
    const blockers = checks.filter(check => !check.ok);
    action.validation = {checks, blockers:blockers.map(row=>row.key), byPhone:req.user.phone, at:nowIso(), note:String(body.note || '')};
    action.validatedAt = blockers.length ? null : action.validation.at;
    action.status = blockers.length ? 'on_hold' : 'validated';
    if (blockers.length) {
      action.holds = Array.isArray(action.holds) ? action.holds : [];
      action.holds.push({id:uuid(),reason:'validation_blocked',category:'validation',details:blockers.map(row=>row.detail),at:action.validation.at,byPhone:req.user.phone,status:'open',resumableByFinance:true});
    }
    financeActionEvent(action, action.status, req.user, blockers.length ? `Validation blocked: ${blockers.map(row=>row.label).join(', ')}` : 'Instruction validated and ready for the execution phase.');
    await dbUpsertFinancialAction(action).catch(()=>{});
    logAudit(req,'finance_action_validated',{actionId:action.actionId,txId:action.txId,passed:!blockers.length,blockers:blockers.map(row=>row.key)});
    res.status(blockers.length ? 409 : 200).json({ok:!blockers.length,action:financeActionView(action),checks,blockers});
  });

  app.post('/api/finance/actions/:actionId/execute', requireAuth, requireFinanceOperator, payoutLimiter, async (req,res)=>{
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    if (!assignedToCurrent(action,req)) return res.status(403).json({error:'Only the assigned Finance Agent can execute this action.'});
    if (String(action.status) !== 'validated') return res.status(409).json({error:'Run and pass validation immediately before execution.'});
    if (action.partnerReference || (action.executionAttempt && ['submitting','accepted'].includes(String(action.executionAttempt.status)))) {
      return res.status(409).json({error:'This action already has a partner execution attempt. Check its status instead of resubmitting.'});
    }
    const body = req.body || {};
    const note = String(body.note || '').trim();
    const confirmation = String(body.confirmation || '').trim();
    if (note.length < 8) return res.status(400).json({error:'Add a clear execution note of at least 8 characters.'});
    if (confirmation !== String(action.actionId)) return res.status(400).json({error:'Execution confirmation did not match the Finance action number.'});
    const tx = transactions.find(row => String(row.id) === String(action.txId));
    if (!tx) return res.status(404).json({error:'Linked transaction not found.'});
    const checks = financeValidationChecks(action,tx);
    const blockers = checks.filter(check => !check.ok);
    if (blockers.length) return res.status(409).json({error:'Execution stopped because validation is no longer current.',blockers:blockers.map(row=>row.label),checks});

    const profile = financeExecutionProfile();
    if (!profile.enabled) return res.status(409).json({error:profile.reason,executionProfile:profile});
    if (!profile.supportedTypes.includes(String(action.type))) return res.status(409).json({error:`The ${action.type} adapter is not enabled in ${profile.mode} mode.`,executionProfile:profile});
    const attemptReference = profile.mode === 'sandbox_simulation' ? `SIM-${uuid()}` : uuid();
    action.executionAttempt = {id:uuid(),referenceId:attemptReference,mode:profile.mode,status:'submitting',at:nowIso(),byPhone:req.user.phone,note};
    action.status = 'processing';
    financeActionEvent(action,'processing',req.user,'Execution submitted to the configured licensed-partner adapter.',{mode:profile.mode,attemptReference});
    await dbUpsertFinancialAction(action).catch(()=>{});

    try {
      const result = await executeFinancePartnerAction(action,tx);
      action.partnerReference = result.referenceId;
      action.partnerExecution = {referenceId:result.referenceId,adapter:result.adapter,status:'accepted',submittedAt:nowIso(),submittedByPhone:req.user.phone,note};
      action.executionAttempt.status = 'accepted';
      if (['payout','payout_retry'].includes(String(action.type))) {
        tx.disbursement = Object.assign({},tx.disbursement||{},{referenceId:result.referenceId,status:'pending',financeActionId:action.actionId,startedAt:Date.now(),processedBy:'licensed_partner'});
        tx.payoutReconciled = false;
        markPartnerProcessing(tx,{payoutStatus:'pending',provider:action.provider,payoutInitiatedAt:nowIso(),lastPayoutReference:result.referenceId});
      } else {
        tx.refundExecution = {referenceId:result.referenceId,status:'pending',financeActionId:action.actionId,startedAt:nowIso(),processedBy:'licensed_partner'};
        tx.refundReconciled = false;
        markPartnerProcessing(tx,{refundStatus:'pending',provider:action.provider,lastRefundReference:result.referenceId});
      }
      recordLedger(req,tx,'finance_partner_execution_submitted',{reference:result.referenceId,provider:action.provider,amount:action.amount,currency:action.currency,notes:note,meta:{actionId:action.actionId,type:action.type,mode:profile.mode}});
      await dbUpsertFinancialAction(action).catch(()=>{});
      if (dbEnabled()) await dbUpsertTransaction(tx).catch(()=>{});
      logAudit(req,'finance_partner_execution_submitted',{actionId:action.actionId,txId:tx.id,type:action.type,referenceId:result.referenceId,mode:profile.mode});
      return res.json({ok:true,action:financeActionView(action),executionProfile:profile});
    } catch (error) {
      action.status = 'failed';
      action.executionAttempt.status = 'failed';
      action.executionAttempt.error = String(error && error.message || error);
      financeActionEvent(action,'failed',req.user,'Partner submission failed. Review the error before creating any retry.',{error:action.executionAttempt.error});
      await dbUpsertFinancialAction(action).catch(()=>{});
      logAudit(req,'finance_partner_execution_failed',{actionId:action.actionId,txId:action.txId,error:action.executionAttempt.error});
      return res.status(Number(error && error.statusCode) || 502).json({error:action.executionAttempt.error,action:financeActionView(action)});
    }
  });

  app.post('/api/finance/actions/:actionId/check-status', requireAuth, requireFinanceOperator, async (req,res)=>{
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    if (!assignedToCurrent(action,req)) return res.status(403).json({error:'Only the assigned Finance Agent can check this action.'});
    if (!action.partnerReference) return res.status(409).json({error:'No partner reference is attached to this action.'});
    if (!['processing','failed'].includes(String(action.status))) return res.status(409).json({error:'Partner status checking is only available for processing or failed actions.'});
    const tx = transactions.find(row => String(row.id) === String(action.txId));
    if (!tx) return res.status(404).json({error:'Linked transaction not found.'});
    try {
      const result = await checkFinancePartnerAction(action);
      applyFinancePartnerResult(action,tx,result.status,action.partnerReference,result.raw,req.user);
      await dbUpsertFinancialAction(action).catch(()=>{});
      if (dbEnabled()) await dbUpsertTransaction(tx).catch(()=>{});
      logAudit(req,'finance_partner_status_checked',{actionId:action.actionId,txId:tx.id,referenceId:action.partnerReference,status:action.partnerResult && action.partnerResult.status});
      return res.json({ok:true,action:financeActionView(action)});
    } catch (error) {
      logAudit(req,'finance_partner_status_check_failed',{actionId:action.actionId,txId:action.txId,error:String(error && error.message || error)});
      return res.status(Number(error && error.statusCode) || 502).json({error:String(error && error.message || error)});
    }
  });

  app.post('/api/finance/actions/:actionId/note', requireAuth, requireFinanceOperator, async (req,res)=>{
    const action = findFinancialActionById(req.params.actionId);
    if (!action) return res.status(404).json({error:'Financial action not found.'});
    if (action.assignedTo && !assignedToCurrent(action,req)) return res.status(403).json({error:'This action is assigned to another Finance Agent.'});
    const note = String((req.body||{}).note || '').trim();
    if (!note) return res.status(400).json({error:'Add an internal Finance note.'});
    action.notes = Array.isArray(action.notes) ? action.notes : [];
    action.notes.push({id:uuid(),note,at:nowIso(),byPhone:req.user.phone,byRole:req.user.role});
    financeActionEvent(action, action.status, req.user, note, {kind:'internal_note'});
    await dbUpsertFinancialAction(action).catch(()=>{});
    logAudit(req,'finance_action_note_added',{actionId:action.actionId,txId:action.txId});
    res.json({ok:true,action:financeActionView(action)});
  });

  console.log(`[TutoPay] Finance Workflow Phase 2 API loaded (${FINANCE_EXECUTION_MODE})`);
})();

/* ===== Internal staff communications (isolated module) ===== */
(() => {
  const roleLabel = role => ({
    admin:'Admin',
    risk_agent:'Risk Agent',
    fraud_agent:'Fraud Agent',
    finance_agent:'Finance Agent',
    accounts_agent:'Accounts Agent',
    accounts:'Accounts Agent',
    compliance_agent:'Compliance Agent',
    compliance_officer:'Compliance Officer',
  })[String(role || '').toLowerCase()] || String(role || 'Staff').replace(/_/g, ' ');

  const requireInternalStaff = (req,res,next) => {
    if (!req.user || !isInternalStaffRole(req.user.role)) return res.status(403).json({ error:'Internal staff access required.' });
    next();
  };

  function staffDirectoryRows() {
    return users
      .filter(user => user && !user.disabled && isInternalStaffRole(user.role))
      .map(user => ({
        phone:String(user.phone || ''),
        name:String(user.name || user.fullName || user.profile?.displayName || user.phone || ''),
        role:String(user.role || ''),
        roleLabel:roleLabel(user.role),
      }))
      .filter(row => row.phone)
      .sort((a,b) => `${a.roleLabel} ${a.name}`.localeCompare(`${b.roleLabel} ${b.name}`));
  }

  function resolveStaffCaseLink(rawValue) {
    const raw = String(rawValue || '').trim();
    if (!raw) return null;
    const store = globalThis.__tpIssueCaseStore;
    let state = null;
    if (store && typeof store.get === 'function') {
      state = store.get(raw) || store.get(raw.toUpperCase()) || null;
      if (!state && typeof store.values === 'function') {
        state = Array.from(store.values()).find(row => String(row?.caseId || '').toLowerCase() === raw.toLowerCase()) || null;
      }
    }
    const rawTxId = raw.toUpperCase().startsWith('CASE-') ? raw.slice(5) : raw;
    let tx = transactions.find(row => String(row?.id || '').toLowerCase() === rawTxId.toLowerCase()) || null;
    if (!state && tx && tx.dispute) {
      state = { caseId:`CASE-${tx.id}`, txId:tx.id, status:tx.disputeActive ? 'open' : (tx.dispute?.status || tx.status || 'recorded') };
    }
    if (state && !tx) tx = transactions.find(row => String(row?.id || '') === String(state.txId || '')) || null;
    if (!state) return null;
    return {
      caseId:String(state.caseId || `CASE-${state.txId || rawTxId}`),
      txId:String(state.txId || tx?.id || rawTxId),
      status:String(state.status || tx?.caseReview?.status || tx?.dispute?.status || tx?.status || 'recorded'),
      title:String(tx?.itemSnapshot?.title || tx?.itemTitle || tx?.itemCode || 'Transaction case'),
    };
  }

  function messageVisibleTo(message, reqUser) {
    const phone = String(reqUser?.phone || '');
    if (!phone || !message) return false;
    if (String(message.senderPhone || '') === phone) return true;
    if (String(message.recipientType || '') === 'all_staff') return true;
    return String(message.toPhone || '') === phone;
  }

  function messageView(message, reqUser) {
    const readBy = Array.isArray(message.readBy) ? message.readBy : [];
    const phone = String(reqUser?.phone || '');
    return {
      id:message.id,
      kind:message.kind || 'message',
      senderPhone:message.senderPhone,
      senderName:message.senderName || message.senderPhone,
      senderRole:message.senderRole,
      senderRoleLabel:roleLabel(message.senderRole),
      recipientType:message.recipientType,
      toPhone:message.toPhone || null,
      toName:message.toName || null,
      subject:message.subject,
      body:message.body,
      caseLink:message.caseLink || null,
      replyToId:message.replyToId || null,
      createdAt:message.createdAt,
      isRead:String(message.senderPhone || '') === phone || readBy.includes(phone),
      readCount:readBy.length,
    };
  }

  app.get('/api/staff/communications', requireAuth, requireInternalStaff, (req,res) => {
    const relevant = staffMessages
      .filter(message => messageVisibleTo(message, req.user))
      .slice()
      .sort((a,b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))
      .slice(0, 500);
    const views = relevant.map(message => messageView(message, req.user));
    const unreadCount = views.filter(message => String(message.senderPhone || '') !== String(req.user.phone || '') && !message.isRead).length;
    res.json({
      ok:true,
      messages:views,
      unreadCount,
      directory:staffDirectoryRows(),
      permissions:{
        canSendAll:true,
        canPublishAnnouncement:String(req.user.role || '').toLowerCase() === 'admin',
      },
    });
  });

  app.post('/api/staff/communications', requireAuth, requireInternalStaff, async (req,res) => {
    const body = req.body || {};
    const kind = String(body.kind || 'message').trim().toLowerCase();
    if (!['message','announcement'].includes(kind)) return res.status(400).json({ error:'Choose message or announcement.' });
    const admin = String(req.user.role || '').toLowerCase() === 'admin';
    if (kind === 'announcement' && !admin) return res.status(403).json({ error:'Only Admin can publish a staff announcement.' });
    const recipientType = kind === 'announcement' ? 'all_staff' : String(body.recipientType || 'staff').trim().toLowerCase();
    if (!['staff','all_staff'].includes(recipientType)) return res.status(400).json({ error:'Choose an individual staff member or all staff.' });
    let target = null;
    if (recipientType === 'staff') {
      const toPhone = String(body.toPhone || '').trim();
      target = users.find(user => String(user?.phone || '') === toPhone && !user.disabled && isInternalStaffRole(user.role)) || null;
      if (!target) return res.status(404).json({ error:'The selected staff recipient is unavailable.' });
      if (String(target.phone || '') === String(req.user.phone || '')) return res.status(400).json({ error:'Choose another staff recipient.' });
    }
    const subject = String(body.subject || '').trim().slice(0, 140);
    const text = String(body.body || '').trim().slice(0, 3000);
    if (subject.length < 3) return res.status(400).json({ error:'Add a subject of at least 3 characters.' });
    if (text.length < 3) return res.status(400).json({ error:'Write a message of at least 3 characters.' });
    const caseValue = String(body.caseId || '').trim();
    const caseLink = caseValue ? resolveStaffCaseLink(caseValue) : null;
    if (caseValue && !caseLink) return res.status(404).json({ error:'That case number could not be found. Check it before sending.' });
    const sender = users.find(user => String(user?.phone || '') === String(req.user.phone || '')) || req.user;
    const message = {
      id:uuid(),
      kind,
      senderPhone:String(req.user.phone || ''),
      senderName:String(sender?.name || sender?.fullName || sender?.profile?.displayName || req.user.phone || ''),
      senderRole:String(req.user.role || ''),
      recipientType,
      toPhone:target ? String(target.phone || '') : null,
      toName:target ? String(target.name || target.fullName || target.profile?.displayName || target.phone || '') : null,
      subject,
      body:text,
      caseLink,
      replyToId:body.replyToId ? String(body.replyToId) : null,
      createdAt:nowIso(),
      readBy:[],
    };
    staffMessages.push(message);
    if (staffMessages.length > 5000) staffMessages.splice(0, staffMessages.length - 5000);
    try { await dbUpsertStaffMessage(message); } catch (error) { console.warn('[staff-mail] save failed:', error && error.message ? error.message : error); }
    logAudit(req, kind === 'announcement' ? 'staff_announcement_published' : 'staff_message_sent', {
      messageId:message.id,
      recipientType,
      toPhone:message.toPhone,
      caseId:caseLink?.caseId || null,
    });
    res.json({ ok:true, message:messageView(message, req.user) });
  });

  app.post('/api/staff/communications/:id/read', requireAuth, requireInternalStaff, async (req,res) => {
    const message = staffMessages.find(row => String(row?.id || '') === String(req.params.id || ''));
    if (!message || !messageVisibleTo(message, req.user)) return res.status(404).json({ error:'Message not found.' });
    const phone = String(req.user.phone || '');
    message.readBy = Array.isArray(message.readBy) ? message.readBy : [];
    if (String(message.senderPhone || '') !== phone && !message.readBy.includes(phone)) message.readBy.push(phone);
    try { await dbUpsertStaffMessage(message); } catch (error) { console.warn('[staff-mail] read state save failed:', error && error.message ? error.message : error); }
    res.json({ ok:true, message:messageView(message, req.user) });
  });

  console.log('[TutoPay] Internal staff communications API loaded');
})();

/* ===== Unified staff tasks and alerts (isolated derived-work module) ===== */
(() => {
  const STAFF_ROLES = new Set([
    'admin',
    'risk_agent',
    'fraud_agent',
    'finance_agent',
    'accounts_agent',
    'accounts',
    'compliance_agent',
    'compliance_officer',
  ]);
  const FINANCE_TASK_STATUSES = new Set([
    'authorized',
    'assigned',
    'validated',
    'processing',
    'on_hold',
    'failed',
    'awaiting_admin_clarification',
  ]);
  const TERMINAL_CASE_STATUSES = new Set(['resolved', 'closed', 'cancelled', 'canceled', 'rejected']);
  const RISK_WAITING_STATUSES = new Set([
    'awaiting_buyer',
    'awaiting_seller',
    'awaiting_both',
    'awaiting_customer',
    'waiting_user',
    'awaiting_admin_approval',
    'awaiting_finance_execution',
    'refund_executed_pending_reconciliation',
  ]);
  const PRIORITY_WEIGHT = { critical:0, high:1, medium:2, normal:3, low:4 };

  const requireStaff = (req, res, next) => {
    const role = String(req.user && req.user.role || '').toLowerCase();
    if (!req.user || !STAFF_ROLES.has(role)) return res.status(403).json({ error:'Internal staff access required.' });
    next();
  };
  const clean = value => String(value == null ? '' : value).trim();
  const lower = value => clean(value).toLowerCase();
  const iso = value => {
    const parsed = Date.parse(value || '');
    return parsed ? new Date(parsed).toISOString() : null;
  };
  const plusHours = (value, hours) => {
    const base = Date.parse(value || '') || Date.now();
    return new Date(base + Number(hours || 0) * 3600000).toISOString();
  };
  const taskVersion = task => clean(task.updatedAt || task.createdAt || task.id);
  const stateIdFor = (phone, taskId) => `${clean(phone)}|${clean(taskId)}`;
  const findState = (phone, taskId) => staffTaskStates.find(row =>
    clean(row && row.staffPhone) === clean(phone) &&
    clean(row && row.taskId) === clean(taskId)
  ) || null;

  function saveState(phone, task, mode) {
    const taskId = clean(task.id);
    const version = taskVersion(task);
    const stateId = stateIdFor(phone, taskId);
    let state = findState(phone, taskId);
    if (!state) {
      state = {
        stateId,
        staffPhone:clean(phone),
        taskId,
        readAt:null,
        readVersion:null,
        acknowledgedAt:null,
        acknowledgedVersion:null,
        updatedAt:nowIso(),
      };
      staffTaskStates.push(state);
    }
    const at = nowIso();
    state.readAt = at;
    state.readVersion = version;
    if (mode === 'acknowledge') {
      state.acknowledgedAt = at;
      state.acknowledgedVersion = version;
    }
    state.updatedAt = at;
    if (staffTaskStates.length > 10000) staffTaskStates.splice(0, staffTaskStates.length - 10000);
    return state;
  }

  function transactionFor(id) {
    return transactions.find(row => clean(row && row.id) === clean(id)) || null;
  }

  function txTitle(tx) {
    return clean(
      tx && tx.itemSnapshot && tx.itemSnapshot.title ||
      tx && tx.itemTitle ||
      tx && tx.itemCode ||
      'Transaction'
    );
  }

  function baseTask(input) {
    const createdAt = iso(input.createdAt) || nowIso();
    const updatedAt = iso(input.updatedAt) || createdAt;
    return {
      id:clean(input.id),
      category:clean(input.category || 'work'),
      recordType:clean(input.recordType || 'record'),
      recordId:clean(input.recordId),
      caseId:clean(input.caseId) || null,
      txId:clean(input.txId) || null,
      targetPhone:clean(input.targetPhone) || null,
      title:clean(input.title || 'Staff task'),
      summary:clean(input.summary || ''),
      status:clean(input.status || 'open'),
      priority:lower(input.priority || 'normal') || 'normal',
      assignedTo:clean(input.assignedTo) || null,
      dueAt:iso(input.dueAt),
      createdAt,
      updatedAt,
      openHint:clean(input.openHint || ''),
      openLabel:clean(input.openLabel || 'Open record'),
    };
  }

  function riskTasks(user, role) {
    const phone = clean(user.phone);
    const store = globalThis.__tpIssueCaseStore;
    if (!store || typeof store.values !== 'function') return [];
    const tasks = [];
    for (const state of store.values()) {
      if (!state) continue;
      const status = lower(state.status || 'open');
      if (TERMINAL_CASE_STATUSES.has(status)) continue;
      const assignedTo = clean(state.assignedTo);
      const tx = transactionFor(state.txId);
      const pendingAdmin = !!state.pendingAdminApproval || status === 'awaiting_admin_approval';
      const isAdmin = role === 'admin';
      if (isAdmin) {
        if (!pendingAdmin && !state.slaOverdue) continue;
      } else {
        if (pendingAdmin || RISK_WAITING_STATUSES.has(status)) continue;
        if (assignedTo && assignedTo !== phone) continue;
      }
      const caseId = clean(state.caseId || (state.txId ? `CASE-${state.txId}` : ''));
      const overdueOversight = isAdmin && !pendingAdmin && !!state.slaOverdue;
      tasks.push(baseTask({
        id:`task:case:${caseId}:${isAdmin ? (pendingAdmin ? 'admin-review' : 'sla-oversight') : 'agent-review'}`,
        category:isAdmin ? 'admin_review' : 'case_review',
        recordType:'case',
        recordId:caseId,
        caseId,
        txId:state.txId,
        title:overdueOversight ? `Overdue case: ${txTitle(tx)}` : (pendingAdmin ? `Review recommendation: ${txTitle(tx)}` : `Review case: ${txTitle(tx)}`),
        summary:clean(state.nextStep || state.lastActionNote || state.complaintCategory || `Case is ${status.replace(/_/g, ' ')}.`),
        status,
        priority:state.priority || (overdueOversight ? 'critical' : 'high'),
        assignedTo:isAdmin ? null : assignedTo,
        dueAt:state.slaDeadlineAt || plusHours(state.createdAt, 24),
        createdAt:state.createdAt || tx && tx.createdAt,
        updatedAt:state.updatedAt || state.lastActionAt || tx && tx.updatedAt,
        openHint:'cases',
        openLabel:'Open case',
      }));
    }
    return tasks;
  }

  function financeTasks(user) {
    const phone = clean(user.phone);
    return financialActions
      .filter(action => {
        const status = lower(action && action.status);
        const owner = clean(action && action.assignedTo);
        return action && FINANCE_TASK_STATUSES.has(status) && (!owner || owner === phone);
      })
      .map(action => {
        const tx = transactionFor(action.txId);
        const amount = Number(action.amount || 0).toLocaleString('en-ZM', { maximumFractionDigits:2 });
        const status = lower(action.status);
        return baseTask({
          id:`task:finance:${action.actionId}`,
          category:status === 'failed' || status === 'on_hold' ? 'finance_exception' : 'finance_action',
          recordType:'finance_action',
          recordId:action.actionId,
          caseId:action.caseId,
          txId:action.txId,
          targetPhone:action.beneficiaryPhone,
          title:`${clean(action.type).replace(/_/g, ' ')} · ZMW ${amount}`,
          summary:`${txTitle(tx)} · ${status.replace(/_/g, ' ')}`,
          status,
          priority:action.priority || (status === 'failed' ? 'critical' : 'high'),
          assignedTo:action.assignedTo,
          dueAt:plusHours(action.createdAt, status === 'failed' ? 8 : 24),
          createdAt:action.createdAt,
          updatedAt:action.updatedAt,
          openHint:'finance',
          openLabel:'Open finance action',
        });
      });
  }

  function accountsTasks(user) {
    const phone = clean(user.phone);
    const tasks = [];
    for (const tx of transactions) {
      ensureTxReconDefaults(tx);
      // Reuse the same lifecycle calculation as the Accounts console so
      // unpaid or waiting-on-Finance records do not appear as Accounts work.
      refreshReconciliationWorkState(tx);
      const work = tx.reconciliationWork || {};
      const status = lower(work.status || 'pending');
      const owner = clean(work.assignedTo);
      if (!['pending', 'in_progress', 'exception'].includes(status)) continue;
      if (owner && owner !== phone) continue;
      const openExceptions = Array.isArray(work.exceptions)
        ? work.exceptions.filter(row => lower(row && row.status || 'open') === 'open').length
        : 0;
      tasks.push(baseTask({
        id:`task:accounts:${tx.id}`,
        category:status === 'exception' ? 'reconciliation_exception' : 'reconciliation',
        recordType:'reconciliation',
        recordId:tx.id,
        txId:tx.id,
        title:`Reconcile: ${txTitle(tx)}`,
        summary:openExceptions ? `${openExceptions} open discrepanc${openExceptions === 1 ? 'y' : 'ies'}.` : `Statement matching is ${status.replace(/_/g, ' ')}.`,
        status,
        priority:status === 'exception' ? 'high' : 'normal',
        assignedTo:work.assignedTo,
        dueAt:plusHours(work.updatedAt || tx.updatedAt || tx.createdAt, status === 'exception' ? 12 : 24),
        createdAt:tx.createdAt,
        updatedAt:work.updatedAt || tx.updatedAt,
        openHint:'accounts',
        openLabel:'Open reconciliation',
      }));
    }
    return tasks;
  }

  function complianceTasks(user) {
    const phone = clean(user.phone);
    const tasks = [];
    for (const target of users) {
      if (!target || !['buyer', 'seller'].includes(lower(target.role))) continue;
      const status = lower(target.kycStatus);
      const recommendation = target.complianceRecommendation || {};
      const sanction = target.complianceSanctionRecommendation || {};
      if (lower(recommendation.status) === 'awaiting_admin_decision' || lower(sanction.status) === 'awaiting_admin_decision') continue;
      if (!['pending', 'submitted', 'under_review'].includes(status)) continue;
      const work = target.complianceWork || {};
      const owner = clean(work.assignedTo);
      if (owner && owner !== phone) continue;
      const displayName = clean(target.name || target.fullName || target.phone);
      tasks.push(baseTask({
        id:`task:compliance:kyc:${target.phone}`,
        category:'kyc_review',
        recordType:'compliance_kyc',
        recordId:`kyc:user:${target.phone}`,
        targetPhone:target.phone,
        title:`KYC review: ${displayName}`,
        summary:`${clean(target.role)} account · ${status.replace(/_/g, ' ')}`,
        status,
        priority:status === 'submitted' ? 'high' : 'normal',
        assignedTo:work.assignedTo,
        dueAt:plusHours(target.kycSubmittedAt || target.updatedAt || target.createdAt, 48),
        createdAt:target.createdAt,
        updatedAt:work.updatedAt || target.updatedAt || target.kycSubmittedAt,
        openHint:'compliance',
        openLabel:'Open KYC review',
      }));
    }
    const incidents = globalThis.__tpComplianceIncidents || [];
    for (const incident of incidents) {
      if (!incident || ['closed', 'resolved'].includes(lower(incident.status))) continue;
      const work = incident.complianceWork || {};
      const owner = clean(work.assignedTo);
      if (owner && owner !== phone) continue;
      const severity = lower(incident.severity || incident.priority || 'medium');
      const hours = severity === 'critical' ? 12 : severity === 'high' ? 24 : severity === 'low' ? 72 : 48;
      tasks.push(baseTask({
        id:`task:compliance:incident:${incident.id}`,
        category:'compliance_incident',
        recordType:'compliance_incident',
        recordId:`incident:${incident.id}`,
        title:`Incident: ${clean(incident.title || incident.category || incident.type || incident.id)}`,
        summary:clean(incident.summary || incident.description || `Incident is ${lower(incident.status || 'open')}.`),
        status:incident.status || 'open',
        priority:severity,
        assignedTo:work.assignedTo,
        dueAt:incident.dueAt || plusHours(incident.createdAt || incident.ts, hours),
        createdAt:incident.createdAt || incident.ts,
        updatedAt:work.updatedAt || incident.updatedAt || incident.ts,
        openHint:'compliance',
        openLabel:'Open incident',
      }));
    }
    return tasks;
  }

  function adminComplianceTasks() {
    const tasks = [];
    for (const target of users) {
      if (!target || !['buyer', 'seller'].includes(lower(target.role))) continue;
      const displayName = clean(target.name || target.fullName || target.phone);
      const recommendation = target.complianceRecommendation || null;
      if (recommendation && lower(recommendation.status) === 'awaiting_admin_decision') {
        tasks.push(baseTask({
          id:`task:admin:kyc:${target.phone}:${recommendation.at || 'pending'}`,
          category:'admin_compliance',
          recordType:'compliance_kyc_admin',
          recordId:`kyc:user:${target.phone}`,
          targetPhone:target.phone,
          title:`KYC decision: ${displayName}`,
          summary:`Compliance recommends ${clean(recommendation.outcome).replace(/_/g, ' ')}.`,
          status:'awaiting_admin_decision',
          priority:'high',
          dueAt:plusHours(recommendation.at, 24),
          createdAt:recommendation.at,
          updatedAt:recommendation.at,
          openHint:'compliance',
          openLabel:'Review KYC recommendation',
        }));
      }
      const sanction = target.complianceSanctionRecommendation || null;
      if (sanction && lower(sanction.status) === 'awaiting_admin_decision') {
        tasks.push(baseTask({
          id:`task:admin:conduct:${target.phone}:${sanction.id || sanction.at || 'pending'}`,
          category:'admin_compliance',
          recordType:'compliance_sanction_admin',
          recordId:`conduct:user:${target.phone}`,
          targetPhone:target.phone,
          title:`Conduct decision: ${displayName}`,
          summary:`Compliance recommends ${clean(sanction.outcome).replace(/_/g, ' ')}.`,
          status:'awaiting_admin_decision',
          priority:'high',
          dueAt:plusHours(sanction.at, 24),
          createdAt:sanction.at,
          updatedAt:sanction.at,
          openHint:'compliance',
          openLabel:'Review conduct recommendation',
        }));
      }
    }
    for (const action of financialActions) {
      if (!action || lower(action.status) !== 'awaiting_admin_clarification') continue;
      tasks.push(baseTask({
        id:`task:admin:finance:${action.actionId}`,
        category:'admin_finance',
        recordType:'finance_action_admin',
        recordId:action.actionId,
        caseId:action.caseId,
        txId:action.txId,
        title:`Finance clarification: ${clean(action.type).replace(/_/g, ' ')}`,
        summary:clean(action.holds && action.holds.slice(-1)[0] && action.holds.slice(-1)[0].reason || 'Finance requires an Admin clarification.'),
        status:action.status,
        priority:'high',
        dueAt:plusHours(action.updatedAt || action.createdAt, 12),
        createdAt:action.createdAt,
        updatedAt:action.updatedAt,
        openHint:'finance',
        openLabel:'Open finance action',
      }));
    }
    return tasks;
  }

  function derivedTasks(user) {
    const role = lower(user && user.role);
    let tasks = [];
    if (role === 'admin') {
      tasks = riskTasks(user, role).concat(adminComplianceTasks());
      // The SLA module contributes Admin oversight alerts through this narrow
      // provider hook. The underlying operational records remain authoritative.
      try {
        const slaTasks = typeof globalThis.__tpSlaAdminTasksProvider === 'function'
          ? globalThis.__tpSlaAdminTasksProvider()
          : [];
        if (Array.isArray(slaTasks)) tasks = tasks.concat(slaTasks);
      } catch (_) {}
    }
    if (role === 'risk_agent' || role === 'fraud_agent') tasks = riskTasks(user, role);
    if (role === 'finance_agent') tasks = financeTasks(user);
    if (role === 'accounts_agent' || role === 'accounts') tasks = accountsTasks(user);
    if (role === 'compliance_agent' || role === 'compliance_officer') tasks = complianceTasks(user);
    const phone = clean(user && user.phone);
    const now = Date.now();
    return tasks.map(task => {
      const state = findState(phone, task.id);
      const version = taskVersion(task);
      const dueMs = Date.parse(task.dueAt || '') || 0;
      return {
        ...task,
        isRead:!!(state && state.readVersion === version),
        readAt:state && state.readVersion === version ? state.readAt : null,
        isAcknowledged:!!(state && state.acknowledgedVersion === version),
        acknowledgedAt:state && state.acknowledgedVersion === version ? state.acknowledgedAt : null,
        overdue:!!(dueMs && dueMs < now),
        dueSoon:!!(dueMs && dueMs >= now && dueMs <= now + 6 * 3600000),
      };
    }).sort((a, b) => {
      if (a.overdue !== b.overdue) return a.overdue ? -1 : 1;
      const priority = (PRIORITY_WEIGHT[a.priority] ?? 9) - (PRIORITY_WEIGHT[b.priority] ?? 9);
      if (priority) return priority;
      const aDue = Date.parse(a.dueAt || '') || Number.MAX_SAFE_INTEGER;
      const bDue = Date.parse(b.dueAt || '') || Number.MAX_SAFE_INTEGER;
      if (aDue !== bDue) return aDue - bDue;
      return String(b.updatedAt || '').localeCompare(String(a.updatedAt || ''));
    });
  }

  function taskSummary(tasks, phone) {
    return {
      total:tasks.length,
      unread:tasks.filter(task => !task.isRead).length,
      overdue:tasks.filter(task => task.overdue).length,
      dueSoon:tasks.filter(task => task.dueSoon).length,
      mine:tasks.filter(task => clean(task.assignedTo) === clean(phone)).length,
      unassigned:tasks.filter(task => !clean(task.assignedTo)).length,
      acknowledged:tasks.filter(task => task.isAcknowledged).length,
    };
  }

  // Stable integration surface for the isolated SLA module. Exposing only the
  // derived task functions avoids copying queue logic into a second subsystem.
  globalThis.__tpStaffTaskEngine = {
    STAFF_ROLES,
    derivedTasks,
    taskSummary,
    clean,
    lower,
    iso,
  };

  app.get('/api/staff/tasks', requireAuth, requireStaff, (req, res) => {
    const tasks = derivedTasks(req.user);
    res.json({
      ok:true,
      generatedAt:nowIso(),
      tasks,
      summary:taskSummary(tasks, req.user.phone),
    });
  });

  app.post('/api/staff/tasks/read-all', requireAuth, requireStaff, async (req, res) => {
    const tasks = derivedTasks(req.user);
    const states = tasks.map(task => saveState(req.user.phone, task, 'read'));
    await Promise.all(states.map(state => dbUpsertStaffTaskState(state).catch(() => {})));
    res.json({ ok:true, updated:states.length });
  });

  app.post('/api/staff/tasks/:taskId/read', requireAuth, requireStaff, async (req, res) => {
    const task = derivedTasks(req.user).find(row => clean(row.id) === clean(req.params.taskId));
    if (!task) return res.status(404).json({ error:'Task not found or no longer available.' });
    const state = saveState(req.user.phone, task, 'read');
    try { await dbUpsertStaffTaskState(state); } catch (_) {}
    res.json({ ok:true, taskId:task.id, readAt:state.readAt });
  });

  app.post('/api/staff/tasks/:taskId/acknowledge', requireAuth, requireStaff, async (req, res) => {
    const task = derivedTasks(req.user).find(row => clean(row.id) === clean(req.params.taskId));
    if (!task) return res.status(404).json({ error:'Task not found or no longer available.' });
    const state = saveState(req.user.phone, task, 'acknowledge');
    try { await dbUpsertStaffTaskState(state); } catch (_) {}
    logAudit(req, 'staff_task_acknowledged', {
      taskId:task.id,
      category:task.category,
      recordType:task.recordType,
      recordId:task.recordId,
    });
    res.json({ ok:true, taskId:task.id, acknowledgedAt:state.acknowledgedAt });
  });

  console.log('[TutoPay] Unified staff tasks and alerts API loaded');
})();

/* ===== Staff SLA and escalation control (isolated task-centre extension) ===== */
(() => {
  const STAFF_ROLES = new Set([
    'admin','risk_agent','fraud_agent','finance_agent',
    'accounts_agent','accounts','compliance_agent','compliance_officer',
  ]);
  const ESCALATION_REASONS = {
    blocked_dependency:'Blocked by another team or dependency',
    no_response:'Required response has not arrived',
    partner_delay:'Payment-partner or statement delay',
    policy_risk:'Policy, fraud or compliance risk',
    technical_failure:'Technical failure prevents completion',
    deadline_risk:'Deadline is likely to be missed',
    other:'Other operational blocker',
  };
  const clean = value => String(value == null ? '' : value).trim();
  const lower = value => clean(value).toLowerCase();
  const roleLabel = role => ({
    admin:'Admin',
    risk_agent:'Risk',
    fraud_agent:'Risk / Fraud',
    finance_agent:'Finance',
    accounts_agent:'Accounts',
    accounts:'Accounts',
    compliance_agent:'Compliance',
    compliance_officer:'Compliance',
  }[lower(role)] || clean(role).replace(/_/g, ' ') || 'Staff');
  const activeEscalation = escalation => ['open','acknowledged'].includes(lower(escalation && escalation.status));
  const taskEngine = () => globalThis.__tpStaffTaskEngine || null;

  function requireSlaStaff(req, res, next) {
    const role = lower(req.user && req.user.role);
    if (!req.user || !STAFF_ROLES.has(role)) return res.status(403).json({ error:'Internal staff access required.' });
    next();
  }
  function requireSlaAdmin(req, res, next) {
    if (!req.user || lower(req.user.role) !== 'admin') return res.status(403).json({ error:'Admin access required.' });
    next();
  }

  function escalationAdminTasks() {
    return staffSlaEscalations.filter(activeEscalation).map(escalation => ({
      id:`task:sla:${escalation.id}`,
      category:'sla_escalation',
      recordType:'sla_escalation',
      recordId:escalation.id,
      caseId:escalation.caseId || null,
      txId:escalation.txId || null,
      targetPhone:escalation.requestedBy || null,
      title:`Escalation: ${clean(escalation.taskSnapshot && escalation.taskSnapshot.title || escalation.taskId)}`,
      summary:`${roleLabel(escalation.requestedByRole)} · ${ESCALATION_REASONS[escalation.reasonCode] || escalation.reasonCode}`,
      status:escalation.status,
      priority:escalation.priority || 'high',
      assignedTo:null,
      dueAt:escalation.adminDueAt || new Date((Date.parse(escalation.createdAt) || Date.now()) + 4 * 3600000).toISOString(),
      createdAt:escalation.createdAt,
      updatedAt:escalation.updatedAt,
      openHint:'sla',
      openLabel:'Open SLA control',
    }));
  }
  globalThis.__tpSlaAdminTasksProvider = escalationAdminTasks;

  function allOperationalTasks() {
    const engine = taskEngine();
    if (!engine) return [];
    const people = users
      .filter(user => user && STAFF_ROLES.has(lower(user.role)))
      .map(user => ({ phone:clean(user.phone), role:lower(user.role) }));
    // Synthetic role users make unassigned queues visible even if no staff
    // account for that role is currently logged in.
    ['risk_agent','finance_agent','accounts_agent','compliance_agent'].forEach(role => {
      people.push({ phone:`__unassigned_${role}__`, role });
    });
    const unique = new Map();
    for (const person of people) {
      let rows = [];
      try { rows = engine.derivedTasks(person); } catch (_) {}
      for (const task of rows || []) {
        if (!task || !task.id || task.recordType === 'sla_escalation') continue;
        const row = { ...task, ownerRole:person.role, ownerRoleLabel:roleLabel(person.role) };
        const previous = unique.get(task.id);
        if (!previous || (!previous.assignedTo && row.assignedTo)) unique.set(task.id, row);
      }
    }
    return [...unique.values()];
  }

  function timing(task) {
    const now = Date.now();
    const createdMs = Date.parse(task.createdAt || task.updatedAt || '') || now;
    const dueMs = Date.parse(task.dueAt || '') || 0;
    if (!dueMs) return {
      slaStage:'no_deadline', remainingMs:null, overdueByMs:0,
      elapsedPercent:0, deadlineAt:null,
    };
    const remainingMs = dueMs - now;
    const totalMs = Math.max(1, dueMs - createdMs);
    const elapsedPercent = Math.max(0, Math.min(100, Math.round(((now - createdMs) / totalMs) * 100)));
    return {
      slaStage:remainingMs < 0 ? 'overdue' : remainingMs <= 6 * 3600000 ? 'due_soon' : 'on_schedule',
      remainingMs,
      overdueByMs:Math.max(0, -remainingMs),
      elapsedPercent,
      deadlineAt:new Date(dueMs).toISOString(),
    };
  }

  function decorate(task) {
    const escalations = staffSlaEscalations
      .filter(row => clean(row && row.taskId) === clean(task.id))
      .sort((a,b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
    const latest = escalations[0] || null;
    return {
      ...task,
      ...timing(task),
      ownerRole:task.ownerRole || null,
      ownerRoleLabel:task.ownerRoleLabel || roleLabel(task.ownerRole),
      escalation:latest,
      hasOpenEscalation:!!escalations.find(activeEscalation),
      escalationCount:escalations.length,
    };
  }

  function slaSummary(tasks) {
    const byRole = {};
    for (const task of tasks) {
      const key = task.ownerRole || 'unknown';
      if (!byRole[key]) byRole[key] = {
        role:key, label:task.ownerRoleLabel || roleLabel(key),
        total:0, overdue:0, dueSoon:0, unassigned:0, escalated:0,
      };
      byRole[key].total += 1;
      if (task.slaStage === 'overdue') byRole[key].overdue += 1;
      if (task.slaStage === 'due_soon') byRole[key].dueSoon += 1;
      if (!task.assignedTo) byRole[key].unassigned += 1;
      if (task.hasOpenEscalation) byRole[key].escalated += 1;
    }
    return {
      total:tasks.length,
      onSchedule:tasks.filter(task => task.slaStage === 'on_schedule').length,
      dueSoon:tasks.filter(task => task.slaStage === 'due_soon').length,
      overdue:tasks.filter(task => task.slaStage === 'overdue').length,
      unassigned:tasks.filter(task => !task.assignedTo).length,
      escalated:tasks.filter(task => task.hasOpenEscalation).length,
      critical:tasks.filter(task => lower(task.priority) === 'critical').length,
      byRole:Object.values(byRole).sort((a,b) => a.label.localeCompare(b.label)),
    };
  }

  // Read-only reporting surface. Management reporting consumes the exact same
  // derived queues and deadline rules instead of recreating workflow logic.
  globalThis.__tpStaffSlaEngine = {
    allOperationalTasks,
    decorate,
    slaSummary,
    roleLabel,
    activeEscalation,
  };

  async function syncCompletedEscalations(activeTasks) {
    const activeIds = new Set(activeTasks.map(task => clean(task.id)));
    const changed = [];
    for (const escalation of staffSlaEscalations) {
      if (!activeEscalation(escalation) || activeIds.has(clean(escalation.taskId))) continue;
      escalation.status = 'resolved';
      escalation.resolutionCode = 'workflow_completed';
      escalation.resolutionNote = 'The underlying workflow task is no longer active.';
      escalation.resolvedBy = 'SYSTEM';
      escalation.resolvedAt = nowIso();
      escalation.updatedAt = escalation.resolvedAt;
      changed.push(escalation);
    }
    await Promise.all(changed.map(row => dbUpsertStaffSlaEscalation(row).catch(() => {})));
  }

  function sortSla(tasks) {
    const stageWeight = { overdue:0, due_soon:1, on_schedule:2, no_deadline:3 };
    return tasks.sort((a,b) => {
      if (a.hasOpenEscalation !== b.hasOpenEscalation) return a.hasOpenEscalation ? -1 : 1;
      const stage = (stageWeight[a.slaStage] ?? 9) - (stageWeight[b.slaStage] ?? 9);
      if (stage) return stage;
      return (Date.parse(a.deadlineAt || '') || Number.MAX_SAFE_INTEGER) -
        (Date.parse(b.deadlineAt || '') || Number.MAX_SAFE_INTEGER);
    });
  }

  app.get('/api/staff/sla', requireAuth, requireSlaStaff, async (req, res) => {
    const engine = taskEngine();
    if (!engine) return res.status(503).json({ error:'Task engine is not ready.' });
    const isAdmin = lower(req.user.role) === 'admin';
    const allTasks = allOperationalTasks();
    await syncCompletedEscalations(allTasks);
    let tasks;
    if (isAdmin) {
      tasks = allTasks;
      const taskIds = new Set(tasks.map(task => clean(task.id)));
      // Keep unresolved escalations visible even if their source task vanished
      // between requests, until the automatic workflow resolution is saved.
      for (const escalation of staffSlaEscalations.filter(activeEscalation)) {
        if (taskIds.has(clean(escalation.taskId))) continue;
        tasks.push({
          ...(escalation.taskSnapshot || {}),
          id:escalation.taskId,
          sourceUnavailable:true,
          ownerRole:escalation.requestedByRole,
          ownerRoleLabel:roleLabel(escalation.requestedByRole),
        });
      }
    } else {
      tasks = engine.derivedTasks(req.user).map(task => ({
        ...task,
        ownerRole:lower(req.user.role),
        ownerRoleLabel:roleLabel(req.user.role),
      }));
    }
    tasks = sortSla(tasks.filter(task => task && task.id).map(decorate));
    res.json({
      ok:true,
      generatedAt:nowIso(),
      permissions:{
        canEscalate:!isAdmin,
        canAcknowledgeEscalation:isAdmin,
        canResolveEscalation:isAdmin,
      },
      reasons:ESCALATION_REASONS,
      summary:slaSummary(tasks),
      tasks,
    });
  });

  app.post('/api/staff/sla/tasks/:taskId/escalate', requireAuth, requireSlaStaff, async (req, res) => {
    if (lower(req.user.role) === 'admin') return res.status(403).json({ error:'Admin oversees escalations and cannot escalate a task to itself.' });
    const engine = taskEngine();
    if (!engine) return res.status(503).json({ error:'Task engine is not ready.' });
    const task = engine.derivedTasks(req.user).find(row => clean(row.id) === clean(req.params.taskId));
    if (!task) return res.status(404).json({ error:'Task not found or no longer available.' });
    if (!clean(task.assignedTo) || clean(task.assignedTo) !== clean(req.user.phone)) {
      return res.status(409).json({ error:'Assign this work to yourself before escalating it.' });
    }
    const reasonCode = lower(req.body && req.body.reasonCode);
    const note = clean(req.body && req.body.note).slice(0, 1200);
    if (!ESCALATION_REASONS[reasonCode]) return res.status(400).json({ error:'Select a valid escalation reason.' });
    if (note.length < 5) return res.status(400).json({ error:'Add a short note explaining the blocker.' });
    const version = clean(task.updatedAt || task.createdAt || task.id);
    const existing = staffSlaEscalations.find(row =>
      activeEscalation(row) &&
      clean(row.taskId) === clean(task.id) &&
      clean(row.taskVersion) === version
    );
    if (existing) return res.status(409).json({ error:'This version of the task already has an open escalation.', escalation:existing });
    const at = nowIso();
    const escalation = {
      id:uuid(),
      taskId:clean(task.id),
      taskVersion:version,
      taskSnapshot:{
        id:clean(task.id), category:task.category, recordType:task.recordType,
        recordId:task.recordId, caseId:task.caseId || null, txId:task.txId || null,
        title:task.title, summary:task.summary, status:task.status,
        priority:task.priority, assignedTo:task.assignedTo, dueAt:task.dueAt,
        createdAt:task.createdAt, updatedAt:task.updatedAt, openHint:task.openHint,
        openLabel:task.openLabel,
      },
      caseId:task.caseId || null,
      txId:task.txId || null,
      reasonCode,
      reasonLabel:ESCALATION_REASONS[reasonCode],
      note,
      priority:task.overdue || lower(task.priority) === 'critical' ? 'critical' : 'high',
      status:'open',
      requestedBy:clean(req.user.phone),
      requestedByRole:lower(req.user.role),
      requestedByRoleLabel:roleLabel(req.user.role),
      createdAt:at,
      updatedAt:at,
      adminDueAt:new Date(Date.now() + 4 * 3600000).toISOString(),
    };
    staffSlaEscalations.push(escalation);
    if (staffSlaEscalations.length > 10000) staffSlaEscalations.splice(0, staffSlaEscalations.length - 10000);
    try { await dbUpsertStaffSlaEscalation(escalation); } catch (_) {}
    logAudit(req, 'staff_sla_escalated', {
      escalationId:escalation.id, taskId:task.id, reasonCode,
      recordType:task.recordType, recordId:task.recordId,
    });
    res.json({ ok:true, escalation });
  });

  app.post('/api/staff/sla/escalations/:id/acknowledge', requireAuth, requireSlaAdmin, async (req, res) => {
    const escalation = staffSlaEscalations.find(row => clean(row.id) === clean(req.params.id));
    if (!escalation) return res.status(404).json({ error:'Escalation not found.' });
    if (!activeEscalation(escalation)) return res.status(409).json({ error:'This escalation is already resolved.' });
    const at = nowIso();
    escalation.status = 'acknowledged';
    escalation.acknowledgedBy = clean(req.user.phone);
    escalation.acknowledgedAt = at;
    escalation.updatedAt = at;
    try { await dbUpsertStaffSlaEscalation(escalation); } catch (_) {}
    logAudit(req, 'staff_sla_escalation_acknowledged', { escalationId:escalation.id, taskId:escalation.taskId });
    res.json({ ok:true, escalation });
  });

  app.post('/api/staff/sla/escalations/:id/resolve', requireAuth, requireSlaAdmin, async (req, res) => {
    const escalation = staffSlaEscalations.find(row => clean(row.id) === clean(req.params.id));
    if (!escalation) return res.status(404).json({ error:'Escalation not found.' });
    if (!activeEscalation(escalation)) return res.status(409).json({ error:'This escalation is already resolved.' });
    const note = clean(req.body && req.body.note).slice(0, 1200);
    if (note.length < 5) return res.status(400).json({ error:'Add a short resolution or routing note.' });
    const at = nowIso();
    escalation.status = 'resolved';
    escalation.resolutionCode = 'admin_oversight_completed';
    escalation.resolutionNote = note;
    escalation.resolvedBy = clean(req.user.phone);
    escalation.resolvedAt = at;
    escalation.updatedAt = at;
    try { await dbUpsertStaffSlaEscalation(escalation); } catch (_) {}
    logAudit(req, 'staff_sla_escalation_resolved', { escalationId:escalation.id, taskId:escalation.taskId });
    res.json({
      ok:true,
      escalation,
      note:'Escalation oversight is resolved. The underlying workflow record was not approved, closed or reassigned.',
    });
  });

  console.log('[TutoPay] Staff SLA and escalation control API loaded');
})();

/* ===== Admin operations reporting (isolated read-only aggregation) ===== */
(() => {
  const STAFF_ROLES = new Set([
    'admin','risk_agent','fraud_agent','finance_agent',
    'accounts_agent','accounts','compliance_agent','compliance_officer',
  ]);
  const clean = value => String(value == null ? '' : value).trim();
  const lower = value => clean(value).toLowerCase();
  const amountOf = row => Number(row && (row.amount || row.quoteAmount || row.totalAmount || 0)) || 0;
  const dateMs = value => Date.parse(value || '') || 0;
  const inPeriod = (value, startMs) => !startMs || dateMs(value) >= startMs;
  const roleLabel = role => ({
    admin:'Admin',
    risk_agent:'Risk',
    fraud_agent:'Risk / Fraud',
    finance_agent:'Finance',
    accounts_agent:'Accounts',
    accounts:'Accounts',
    compliance_agent:'Compliance',
    compliance_officer:'Compliance',
  }[lower(role)] || clean(role).replace(/_/g, ' ') || 'Staff');
  const normalizeRole = role => {
    const value = lower(role);
    if (value === 'fraud_agent') return 'risk_agent';
    if (value === 'accounts') return 'accounts_agent';
    if (value === 'compliance_officer') return 'compliance_agent';
    return value;
  };
  const isTerminalCase = status => ['resolved','closed','cancelled','canceled','rejected'].includes(lower(status));
  const isCompletedEvent = eventType => /(resolved|completed|reconciled|approved|verified|executed|closed|decision)/i.test(clean(eventType));

  function requireOperationsAdmin(req, res, next) {
    if (!req.user || lower(req.user.role) !== 'admin') {
      return res.status(403).json({ error:'Admin access required.' });
    }
    next();
  }

  function periodFromQuery(raw) {
    const value = lower(raw || '30');
    if (value === 'all') return { key:'all', days:null, startMs:0, startAt:null };
    const allowed = new Set([7,30,90]);
    const days = allowed.has(Number(value)) ? Number(value) : 30;
    const startMs = Date.now() - days * 86400000;
    return { key:String(days), days, startMs, startAt:new Date(startMs).toISOString() };
  }

  function currentSlaSnapshot() {
    const engine = globalThis.__tpStaffSlaEngine;
    if (!engine || typeof engine.allOperationalTasks !== 'function') {
      return { tasks:[], summary:{ total:0, onSchedule:0, dueSoon:0, overdue:0, unassigned:0, escalated:0, critical:0, byRole:[] } };
    }
    let tasks = [];
    try {
      tasks = engine.allOperationalTasks()
        .filter(task => task && task.id)
        .map(task => engine.decorate(task));
    } catch (_) {
      tasks = [];
    }
    return { tasks, summary:engine.slaSummary(tasks) };
  }

  function caseSnapshot(startMs) {
    const store = globalThis.__tpIssueCaseStore;
    const rows = store && typeof store.values === 'function' ? [...store.values()].filter(Boolean) : [];
    const opened = rows.filter(row => inPeriod(row.createdAt, startMs));
    const resolved = rows.filter(row =>
      isTerminalCase(row.status) &&
      inPeriod(row.resolvedAt || row.closedAt || row.updatedAt || row.lastActionAt, startMs)
    );
    const outcomes = {};
    for (const row of resolved) {
      const key = lower(row.outcomeCode || row.adminDecision || row.resolution || row.status || 'resolved') || 'resolved';
      outcomes[key] = (outcomes[key] || 0) + 1;
    }
    return {
      total:rows.length,
      open:rows.filter(row => !isTerminalCase(row.status)).length,
      awaitingAdmin:rows.filter(row => lower(row.status) === 'awaiting_admin_approval' || row.pendingAdminApproval).length,
      openedInPeriod:opened.length,
      resolvedInPeriod:resolved.length,
      outcomes,
      rows,
    };
  }

  function transactionSnapshot(startMs) {
    const periodRows = transactions.filter(row => inPeriod(row.createdAt, startMs));
    const completed = periodRows.filter(row => ['released','completed'].includes(lower(row.status)));
    const disputed = periodRows.filter(row =>
      lower(row.status) === 'disputed' || row.disputeActive || (row.dispute && row.dispute.active)
    );
    const paid = periodRows.filter(row => lower(row.paymentStatus) === 'paid');
    const totalValue = periodRows.reduce((sum,row) => sum + amountOf(row), 0);
    const completedValue = completed.reduce((sum,row) => sum + amountOf(row), 0);
    return {
      total:periodRows.length,
      totalValue,
      paid:paid.length,
      completed:completed.length,
      completedValue,
      disputed:disputed.length,
      completionRate:periodRows.length ? Math.round((completed.length / periodRows.length) * 100) : 0,
      disputeRate:periodRows.length ? Math.round((disputed.length / periodRows.length) * 100) : 0,
    };
  }

  function financeSnapshot(startMs) {
    const statuses = {};
    let value = 0;
    let completedValue = 0;
    const periodCompleted = [];
    for (const action of financialActions) {
      const status = lower(action && action.status || 'unknown') || 'unknown';
      statuses[status] = (statuses[status] || 0) + 1;
      value += Number(action && action.amount || 0) || 0;
      if (['completed','reconciled','awaiting_reconciliation'].includes(status)) {
        completedValue += Number(action && action.amount || 0) || 0;
        if (inPeriod(action.completedAt || action.reconciledAt || action.updatedAt, startMs)) periodCompleted.push(action);
      }
    }
    return {
      total:financialActions.length,
      value,
      authorized:(statuses.authorized || 0) + (statuses.assigned || 0),
      validated:statuses.validated || 0,
      processing:statuses.processing || 0,
      exceptions:(statuses.failed || 0) + (statuses.on_hold || 0) + (statuses.awaiting_admin_clarification || 0),
      awaitingReconciliation:statuses.awaiting_reconciliation || 0,
      completed:(statuses.completed || 0) + (statuses.reconciled || 0),
      completedInPeriod:periodCompleted.length,
      completedValue,
      statuses,
    };
  }

  function accountsSnapshot() {
    const statuses = {};
    let collectionMatched = 0;
    let payoutMatched = 0;
    let refundMatched = 0;
    for (const tx of transactions) {
      const work = tx && tx.reconciliationWork || {};
      const status = lower(work.status || 'pending') || 'pending';
      statuses[status] = (statuses[status] || 0) + 1;
      if (tx && tx.collectionReconciled) collectionMatched += 1;
      if (tx && tx.payoutReconciled) payoutMatched += 1;
      if (tx && tx.refundReconciled) refundMatched += 1;
    }
    return {
      pending:statuses.pending || 0,
      inProgress:statuses.in_progress || 0,
      exceptions:statuses.exception || 0,
      completed:statuses.completed || 0,
      collectionMatched,
      payoutMatched,
      refundMatched,
      statuses,
    };
  }

  function complianceSnapshot() {
    const kyc = {};
    let awaitingAdmin = 0;
    for (const user of users) {
      if (!user || !['buyer','seller'].includes(lower(user.role))) continue;
      const status = lower(user.kycStatus || 'unsubmitted') || 'unsubmitted';
      kyc[status] = (kyc[status] || 0) + 1;
      if (lower(user.complianceRecommendation && user.complianceRecommendation.status) === 'awaiting_admin_decision') awaitingAdmin += 1;
      if (lower(user.complianceSanctionRecommendation && user.complianceSanctionRecommendation.status) === 'awaiting_admin_decision') awaitingAdmin += 1;
    }
    const incidents = Array.isArray(globalThis.__tpComplianceIncidents) ? globalThis.__tpComplianceIncidents : [];
    return {
      pending:(kyc.pending || 0) + (kyc.submitted || 0) + (kyc.under_review || 0),
      verified:kyc.verified || 0,
      rejected:kyc.rejected || 0,
      needsMoreInfo:kyc.needs_more_info || 0,
      unsubmitted:kyc.unsubmitted || 0,
      awaitingAdmin,
      openIncidents:incidents.filter(row => !['closed','resolved'].includes(lower(row && row.status))).length,
      criticalIncidents:incidents.filter(row =>
        !['closed','resolved'].includes(lower(row && row.status)) &&
        lower(row && (row.severity || row.priority)) === 'critical'
      ).length,
      kyc,
    };
  }

  function staffPerformance(tasks, startMs) {
    const periodAudit = auditLog.filter(row =>
      inPeriod(row && row.timestamp, startMs) &&
      lower(row && row.eventType) !== 'admin_operations_report_viewed'
    );
    return users
      .filter(user => user && STAFF_ROLES.has(lower(user.role)))
      .map(user => {
        const phone = clean(user.phone);
        const role = normalizeRole(user.role);
        const owned = tasks.filter(task => clean(task.assignedTo) === phone);
        const activity = periodAudit.filter(row => clean(row && row.userPhone) === phone);
        return {
          phone,
          name:clean(user.name || user.fullName || user.displayName || user.profile && user.profile.displayName || phone),
          role,
          roleLabel:roleLabel(role),
          activeAssignments:owned.length,
          overdue:owned.filter(task => task.slaStage === 'overdue').length,
          dueSoon:owned.filter(task => task.slaStage === 'due_soon').length,
          escalated:owned.filter(task => task.hasOpenEscalation).length,
          actions:activity.length,
          completedActions:activity.filter(row => isCompletedEvent(row.eventType)).length,
          lastActivity:activity.reduce((latest,row) =>
            dateMs(row.timestamp) > dateMs(latest) ? row.timestamp : latest, null),
        };
      })
      .sort((a,b) => {
        const role = a.roleLabel.localeCompare(b.roleLabel);
        if (role) return role;
        return a.name.localeCompare(b.name);
      });
  }

  function trendSnapshot(period, cases) {
    const days = Math.min(period.days || 30, 30);
    const points = [];
    const byDate = new Map();
    for (let offset = days - 1; offset >= 0; offset -= 1) {
      const date = new Date(Date.now() - offset * 86400000).toISOString().slice(0,10);
      const point = { date, transactions:0, casesOpened:0, staffActions:0 };
      points.push(point);
      byDate.set(date, point);
    }
    for (const tx of transactions) {
      const point = byDate.get(clean(tx && tx.createdAt).slice(0,10));
      if (point) point.transactions += 1;
    }
    for (const row of cases.rows) {
      const point = byDate.get(clean(row && row.createdAt).slice(0,10));
      if (point) point.casesOpened += 1;
    }
    for (const row of auditLog) {
      if (!STAFF_ROLES.has(lower(row && row.userRole))) continue;
      if (lower(row && row.eventType) === 'admin_operations_report_viewed') continue;
      const point = byDate.get(clean(row && row.timestamp).slice(0,10));
      if (point) point.staffActions += 1;
    }
    return points;
  }

  function managementAttention(tasks, finance, accounts, compliance) {
    const rows = tasks
      .filter(task =>
        task.hasOpenEscalation ||
        task.slaStage === 'overdue' ||
        task.slaStage === 'due_soon' ||
        !clean(task.assignedTo) ||
        lower(task.priority) === 'critical'
      )
      .map(task => ({
        id:task.id,
        type:'task',
        title:task.title,
        detail:task.summary,
        status:task.hasOpenEscalation ? 'escalated' : task.slaStage,
        priority:task.priority,
        role:task.ownerRole,
        roleLabel:task.ownerRoleLabel || roleLabel(task.ownerRole),
        assignedTo:task.assignedTo || null,
        dueAt:task.deadlineAt || task.dueAt || null,
        caseId:task.caseId || null,
        txId:task.txId || null,
        openHint:task.openHint || null,
      }));
    if (finance.exceptions) rows.push({
      id:'attention:finance-exceptions', type:'summary', title:'Finance exceptions',
      detail:`${finance.exceptions} Finance instruction(s) are failed, on hold or waiting for Admin clarification.`,
      status:'exception', priority:'high', role:'finance_agent', roleLabel:'Finance', openHint:'finance',
    });
    if (accounts.exceptions) rows.push({
      id:'attention:accounts-exceptions', type:'summary', title:'Reconciliation discrepancies',
      detail:`${accounts.exceptions} reconciliation record(s) contain an exception.`,
      status:'exception', priority:'high', role:'accounts_agent', roleLabel:'Accounts', openHint:'accounts',
    });
    if (compliance.awaitingAdmin) rows.push({
      id:'attention:compliance-admin', type:'summary', title:'Compliance decisions awaiting Admin',
      detail:`${compliance.awaitingAdmin} recommendation(s) require an Admin decision.`,
      status:'awaiting_admin', priority:'high', role:'compliance_agent', roleLabel:'Compliance', openHint:'compliance',
    });
    return rows.slice(0, 100);
  }

  app.get('/api/admin/operations-report', requireAuth, requireOperationsAdmin, (req, res) => {
    const period = periodFromQuery(req.query && req.query.days);
    const sla = currentSlaSnapshot();
    const cases = caseSnapshot(period.startMs);
    const transactionsReport = transactionSnapshot(period.startMs);
    const finance = financeSnapshot(period.startMs);
    const accounts = accountsSnapshot();
    const compliance = complianceSnapshot();
    const deadlines = sla.tasks.filter(task => task.slaStage !== 'no_deadline').length;
    const healthyDeadlines = sla.tasks.filter(task => ['on_schedule','due_soon'].includes(task.slaStage)).length;
    const currentSlaHealth = deadlines ? Math.round((healthyDeadlines / deadlines) * 100) : 100;
    const staff = staffPerformance(sla.tasks, period.startMs);
    const response = {
      ok:true,
      generatedAt:nowIso(),
      period:{
        key:period.key,
        days:period.days,
        startAt:period.startAt,
        endAt:nowIso(),
        label:period.days ? `Last ${period.days} days` : 'All available records',
      },
      headline:{
        openWork:sla.summary.total,
        overdue:sla.summary.overdue,
        escalated:sla.summary.escalated,
        unassigned:sla.summary.unassigned,
        currentSlaHealth,
        casesResolved:cases.resolvedInPeriod,
        financeCompleted:finance.completedInPeriod,
      },
      sla:sla.summary,
      transactions:transactionsReport,
      cases:{
        total:cases.total,
        open:cases.open,
        awaitingAdmin:cases.awaitingAdmin,
        openedInPeriod:cases.openedInPeriod,
        resolvedInPeriod:cases.resolvedInPeriod,
        outcomes:cases.outcomes,
      },
      finance,
      accounts,
      compliance,
      staff,
      attention:managementAttention(sla.tasks, finance, accounts, compliance),
      trend:trendSnapshot(period, cases),
      definitions:{
        currentSlaHealth:'Share of active work with a deadline that is not overdue.',
        completedMetrics:'Period totals are based on available transaction, case, Finance and audit timestamps.',
        reportingMode:'Read-only. This report cannot assign work, decide cases, change KYC, reconcile records or move money.',
      },
    };
    logAudit(req, 'admin_operations_report_viewed', { period:period.key });
    res.json(response);
  });

  console.log('[TutoPay] Admin operations reporting API loaded');
})();
/* ======================================================================
   TutoPay Next v0.23 - DB-authoritative catalogue pricing sync
   APPEND THIS BLOCK AT THE VERY END OF THE CURRENT WORKING server.js.

   This is additive only. Existing R&R, payment, hold, transit, delivery,
   release and dispute routes are not replaced.
   ====================================================================== */
try {
  const TP23_MODE = (raw, body) => {
    const direct = String(raw || '').trim();
    const up = direct.toUpperCase();
    const low = direct.toLowerCase();
    if (up === 'SD' || up === 'DMP' || up === 'N') return up;
    if (low === 'negotiable') return 'N';
    if (low === 'percent') {
      const minQty = Math.max(1, Number((body || {}).dmpMinQty || (body || {}).discountMinQty || 1) || 1);
      return minQty > 1 ? 'DMP' : 'SD';
    }
    return 'fixed';
  };

  const TP23_KIND = (raw) => {
    const k = String(raw || 'percent').trim().toLowerCase();
    return ['amount','fixed','kwacha'].includes(k) ? 'amount' : 'percent';
  };

  const TP23_LITE = (it) => {
    const out = { ...(it || {}) };
    const urls = Array.isArray(out.imageUrls) ? out.imageUrls : (out.imageUrl ? [out.imageUrl] : []);
    const thumb = urls.length ? urls[0] : null;
    out.imageUrl = (typeof thumb === 'string' && thumb.startsWith('data:') && thumb.length > 2000) ? null : thumb;
    out.imageCount = urls.length;
    delete out.imageUrls;
    try {
      if (typeof globalThis.__tpServiceAvailabilityForItem === 'function' && String(out.listingType || '').toLowerCase() === 'service') {
        out.serviceAvailability = globalThis.__tpServiceAvailabilityForItem(it);
      }
    } catch (_) {}
    return out;
  };

  async function tp23DbItem(idOrCode) {
    const key = String(idOrCode || '').trim();
    if (!key) return null;
    if (typeof dbEnabled === 'function' && dbEnabled() && typeof _pgPool !== 'undefined' && _pgPool) {
      const q = await _pgPool.query(
        `SELECT id, code, data FROM tutopay_items
         WHERE id = $1 OR code = $1
         ORDER BY updated_at DESC LIMIT 1`,
        [key]
      );
      if (q.rows && q.rows.length) return q.rows[0].data || null;
    }
    try { if (typeof findItem === 'function') { const x = findItem(key); if (x) return x; } } catch (_) {}
    try {
      return (Array.isArray(items) ? items : []).find(x => String(x.id || '') === key || String(x.code || x.itemCode || '') === key) || null;
    } catch (_) { return null; }
  }

  function tp23SyncMemory(saved) {
    try {
      if (!saved || !Array.isArray(items)) return;
      const idx = items.findIndex(x => String(x.id || '') === String(saved.id || '') || String(x.code || '') === String(saved.code || ''));
      if (idx >= 0) items[idx] = { ...items[idx], ...saved };
      else items.push(saved);
    } catch (_) {}
  }

  app.get('/api/items-live', async (req, res) => {
    try {
      const full = ['1','true','yes'].includes(String((req.query || {}).full || '').toLowerCase());
      if (typeof dbEnabled === 'function' && dbEnabled() && typeof _pgPool !== 'undefined' && _pgPool) {
        const q = await _pgPool.query('SELECT data FROM tutopay_items ORDER BY updated_at ASC');
        const rows = (q.rows || []).map(r => r.data).filter(Boolean);
        rows.forEach(tp23SyncMemory);
        return res.json((full ? rows : rows.map(TP23_LITE)).map(tp72CatalogueItem));
      }
      const rows = Array.isArray(items) ? items : [];
      return res.json((full ? rows : rows.map(TP23_LITE)).map(tp72CatalogueItem));
    } catch (err) {
      console.error('[TP23] items-live failed:', err && err.message ? err.message : err);
      return res.status(500).json({ error: 'Could not load authoritative catalogue.' });
    }
  });

  app.patch('/api/items/:id/pricing-live', requireAuth, async (req, res) => {
    try {
      const key = String(req.params.id || '').trim();
      const item = await tp23DbItem(key);
      if (!item) return res.status(404).json({ error: 'Item not found.' });

      const role = String((req.user && (req.user.accountRole || req.user.role)) || '').toLowerCase();
      const phone = String((req.user && req.user.phone) || '');
      const owner = ['seller','service_provider'].includes(role) && phone === String(item.sellerPhone || '');
      const admin = String((req.user && req.user.role) || '').toLowerCase() === 'admin';
      if (!owner && !admin) return res.status(403).json({ error: 'Only the seller or admin can update item pricing terms.' });

      const body = req.body || {};
      const mode = TP23_MODE(body.pricingMode || body.mode || body.discountMode, body);
      const discountKind = TP23_KIND(body.discountKind || body.discountType || body.type);
      const discountValue = ['SD','DMP'].includes(mode)
        ? Math.max(0, Number(body.discountValue || body.discountPercent || body.discountAmount || 0) || 0)
        : 0;
      const dmpMinQty = mode === 'DMP' ? Math.max(2, Number(body.dmpMinQty || body.discountMinQty || 2) || 2) : 2;
      const note = String(body.pricingNote || body.discountNote || body.sellerPricingNote || '').trim().slice(0,180);
      const updatedAt = (typeof nowIso === 'function' ? nowIso() : new Date().toISOString());
      const rules = { mode, discountKind, discountValue, dmpMinQty, note, updatedAt };

      let preview = Number(item.price || 0) || 0;
      if (['SD','DMP'].includes(mode) && preview > 0) {
        if (discountKind === 'amount') preview = Math.max(0, preview - discountValue);
        else preview = Math.max(0, preview - (preview * Math.min(discountValue,95) / 100));
        preview = Number(preview.toFixed(2));
      }
      rules.discountPricePreview = preview;

      item.pricingRules = { ...rules };
      item.pricingTerms = { ...rules };
      item.pricingMode = mode;
      item.discountKind = discountKind;
      item.discountValue = discountValue;
      item.discountPercent = discountKind === 'percent' ? discountValue : 0;
      item.dmpMinQty = dmpMinQty;
      item.discountMinQty = dmpMinQty;
      item.pricingNote = note;
      item.discountPricePreview = preview;
      item.pricingUpdatedAt = updatedAt;
      item.updatedAt = updatedAt;

      if (typeof dbEnabled === 'function' && dbEnabled() && typeof _pgPool !== 'undefined' && _pgPool) {
        await _pgPool.query(
          `INSERT INTO tutopay_items(id, code, data, updated_at)
           VALUES ($1,$2,$3::jsonb,NOW())
           ON CONFLICT (id) DO UPDATE SET code=EXCLUDED.code, data=EXCLUDED.data, updated_at=NOW()`,
          [String(item.id || key), item.code ? String(item.code) : null, JSON.stringify(item)]
        );
      } else if (typeof dbUpsertItem === 'function') {
        await dbUpsertItem(item);
      }

      tp23SyncMemory(item);
      try { if (typeof logAudit === 'function') logAudit(req, 'item_pricing_terms_updated_tp23', { itemCode: item.code, mode }); } catch (_) {}
      return res.json({ ok: true, item, pricingRules: rules });
    } catch (err) {
      console.error('[TP23] pricing-live failed:', err && err.message ? err.message : err);
      return res.status(500).json({ error: 'Pricing update failed.' });
    }
  });

  console.log('[TutoPay] v0.23 DB-authoritative catalogue pricing patch loaded');
} catch (e) {
  console.error('[TutoPay] v0.23 catalogue pricing patch failed:', e && e.message ? e.message : e);
}
/* ======================================================================
   TutoPay Next v0.24 - authoritative pricing route + health check
   APPEND AT THE VERY END OF THE CURRENT WORKING server.js, then redeploy.
   Existing R&R/payment/transaction routes are untouched.
   ====================================================================== */
try {
  const TP24_VERSION='0.24';
  const tp24Mode=(v)=>{const u=String(v||'fixed').trim().toUpperCase(),l=String(v||'fixed').trim().toLowerCase();if(['SD','DMP','N'].includes(u))return u;if(l==='negotiable')return'N';if(l==='percent')return'SD';return'fixed'};
  const tp24Kind=(v)=>['amount','fixed','kwacha'].includes(String(v||'percent').toLowerCase())?'amount':'percent';
  const tp24DbReady=()=>typeof dbEnabled==='function'&&dbEnabled()&&typeof _pgPool!=='undefined'&&_pgPool;
  async function tp24GetItem(key){key=String(key||'').trim();if(tp24DbReady()){const q=await _pgPool.query('SELECT data FROM tutopay_items WHERE id=$1 OR code=$1 ORDER BY updated_at DESC LIMIT 1',[key]);if(q.rows&&q.rows.length)return q.rows[0].data||null}try{return(Array.isArray(items)?items:[]).find(x=>String(x.id||'')===key||String(x.code||'')===key)||null}catch(_){return null}}
  function tp24SyncMemory(saved){try{if(!saved||!Array.isArray(items))return;const i=items.findIndex(x=>String(x.id||'')===String(saved.id||'')||String(x.code||'')===String(saved.code||''));if(i>=0)items[i]={...items[i],...saved};else items.push(saved)}catch(_){}}
  function tp24Lite(it){const out={...(it||{})},urls=Array.isArray(out.imageUrls)?out.imageUrls:(out.imageUrl?[out.imageUrl]:[]),thumb=urls[0]||null;out.imageUrl=(typeof thumb==='string'&&thumb.startsWith('data:')&&thumb.length>2000)?null:thumb;out.imageCount=urls.length;delete out.imageUrls;try{if(typeof globalThis.__tpServiceAvailabilityForItem==='function'&&String(out.listingType||'').toLowerCase()==='service')out.serviceAvailability=globalThis.__tpServiceAvailabilityForItem(it)}catch(_){}return tp72CatalogueItem(out)}

  app.get('/api/tp24/health',(req,res)=>res.json({ok:true,version:TP24_VERSION,db:!!tp24DbReady(),at:new Date().toISOString()}));

  app.get('/api/tp24/items',async(req,res)=>{try{if(tp24DbReady()){const q=await _pgPool.query('SELECT data FROM tutopay_items ORDER BY updated_at ASC');const rows=(q.rows||[]).map(r=>r.data).filter(Boolean);rows.forEach(tp24SyncMemory);return res.json(rows.map(tp24Lite))}return res.json((Array.isArray(items)?items:[]).map(tp24Lite))}catch(e){console.error('[TP24] items',e);res.status(500).json({error:'TP24 catalogue read failed.'})}});
  app.get('/api/tp24/items/:id',async(req,res)=>{try{const item=await tp24GetItem(req.params.id);if(!item)return res.status(404).json({error:'Item not found.'});tp24SyncMemory(item);return res.json(tp24Lite(item))}catch(e){console.error('[TP24] item read',e);res.status(500).json({error:'TP24 item read failed.'})}});

  app.patch('/api/tp24/items/:id/pricing',requireAuth,async(req,res)=>{try{
    const key=String(req.params.id||'').trim(),item=await tp24GetItem(key);if(!item)return res.status(404).json({error:'Item not found.'});
    const phone=String(req.user&&req.user.phone||''),role=String(req.user&&req.user.role||'').toLowerCase(),accountRole=String(req.user&&req.user.accountRole||'').toLowerCase();
    const owner=phone===String(item.sellerPhone||'')&&(['seller','service_provider'].includes(role)||['seller','service_provider'].includes(accountRole));
    if(!owner&&role!=='admin')return res.status(403).json({error:'Only the listing owner or admin can change pricing.'});
    const b=req.body||{},mode=tp24Mode(b.pricingMode||b.mode),kind=tp24Kind(b.discountKind),value=['SD','DMP'].includes(mode)?Math.max(0,Number(b.discountValue||0)||0):0,minQty=mode==='DMP'?Math.max(2,Number(b.dmpMinQty||2)||2):2,note=String(b.pricingNote||'').trim().slice(0,180),updatedAt=(typeof nowIso==='function'?nowIso():new Date().toISOString());
    let preview=Number(item.price||0)||0;if(['SD','DMP'].includes(mode)&&preview>0){preview=kind==='amount'?Math.max(0,preview-value):Math.max(0,preview-(preview*Math.min(value,95)/100));preview=Number(preview.toFixed(2))}
    const rules={mode,discountKind:kind,discountValue:value,dmpMinQty:minQty,note,discountPricePreview:preview,updatedAt};
    Object.assign(item,{pricingMode:mode,pricingRules:{...rules},pricingTerms:{...rules},discountKind:kind,discountValue:value,discountPercent:kind==='percent'?value:0,dmpMinQty:minQty,discountMinQty:minQty,pricingNote:note,discountPricePreview:preview,pricingUpdatedAt:updatedAt,updatedAt});
    if(tp24DbReady())await _pgPool.query(`INSERT INTO tutopay_items(id,code,data,updated_at) VALUES($1,$2,$3::jsonb,NOW()) ON CONFLICT(id) DO UPDATE SET code=EXCLUDED.code,data=EXCLUDED.data,updated_at=NOW()`,[String(item.id||key),item.code?String(item.code):null,JSON.stringify(item)]);else if(typeof dbUpsertItem==='function')await dbUpsertItem(item);
    tp24SyncMemory(item);
    const verify=await tp24GetItem(item.id||key),savedMode=tp24Mode(verify&&verify.pricingMode||verify&&verify.pricingRules&&verify.pricingRules.mode);
    if(savedMode!==mode)return res.status(409).json({error:`Pricing verification failed. Saved ${savedMode}, expected ${mode}.`,savedMode});
    try{if(typeof logAudit==='function')logAudit(req,'item_pricing_terms_updated_tp24',{itemCode:item.code,mode})}catch(_){}
    return res.json({ok:true,version:TP24_VERSION,savedMode,item:verify||item});
  }catch(e){console.error('[TP24] pricing',e);return res.status(500).json({error:'TP24 pricing update failed.'})}});
  console.log('[TutoPay] TP24 authoritative pricing patch loaded');
}catch(e){console.error('[TutoPay] TP24 patch failed:',e&&e.message?e.message:e)}
/* =====================================================================
   TutoPay Next v0.25 — Authoritative Product Listing Foundation
   APPEND TO THE VERY END OF THE CURRENT WORKING Railway server.js.
   Adds new routes only. Existing R&R / payment / transaction routes are untouched.
   ===================================================================== */
(function TutoPayNextListingV025(){
  const TP25_VERSION = "0.25";
  const TP25_CATEGORIES = new Set([
    "Phones & Phone Accessories","Computers & Electronics","Home Appliances (TV, fridge, cooker, etc.)","Furniture & Home Items","Clothes (Men)","Clothes (Women)","Shoes, Bags & Watches","Cosmetics & Hair Products","Food, Drinks & Groceries","Farming & Agro (seed, fertilizer, poultry)","Building Materials & Hardware","Tools & Services (repairs, plumbers, electricians)","Car Parts & Accessories","Vehicles & Motorbikes","Baby & Kids","Books & Stationery","Other"
  ]);
  const clean=(v,n=180)=>String(v==null?"":v).trim().slice(0,n);
  const num=v=>{const n=Number(v);return Number.isFinite(n)?n:null};

  app.get('/api/tp25/health', requireAuth, (req,res)=>res.json({ok:true,version:TP25_VERSION,listingFoundation:true}));

  // Database-authoritative catalogue read for Next. This prevents one Railway
  // process from returning an older in-memory copy after another process writes.
  app.get('/api/tp25/items', requireAuth, async (req,res)=>{
    try{
      if (dbEnabled() && _pgPool){
        const r=await _pgPool.query('SELECT data FROM tutopay_items ORDER BY updated_at DESC');
        const engine=globalThis.__tp65ClassicEngine;if(engine)await engine.load();
        return res.json((r.rows||[]).map(x=>x.data).filter(Boolean).map(tp72CatalogueItem));
      }
      return res.json((Array.isArray(items)?items:[]).map(tp72CatalogueItem));
    }catch(e){
      console.error('[tp25 items] read failed',e);
      return res.status(500).json({error:'Could not load catalogue from the authoritative store.'});
    }
  });

  async function tp25NextCode(){
    try{
      if (dbEnabled() && _pgPool){
        const r=await _pgPool.query("SELECT COALESCE(MAX(CASE WHEN code ~ '^[0-9]+$' THEN code::bigint ELSE 0 END),999)+1 AS next_code FROM tutopay_items");
        const n=Number(r.rows&&r.rows[0]&&r.rows[0].next_code);if(Number.isFinite(n)&&n>0){if(typeof nextItemNumber==='number'&&n>=nextItemNumber)nextItemNumber=n+1;return String(n)}
      }
    }catch(e){console.warn('[tp25 items] DB code allocation fallback',e&&e.message)}
    let code=String(nextItemNumber++);while(findItem(code))code=String(nextItemNumber++);return code;
  }

  app.post('/api/tp25/items', requireAuth, async (req,res)=>{
    try{
      const b=req.body||{}, sellerPhone=clean(b.sellerPhone,40), title=clean(b.title,100), details=clean(b.details,600), price=Number(b.price);
      if(!sellerPhone)return res.status(400).json({error:'Missing seller phone number.'});
      if(!['seller','admin'].includes(String(req.user&&req.user.role||'').toLowerCase()))return res.status(403).json({error:'Only sellers can list products.'});
      if(String(req.user.phone||'')!==sellerPhone&&String(req.user.role||'').toLowerCase()!=='admin')return res.status(403).json({error:'You can only list items for your own account.'});
      if(!title||!Number.isFinite(price)||price<=0)return res.status(400).json({error:'Enter a valid item title and price.'});
      const category=clean(b.category,120);if(!TP25_CATEGORIES.has(category))return res.status(400).json({error:'Select a valid product category.'});
      const holdHours=Number(b.holdHours);if(!Number.isFinite(holdHours)||holdHours<1||holdHours>168)return res.status(400).json({error:'Holding period must be between 1 hour and 7 days.'});
      const pricingMode=String(b.pricingMode||b.mode||'fixed').trim();if(!['fixed','SD','DMP','N'].includes(pricingMode))return res.status(400).json({error:'Invalid pricing mode.'});
      const imageUrls=Array.isArray(b.imageUrls)?b.imageUrls.slice(0,15):[];
      const cache=new Map();const convert=async u=>{if(typeof u!=='string'||!u)return'';if(!u.startsWith('data:'))return u;if(cache.has(u))return cache.get(u);const saved=await persistImageDataUrl(u,{prefix:'item',folder:`tutopay/catalogue/${sellerPhone.replace(/[^0-9A-Za-z_-]+/g,'-')}`});cache.set(u,saved);return saved};
      const converted=(await Promise.all(imageUrls.map(convert))).filter(Boolean),first=await convert(b.imageUrl||converted[0]||imageUrls[0]||'');
      const loc=b.listingLocation&&typeof b.listingLocation==='object'?b.listingLocation:{};const lat=num(loc.lat),lng=num(loc.lng),locationText=clean(b.locationText||loc.label,180);
      const item={
        id:uuid(),code:await tp25NextCode(),title,details,price,sellerPhone,
        sellerDisplayName:clean(b.sellerDisplayName,100),sellerBusinessName:clean(b.sellerBusinessName,120),sellerAvatarUrl:clean(b.sellerAvatarUrl,500),
        holdHours,imageUrl:first||converted[0]||'',imageUrls:converted,availability:clean(b.availability,40)||'available',condition:clean(b.condition,20)||'used',category,
        listingType:'product',locationText,listingLocation:{label:locationText,lat:lat!=null?lat:null,lng:lng!=null?lng:null,capturedAt:clean(loc.capturedAt,60)||null},createdFrom:'next-v0.25',createdAt:(typeof nowIso==='function'?nowIso():new Date().toISOString())
      };
      tpApplyPricingRulesToItem(item,tpPricingRulesFromBody({...b,pricingMode,mode:pricingMode},price));
      items.push(item);
      await dbUpsertItem(item);
      try{if(typeof logAudit==='function')logAudit(req,'item_create_v025',{itemId:item.id,itemCode:item.code,pricingMode:item.pricingMode||item.pricingRules&&item.pricingRules.mode,holdHours:item.holdHours,category:item.category,hasGps:lat!=null&&lng!=null,imageCount:item.imageUrls.length})}catch(_){}
      return res.status(201).json(item);
    }catch(e){console.error('[tp25 items] create failed',e);return res.status(500).json({error:'Could not publish the product listing.'})}
  });

  console.log('[TutoPay] Next v0.25 listing foundation loaded');
})();

/* =======================================================================
   TutoPay v0.49 — DMP order-total repair
   APPEND THIS TO THE END OF THE CURRENT SERVER FILE.
   DMP only: preserve quantity/unit/order total and validate seller reply
   against the full qualifying order total instead of one discounted unit.
   Fixed / SD / Negotiable behavior is intentionally unchanged.
   ======================================================================= */
try {
  const __tpPricingSnapshotForItemV049 = tpPricingSnapshotForItem;
  tpPricingSnapshotForItem = function tpPricingSnapshotForItemV049(item, qty = 1) {
    const snap = __tpPricingSnapshotForItemV049(item, qty);
    const q = Math.max(1, Number(qty || 1) || 1);
    const unit = Number(snap && snap.discountPrice || 0) || 0;
    return {
      ...snap,
      quantity: q,
      unitPrice: unit,
      orderTotal: Number((unit * q).toFixed(2)),
    };
  };

  const __tpPricingMaxQuoteForRequestV049 = tpPricingMaxQuoteForRequest;
  tpPricingMaxQuoteForRequest = function tpPricingMaxQuoteForRequestV049(rq) {
    const snap = rq && rq.itemPricingSnapshot;
    if (snap && tpPricingMode(snap.mode) === "DMP") {
      const qty = Math.max(1, Number((rq && (rq.quantity ?? rq.qty)) || snap.quantity || 1) || 1);
      const unit = Number(
        snap.discountEligible === true
          ? (snap.discountPrice ?? snap.unitPrice ?? 0)
          : (snap.basePrice ?? 0)
      ) || 0;
      const total = Number(snap.orderTotal || 0) || Number((unit * qty).toFixed(2));
      return total > 0 ? total : 0;
    }
    return __tpPricingMaxQuoteForRequestV049(rq);
  };

  console.log("[TutoPay] v0.49 DMP order-total repair loaded");
} catch (e) {
  console.error("[TutoPay] v0.49 DMP order-total repair failed:", e && e.message ? e.message : e);
}
/* =======================================================================
   TutoPay v0.50 — DMP minimum-quantity persistence guard
   APPEND THIS AFTER THE EXISTING v0.49 DMP TOTAL PATCH.
   DMP only: preserve the seller's explicit minimum quantity exactly.
   Fixed / SD / Negotiable behavior is unchanged.
   ======================================================================= */
try {
  const __tpPricingRulesFromBodyV050 = tpPricingRulesFromBody;
  tpPricingRulesFromBody = function tpPricingRulesFromBodyV050(body, basePrice) {
    const b = body || {};
    const rules = __tpPricingRulesFromBodyV050(b, basePrice);
    const mode = tpPricingMode(b.pricingMode || b.mode || rules.mode);
    if (mode === "DMP") {
      const raw = b.dmpMinQty ?? b.discountMinQty;
      const explicit = Number(raw);
      if (Number.isFinite(explicit) && Number.isInteger(explicit) && explicit >= 2) {
        rules.dmpMinQty = explicit;
        rules.discountPricePreview = tpPricingDiscountedPrice(basePrice, rules, explicit);
      }
    }
    return rules;
  };
  console.log("[TutoPay] v0.50 DMP minimum-quantity persistence guard loaded");
} catch (e) {
  console.error("[TutoPay] v0.50 DMP minimum-quantity guard failed:", e && e.message ? e.message : e);
}

/* =======================================================================
   TutoPay Next v0.54 — Service Foundation (append-only)
   -----------------------------------------------------------------------
   Purpose:
   - Add a dedicated service-listing creation route without replacing the
     existing product /api/items or v0.25/v0.50 pricing routes.
   - Persist Classic service metadata on the catalogue item JSON.
   - Classify availability from estimated duration:
       0.25–5h  -> instant (initially offline until Go Live in v0.55)
       >5–24h   -> time_bound
       >24h     -> scheduled
   - Buyer booking/enquiry workflow is intentionally NOT added here.
   ======================================================================= */
try {
  const TP54_SERVICE_CATEGORIES = new Set([
    'home_maintenance',
    'professional_business',
    'technology_digital',
    'education_tutoring',
    'events_creative',
    'transport_delivery',
    'personal_care_wellness',
    'other_review_required',
  ]);

  function tp54ServiceMode(hours) {
    const h = Number(hours || 0);
    if (h > 0 && h <= 5) return 'instant';
    if (h > 5 && h <= 24) return 'time_bound';
    if (h > 24) return 'scheduled';
    return '';
  }

  function tp54ServiceInitialStatus(mode) {
    if (mode === 'instant') return 'offline';
    if (mode === 'time_bound') return 'time_bound';
    if (mode === 'scheduled') return 'scheduled';
    return 'offline';
  }

  function tp54Clean(v, max = 500) {
    return String(v == null ? '' : v).trim().slice(0, max);
  }

  app.get('/api/tp54/service-foundation', (req, res) => {
    res.json({
      ok: true,
      version: '0.54',
      serviceListing: true,
      bookingEnabled: false,
      availabilityRules: {
        instantMaxHours: 5,
        timeBoundMaxHours: 24,
        scheduledAboveHours: 24,
      },
    });
  });

  app.post('/api/tp54/services', requireAuth, idempotencyMiddleware, async (req, res) => {
    try {
      const body = req.body || {};
      const role = String(req.user && req.user.role || '').trim().toLowerCase();
      if (!['seller', 'service_provider', 'admin'].includes(role)) {
        return res.status(403).json({ error: 'Service provider access required.' });
      }

      const sellerPhone = tp54Clean(body.sellerPhone, 40);
      if (!sellerPhone) return res.status(400).json({ error: 'Missing service provider phone number.' });
      if (role !== 'admin' && String(req.user.phone || '') !== sellerPhone) {
        return res.status(403).json({ error: 'You can only list services for your own account.' });
      }

      const title = tp54Clean(body.title, 100);
      const details = tp54Clean(body.details, 1000);
      const price = Number(body.price);
      const serviceCategory = tp54Clean(body.serviceCategory, 80);
      const deliveryMode = tp54Clean(body.deliveryMode, 40);
      const operatingMode = tp54Clean(body.operatingMode, 40);
      const serviceArea = tp54Clean(body.serviceArea, 180);
      const chargeBasis = tp54Clean(body.chargeBasis, 40);
      const rateFlexibility = tp54Clean(body.rateFlexibility, 40);
      const completionEvidence = tp54Clean(body.completionEvidence, 300);
      const estimatedDurationHours = Number(body.estimatedDurationHours || (Number(body.estimatedDurationMinutes || 0) / 60));
      const estimatedDurationMinutes = Math.round(estimatedDurationHours * 60);
      const availabilityMode = tp54ServiceMode(estimatedDurationHours);
      const serviceDiscountValue = rateFlexibility === 'discount' ? Number(body.serviceDiscountValue || body.discountValue || 0) : 0;

      if (!title) return res.status(400).json({ error: 'Enter the service title.' });
      if (!Number.isFinite(price) || price <= 0) return res.status(400).json({ error: 'Enter a valid starting charge.' });
      if (!TP54_SERVICE_CATEGORIES.has(serviceCategory)) return res.status(400).json({ error: 'Choose a valid service category.' });
      const allocation=await globalThis.__tp74Allocation(sellerPhone,body.serviceStreamIds);if(allocation.error)return res.status(400).json({error:allocation.error});
      const serviceLocationPin=tp72Pin(body.serviceLocationPin);
      const listingIssue=tp72DeliveryError(deliveryMode,operatingMode,!!serviceLocationPin);
      if(listingIssue)return res.status(400).json({error:listingIssue,code:'SERVICE_LISTING_INVALID'});
      if (!['per_hour', 'per_day', 'per_completion'].includes(chargeBasis)) return res.status(400).json({ error: 'Choose a valid charge basis.' });
      if (!['solid', 'discount', 'negotiable'].includes(rateFlexibility)) return res.status(400).json({ error: 'Choose valid service rate terms.' });
      if (rateFlexibility === 'discount' && (!Number.isFinite(serviceDiscountValue) || serviceDiscountValue <= 0 || serviceDiscountValue > 95)) {
        return res.status(400).json({ error: 'Service discount must be between 1 and 95 percent.' });
      }
      if (!Number.isFinite(estimatedDurationHours) || estimatedDurationHours < 0.25 || estimatedDurationHours > 720 || !availabilityMode) {
        return res.status(400).json({ error: 'Enter a valid estimated service duration.' });
      }
      if (!serviceArea) return res.status(400).json({ error: 'Enter the service location or coverage area.' });
      if (completionEvidence.length < 5) return res.status(400).json({ error: 'State how service completion will be confirmed.' });

      const rawUrls = Array.isArray(body.imageUrls) ? body.imageUrls.slice(0, 15) : [];
      if (body.imageUrl && !rawUrls.length) rawUrls.push(body.imageUrl);
      if (!rawUrls.length) return res.status(400).json({ error: 'Attach at least one service or work image.' });

      const cache = new Map();
      const convert = async (u) => {
        if (typeof u !== 'string' || !u) return '';
        if (!u.startsWith('data:')) return u;
        if (cache.has(u)) return cache.get(u);
        const saved = await persistImageDataUrl(u, {
          prefix: 'service',
          folder: `tutopay/catalogue/${String(sellerPhone || 'unknown').replace(/[^0-9A-Za-z_-]+/g, '-')}`,
        });
        cache.set(u, saved);
        return saved;
      };
      const imageUrls = (await Promise.all(rawUrls.map(convert))).filter(Boolean);
      if (!imageUrls.length) return res.status(400).json({ error: 'Could not save the selected service image(s).' });

      let itemNumber = String(nextItemNumber++);
      while (findItem(itemNumber)) itemNumber = String(nextItemNumber++);
      const now = nowIso();
      const pricingMode = rateFlexibility === 'negotiable' ? 'N' : (rateFlexibility === 'discount' ? 'SD' : 'fixed');
      const item = {
        id: uuid(),
        code: itemNumber,
        title,
        details,
        price: Number(price),
        sellerPhone,
        sellerDisplayName: tp54Clean(body.sellerDisplayName, 120),
        sellerBusinessName: tp54Clean(body.sellerBusinessName, 160),
        sellerAvatarUrl: tp54Clean(body.sellerAvatarUrl, 1000),
        listingType: 'service',
        condition: 'service',
        category: 'Tools & Services (repairs, plumbers, electricians)',
        availability: 'available',
        serviceCategory,
        deliveryMode,
        operatingMode,
        serviceLocationPin,
        serviceStreamIds:allocation.ids,
        serviceArea,
        chargeBasis,
        rateFlexibility,
        serviceDiscountValue: rateFlexibility === 'discount' ? serviceDiscountValue : 0,
        estimatedDurationHours,
        estimatedDurationMinutes,
        estimatedDuration: `${estimatedDurationHours} hour${estimatedDurationHours === 1 ? '' : 's'}`,
        availabilityMode,
        completionEvidence,
        imageUrl: imageUrls[0] || '',
        imageUrls,
        createdAt: now,
        updatedAt: now,
        serviceAvailability: {
          mode: availabilityMode,
          status: tp54ServiceInitialStatus(availabilityMode),
          paused: false,
          liveUntil: null,
          capacityUsed: 0,
          pendingEnquiries: 0,
          estimatedNextAvailableAt: null,
          updatedAt: now,
        },
      };

      const pricingBody = {
        pricingMode,
        mode: pricingMode,
        discountKind: 'percent',
        discountValue: rateFlexibility === 'discount' ? serviceDiscountValue : 0,
        dmpMinQty: 2,
        pricingNote: rateFlexibility === 'negotiable' ? 'Final service price is agreed in Requests & Replies.' : '',
      };
      try {
        if (typeof tpApplyPricingRulesToItem === 'function' && typeof tpPricingRulesFromBody === 'function') {
          tpApplyPricingRulesToItem(item, tpPricingRulesFromBody(pricingBody, Number(price)));
        } else {
          item.pricingMode = pricingMode;
          item.discountKind = pricingBody.discountKind;
          item.discountValue = pricingBody.discountValue;
          item.dmpMinQty = 2;
          item.pricingNote = pricingBody.pricingNote;
        }
      } catch (_) {
        item.pricingMode = pricingMode;
        item.discountKind = pricingBody.discountKind;
        item.discountValue = pricingBody.discountValue;
        item.dmpMinQty = 2;
        item.pricingNote = pricingBody.pricingNote;
      }

      items.push(item);
      try { if (typeof dbUpsertItem === 'function') await dbUpsertItem(item); } catch (e) {
        const failedIndex=items.indexOf(item);if(failedIndex>=0)items.splice(failedIndex,1);
        console.error('[tp54] dbUpsertItem failed:', e && e.message ? e.message : e);
        return res.status(500).json({ error: 'Service listing could not be persisted.' });
      }
      try { if (typeof logAudit === 'function') logAudit(req, 'service_listing_created_v054', { itemId: item.id, itemCode: item.code, serviceCategory, availabilityMode, rateFlexibility }); } catch (_) {}
      return res.status(201).json(tp72CatalogueItem(item));
    } catch (err) {
      console.error('[tp54] service listing error:', err);
      return res.status(500).json({ error: 'Service listing creation failed.' });
    }
  });

  console.log('[TutoPay] v0.54 Service Foundation addon loaded');
} catch (e) {
  console.error('[TutoPay] v0.54 Service Foundation addon failed:', e && e.message ? e.message : e);
}
/* =======================================================================
   TutoPay Next v0.55 — Service Enquiries & Provider Queue (append-only)
   -----------------------------------------------------------------------
   Requires the v0.54 Service Foundation addon to remain in server.js.

   Adds:
   - POST /api/services/:itemCode/availability
   - GET  /api/services/bookings
   - POST /api/services/:itemCode/bookings
   - POST /api/services/bookings/:id/respond
   - POST /api/services/bookings/:id/buyer-response

   Design:
   - Reuses the existing persisted `requests` JSON store for service bookings,
     avoiding a second database schema during the pilot.
   - Only the first 3 pending enquiries are visible to the provider.
   - A 24-hour provider response clock begins only when an enquiry enters
     that visible first-three queue.
   - v0.55 stops at `agreement_ready`; protected service payment is enabled
     in the next service phase.
   ======================================================================= */
try {
  const TP55_VISIBLE_QUEUE = 3;
  const TP55_RESPONSE_WINDOW_MS = 24 * 60 * 60 * 1000;

  function tp55NowIso() {
    try { if (typeof nowIso === 'function') return nowIso(); } catch (_) {}
    return new Date().toISOString();
  }
  function tp55Clean(v, max = 500) { return String(v == null ? '' : v).trim().slice(0, max); }
  function tp55Role(req) { return String(req && req.user ? req.user.role || '' : '').trim().toLowerCase(); }
  function tp55IsProviderRole(req) { return ['seller', 'service_provider', 'admin'].includes(tp55Role(req)); }
  function tp55Uuid() { try { if (typeof uuid === 'function') return uuid(); } catch (_) {} return `svc_${Date.now().toString(36)}_${Math.random().toString(36).slice(2)}`; }
  function tp55DateMs(v) { const n = Date.parse(String(v || '')); return Number.isFinite(n) ? n : 0; }
  function tp55IsService(item) { return !!item && (String(item.listingType || '').toLowerCase() === 'service' || String(item.condition || '').toLowerCase() === 'service'); }
  function tp55Item(key) {
    const k = String(key || '');
    let item = null;
    try { if (typeof findItem === 'function') item = findItem(k); } catch (_) {}
    if (!item) item = (Array.isArray(items) ? items : []).find(x => String(x.id || '') === k || String(x.code || x.itemCode || '') === k) || null;
    return item;
  }
  function tp55Bookings() { return (Array.isArray(requests) ? requests : []).filter(r => !!r && !!r.serviceBookingId); }
  function tp55PendingStatus(b) { return String(b && (b.serviceWorkflowStatus || b.status) || '').toLowerCase() === 'pending'; }
  function tp55PendingForProvider(phone) {
    return tp55Bookings().filter(b => String(b.providerPhone || b.toPhone || '') === String(phone || '') && tp55PendingStatus(b))
      .sort((a,b) => tp55DateMs(a.createdAt) - tp55DateMs(b.createdAt) || String(a.id).localeCompare(String(b.id)));
  }
  function tp55QueuePosition(b) {
    if (!b || !tp55PendingStatus(b)) return null;
    const q = tp55PendingForProvider(b.providerPhone || b.toPhone);
    const i = q.findIndex(x => String(x.id) === String(b.id));
    return i >= 0 ? i + 1 : null;
  }
  function tp55PersistRequest(b) {
    b.updatedAt = tp55NowIso();
    try { if (typeof dbUpsertRequest === 'function') dbUpsertRequest(b).catch(() => {}); } catch (_) {}
  }
  function tp55PersistItem(item) {
    item.updatedAt = tp55NowIso();
    try { if (typeof dbUpsertItem === 'function') dbUpsertItem(item).catch(() => {}); } catch (_) {}
  }
  function tp55Notify(phone, payload) {
    try { if (typeof createNotification === 'function') createNotification(phone, payload); } catch (_) {}
  }
  function tp55AllowedFulfilment(item) {
    const mode = String(item && item.deliveryMode || '').toLowerCase();
    if (mode === 'on_site') return ['client_location'];
    if (mode === 'remote') return ['remote'];
    if (mode === 'provider_location') return ['provider_location'];
    if (mode === 'hybrid') return ['client_location', 'remote', 'provider_location'];
    return ['client_location'];
  }
  function tp55AvailabilityMode(item) {
    const raw = String(item && (item.availabilityMode || (item.serviceAvailability && item.serviceAvailability.mode)) || '').toLowerCase();
    if (['instant','time_bound','scheduled'].includes(raw)) return raw;
    const h = Number(item && item.estimatedDurationHours || 0);
    return h > 0 && h <= 5 ? 'instant' : h <= 24 ? 'time_bound' : 'scheduled';
  }
  function tp55RefreshAvailability(item) {
    if (!item) return null;
    const mode = tp55AvailabilityMode(item), now = Date.now();
    const rec = item.serviceAvailability && typeof item.serviceAvailability === 'object' ? item.serviceAvailability : {};
    rec.mode = mode;
    rec.pendingEnquiries = tp55PendingForProvider(item.sellerPhone).filter(b => String(b.itemCode) === String(item.code)).length;
    rec.capacityUsed = Number(rec.capacityUsed || 0);
    if (rec.paused) rec.status = 'paused';
    else if (mode === 'instant') rec.status = rec.liveUntil && tp55DateMs(rec.liveUntil) > now ? 'live_green' : 'offline';
    else if (mode === 'time_bound') rec.status = 'time_bound';
    else rec.status = 'scheduled';
    rec.updatedAt = tp55NowIso();
    item.serviceAvailability = rec;
    return rec;
  }
  function tp55BookingView(b) {
    if (!b) return null;
    return {
      ...b,
      status: String(b.serviceWorkflowStatus || b.status || 'pending'),
      workflowStatus: String(b.serviceWorkflowStatus || b.status || 'pending'),
      buyerPhone: b.buyerPhone || b.fromPhone,
      providerPhone: b.providerPhone || b.toPhone,
      queuePosition: tp55QueuePosition(b),
    };
  }
  function tp55StartVisibleReviewWindows(providerPhone) {
    // Time out visible enquiries whose 24-hour clock has expired, then let the
    // next queue entries move into the first three and start their own clock.
    let guard = 0, changed = true;
    while (changed && guard++ < 10) {
      changed = false;
      const visible = tp55PendingForProvider(providerPhone).slice(0, TP55_VISIBLE_QUEUE);
      const now = Date.now();
      for (const b of visible) {
        if (!b.reviewWindowStartedAt) {
          b.reviewWindowStartedAt = tp55NowIso();
          b.responseDueAt = new Date(now + TP55_RESPONSE_WINDOW_MS).toISOString();
          tp55PersistRequest(b);
        }
        if (b.responseDueAt && tp55DateMs(b.responseDueAt) <= now) {
          b.status = 'timed_out';
          b.serviceWorkflowStatus = 'timed_out';
          b.timedOutAt = tp55NowIso();
          b.responseDueAt = null;
          tp55PersistRequest(b);
          tp55Notify(b.buyerPhone || b.fromPhone, {
            type:'service_enquiry_timed_out', title:'Service enquiry timed out',
            message:`The provider did not respond to ${b.itemTitle || 'your service enquiry'} within the active review window.`,
            requestId:b.id, itemCode:b.itemCode
          });
          changed = true;
        }
      }
    }
    // Ensure the final current first-three entries have active response windows.
    const now = Date.now();
    for (const b of tp55PendingForProvider(providerPhone).slice(0, TP55_VISIBLE_QUEUE)) {
      if (!b.reviewWindowStartedAt) {
        b.reviewWindowStartedAt = tp55NowIso();
        b.responseDueAt = new Date(now + TP55_RESPONSE_WINDOW_MS).toISOString();
        tp55PersistRequest(b);
      }
    }
  }

  app.get('/api/tp55/service-engine', (req,res) => res.json({
    ok:true, version:'0.55', enquiryQueue:true, visibleProviderQueue:TP55_VISIBLE_QUEUE,
    providerResponseWindowHours:24, paymentEnabled:false
  }));

  app.post('/api/services/:itemCode/availability', requireAuth, async (req,res) => {
    const item = tp55Item(req.params.itemCode);
    if (!tp55IsService(item)) return res.status(404).json({error:'Service listing not found.'});
    if (!tp55IsProviderRole(req) || (tp55Role(req) !== 'admin' && String(req.user.phone) !== String(item.sellerPhone))) {
      return res.status(403).json({error:'Only this service provider can change availability.'});
    }
    const action = String(req.body && req.body.action || '').toLowerCase();
    const mode = tp55AvailabilityMode(item);
    const rec = item.serviceAvailability && typeof item.serviceAvailability === 'object' ? item.serviceAvailability : {};
    if (action === 'pause') {
      rec.paused = true;
    } else if (action === 'resume') {
      rec.paused = false;
      if (mode === 'instant' && (!rec.liveUntil || tp55DateMs(rec.liveUntil) <= Date.now())) {
        item.serviceAvailability = rec; tp55RefreshAvailability(item); tp55PersistItem(item);
        return res.status(409).json({error:'This Instant service has no active live window. Choose Go Live and select a duration.'});
      }
    } else if (action === 'go_live') {
      if (mode !== 'instant') return res.status(400).json({error:'Go Live is only used for Instant services (1–5 hours).'});
      const hours = Number(req.body && req.body.liveHours);
      if (![1,2,4,8].includes(hours)) return res.status(400).json({error:'Choose a live duration of 1, 2, 4 or 8 hours.'});
      rec.paused = false;
      rec.liveUntil = new Date(Date.now() + hours * 60 * 60 * 1000).toISOString();
    } else return res.status(400).json({error:'Choose go_live, pause or resume.'});
    item.serviceAvailability = rec;
    const availability = tp55RefreshAvailability(item);
    tp55PersistItem(item);
    try { if (typeof logAudit === 'function') logAudit(req,'service_availability_v055',{itemCode:item.code,action,status:availability.status}); } catch (_) {}
    return res.json({ok:true,availability});
  });

  app.get('/api/services/bookings', requireAuth, (req,res) => {
    const role = tp55Role(req), phone = String(req.user && req.user.phone || '');
    // Start/advance provider review windows before filtering the visible queue.
    if (['seller','service_provider'].includes(role)) tp55StartVisibleReviewWindows(phone);
    else {
      // Buyer reads should still prune any queues their bookings belong to.
      const providers = new Set(tp55Bookings().filter(b => String(b.buyerPhone || b.fromPhone) === phone).map(b => String(b.providerPhone || b.toPhone || '')));
      for (const p of providers) if (p) tp55StartVisibleReviewWindows(p);
    }
    let mine = [];
    if (role === 'admin') mine = tp55Bookings();
    else if (['seller','service_provider'].includes(role)) {
      const visible = new Set(tp55PendingForProvider(phone).slice(0,TP55_VISIBLE_QUEUE).map(b => String(b.id)));
      mine = tp55Bookings().filter(b => String(b.providerPhone || b.toPhone) === phone && (!tp55PendingStatus(b) || visible.has(String(b.id))));
    } else mine = tp55Bookings().filter(b => String(b.buyerPhone || b.fromPhone) === phone);
    const out = mine.map(tp55BookingView).sort((a,b) => tp55DateMs(b.updatedAt || b.createdAt) - tp55DateMs(a.updatedAt || a.createdAt));
    return res.json({ok:true,bookings:out.slice(0,250)});
  });

  app.post('/api/services/:itemCode/bookings', requireAuth, (req,res) => {
    const role = tp55Role(req);
    if (!['buyer','admin'].includes(role)) return res.status(403).json({error:'Only buyers can request a service.'});
    const item = tp55Item(req.params.itemCode);
    if (!tp55IsService(item)||item.archivedAt) return res.status(404).json({error:'Service listing not found.'});
    if(tp72ListingIssue(item))return res.status(409).json({error:'This service is temporarily unavailable while the provider corrects its delivery settings.',code:'SERVICE_LISTING_INVALID'});
    if (tp75SameAccount(req.user.phone,item.sellerPhone)) return res.status(400).json({error:'You cannot request your own service listing.'});
    tp55RefreshAvailability(item);
    const av = item.serviceAvailability || {}, mode = tp55AvailabilityMode(item), st = String(av.status || '').toLowerCase();
    if (av.paused || st === 'paused') return res.status(409).json({error:'This service is currently paused.'});
    if (mode === 'instant' && !['live_green','live_amber'].includes(st)) return res.status(409).json({error:'This Instant service is currently offline. The provider must Go Live first.'});

    const neededAt = tp55Clean(req.body && req.body.neededAt, 80), location = tp55Clean(req.body && req.body.location, 180), scope = tp55Clean(req.body && req.body.scope, 600);
    if (!neededAt || !tp55DateMs(neededAt) || tp55DateMs(neededAt) <= Date.now()) return res.status(400).json({error:'Choose a valid future service date and time.'});
    if (!location) return res.status(400).json({error:'Enter the service location or meeting point.'});
    if (scope.length < 10) return res.status(400).json({error:'Describe the required service a little more clearly.'});

    const id = tp55Uuid(), now = tp55NowIso(), durationMinutes = Math.max(15, Number(item.estimatedDurationMinutes || Math.round(Number(item.estimatedDurationHours || 1) * 60) || 60));
    const booking = {
      id, serviceBookingId:id, requestType:'service', listingType:'service',
      fromPhone:String(req.user.phone), buyerPhone:String(req.user.phone),
      toPhone:String(item.sellerPhone), providerPhone:String(item.sellerPhone),
      itemCode:String(item.code || item.id), itemTitle:item.title || 'Service',
      itemSnapshot:{
        id:item.id, code:item.code, title:item.title, price:item.price, imageUrl:item.imageUrl,
        imageUrls:Array.isArray(item.imageUrls)?item.imageUrls:[], listingType:'service',
        serviceCategory:item.serviceCategory, deliveryMode:item.deliveryMode, operatingMode:item.operatingMode,
        serviceArea:item.serviceArea, chargeBasis:item.chargeBasis, rateFlexibility:item.rateFlexibility,
        estimatedDurationMinutes:durationMinutes, completionEvidence:item.completionEvidence,
        sellerPhone:item.sellerPhone, sellerDisplayName:item.sellerDisplayName, sellerBusinessName:item.sellerBusinessName
      },
      neededAt, location, scope, durationMinutes, durationHours:durationMinutes/60,
      availabilityMode:mode, allowedFulfilmentMethods:tp55AllowedFulfilment(item),
      fulfilmentMethod:null, status:'pending', serviceWorkflowStatus:'pending',
      reviewWindowStartedAt:null, responseDueAt:null, timedOutAt:null,
      proposedStartAt:null, agreedPrice:null, providerNote:'', agreedAt:null,
      createdAt:now, updatedAt:now,
      history:[{at:now,actor:'buyer',action:'service_enquiry_sent'}]
    };
    requests.push(booking);
    tp55PersistRequest(booking);
    tp55StartVisibleReviewWindows(item.sellerPhone);
    tp55RefreshAvailability(item); tp55PersistItem(item);
    tp55Notify(item.sellerPhone, {type:'service_enquiry',title:'New service enquiry',message:`A buyer requested ${item.title || 'your service'}.`,requestId:id,itemCode:item.code});
    try { if (typeof logAudit === 'function') logAudit(req,'service_enquiry_created_v055',{bookingId:id,itemCode:item.code,providerPhone:item.sellerPhone}); } catch (_) {}
    return res.status(201).json({ok:true,booking:tp55BookingView(booking),availability:item.serviceAvailability});
  });

  app.post('/api/services/bookings/:id/respond', requireAuth, (req,res) => {
    const b = tp55Bookings().find(x => String(x.id) === String(req.params.id));
    if (!b) return res.status(404).json({error:'Service enquiry not found.'});
    if (!tp55IsProviderRole(req) || (tp55Role(req) !== 'admin' && String(req.user.phone) !== String(b.providerPhone || b.toPhone))) {
      return res.status(403).json({error:'Only this service provider can respond.'});
    }
    tp55StartVisibleReviewWindows(b.providerPhone || b.toPhone);
    if (!tp55PendingStatus(b)) return res.status(409).json({error:'This enquiry is no longer awaiting a provider response.'});
    const pos = tp55QueuePosition(b);
    if (!pos || pos > TP55_VISIBLE_QUEUE) return res.status(409).json({error:'Only the first three enquiries in the provider queue can be reviewed.'});
    if (b.responseDueAt && tp55DateMs(b.responseDueAt) <= Date.now()) return res.status(409).json({error:'This enquiry response window has expired.'});

    const action = String(req.body && req.body.action || '').toLowerCase(), note = tp55Clean(req.body && req.body.note,300), now = tp55NowIso();
    if (action === 'decline') {
      if (note.length < 3) return res.status(400).json({error:'Enter a clear reason for declining.'});
      b.status = 'declined'; b.serviceWorkflowStatus = 'declined'; b.providerNote = note; b.responseDueAt = null;
      b.history = Array.isArray(b.history) ? b.history : []; b.history.push({at:now,actor:'provider',action:'declined',note});
    } else if (action === 'accept' || action === 'revise') {
      const proposedStartAt = tp55Clean(req.body && req.body.proposedStartAt,80), price = Number(req.body && req.body.agreedPrice);
      const durationMinutes = Number(req.body && (req.body.durationMinutes || (Number(req.body.durationHours || 0) * 60)) || b.durationMinutes || 60);
      if (!proposedStartAt || !tp55DateMs(proposedStartAt) || tp55DateMs(proposedStartAt) <= Date.now()) return res.status(400).json({error:'Choose a valid future service date and time.'});
      if (!Number.isFinite(price) || price <= 0) return res.status(400).json({error:'Enter a valid service price greater than zero.'});
      if (!Number.isFinite(durationMinutes) || durationMinutes < 15 || durationMinutes > 43200) return res.status(400).json({error:'Enter a valid estimated service duration.'});
      if (note.length < 3) return res.status(400).json({error:'Enter a short message for the potential client.'});
      b.proposedStartAt = proposedStartAt; b.agreedPrice = Number(price.toFixed(2)); b.durationMinutes = Math.round(durationMinutes); b.durationHours = b.durationMinutes/60; b.providerNote = note;
      b.status = 'awaiting_buyer'; b.serviceWorkflowStatus = 'awaiting_buyer'; b.responseDueAt = null;
      b.history = Array.isArray(b.history) ? b.history : []; b.history.push({at:now,actor:'provider',action:'proposal_sent',price:b.agreedPrice,proposedStartAt,note});
    } else return res.status(400).json({error:'Choose accept, revise or decline.'});
    b.updatedAt = now; tp55PersistRequest(b);
    tp55StartVisibleReviewWindows(b.providerPhone || b.toPhone);
    const item = tp55Item(b.itemCode); if (item) { tp55RefreshAvailability(item); tp55PersistItem(item); }
    tp55Notify(b.buyerPhone || b.fromPhone, {type:'service_provider_response',title:action==='decline'?'Service enquiry declined':'Provider proposed service terms',message:action==='decline'?note:`${b.itemTitle || 'Service'} · K${b.agreedPrice}`,requestId:b.id,itemCode:b.itemCode});
    return res.json({ok:true,booking:tp55BookingView(b),availability:item?item.serviceAvailability:null});
  });

  app.post('/api/services/bookings/:id/buyer-response', requireAuth, (req,res) => {
    const b = tp55Bookings().find(x => String(x.id) === String(req.params.id));
    if (!b) return res.status(404).json({error:'Service enquiry not found.'});
    if (tp55Role(req) !== 'admin' && (tp55Role(req) !== 'buyer' || String(req.user.phone) !== String(b.buyerPhone || b.fromPhone))) return res.status(403).json({error:'Only the requesting buyer can respond.'});
    if (String(b.serviceWorkflowStatus || b.status).toLowerCase() !== 'awaiting_buyer') return res.status(409).json({error:'This service proposal is not awaiting buyer review.'});
    const action = String(req.body && req.body.action || '').toLowerCase(), now = tp55NowIso();
    if (action === 'accept') {
      const requestedMethod = tp55Clean(req.body && req.body.fulfilmentMethod,60), allowed = Array.isArray(b.allowedFulfilmentMethods) ? b.allowedFulfilmentMethods : [];
      if (requestedMethod && allowed.length && !allowed.includes(requestedMethod)) return res.status(400).json({error:'Choose a valid service fulfilment method.'});
      b.fulfilmentMethod = requestedMethod || allowed[0] || null;
      b.status = 'agreement_ready'; b.serviceWorkflowStatus = 'agreement_ready'; b.agreedAt = now;
      b.history = Array.isArray(b.history) ? b.history : []; b.history.push({at:now,actor:'buyer',action:'proposal_accepted',fulfilmentMethod:b.fulfilmentMethod});
    } else if (action === 'decline') {
      b.status = 'cancelled'; b.serviceWorkflowStatus = 'cancelled';
      b.history = Array.isArray(b.history) ? b.history : []; b.history.push({at:now,actor:'buyer',action:'proposal_declined'});
    } else return res.status(400).json({error:'Choose accept or decline.'});
    b.updatedAt = now; tp55PersistRequest(b);
    const item = tp55Item(b.itemCode); if (item) { tp55RefreshAvailability(item); tp55PersistItem(item); }
    tp55Notify(b.providerPhone || b.toPhone, {type:'service_buyer_response',title:action==='accept'?'Buyer accepted service terms':'Buyer declined service terms',message:b.itemTitle || 'Service booking',requestId:b.id,itemCode:b.itemCode});
    return res.json({ok:true,booking:tp55BookingView(b),availability:item?item.serviceAvailability:null,paymentEnabled:false});
  });

  console.log('[TutoPay] v0.55 Service Enquiries & Provider Queue addon loaded');
} catch (e) {
  console.error('[TutoPay] v0.55 Service Enquiries addon failed:', e && e.message ? e.message : e);
}
/* =======================================================================
   TutoPay Next v0.59 — Service Agreement -> Protected Payment (append-only)
   -----------------------------------------------------------------------
   Requires the existing v0.54 Service Foundation and v0.55 Service
   Enquiries & Provider Queue addons to remain in server.js.

   Adds:
   - POST /api/services/bookings/:id/payment-transaction
   - POST /api/services/bookings/:id/payment-sync
   - GET  /api/tp59/service-payment-health

   Design:
   - The server, not the browser, supplies the agreed service amount/provider.
   - Reuses TutoPay's existing transaction + /pay rails.
   - Links each service transaction permanently to serviceBookingId.
   - Payment confirmation promotes payment_pending -> booked.
   ======================================================================= */
try {
  function tp59NowIso(){ try { if (typeof nowIso === 'function') return nowIso(); } catch(_) {} return new Date().toISOString(); }
  function tp59Role(req){ return String(req && req.user ? req.user.role || '' : '').trim().toLowerCase(); }
  function tp59Booking(id){
    const key=String(id||'');
    return (Array.isArray(requests)?requests:[]).find(r=>r && (String(r.serviceBookingId||'')===key || (!!r.serviceBookingId && String(r.id||'')===key))) || null;
  }
  function tp59Status(b){ return String(b && (b.serviceWorkflowStatus || b.status) || '').trim().toLowerCase(); }
  function tp59Item(code){
    const key=String(code||''); let item=null;
    try { if(typeof findItem==='function') item=findItem(key); } catch(_) {}
    if(!item) item=(Array.isArray(items)?items:[]).find(x=>String(x.id||'')===key||String(x.code||x.itemCode||'')===key)||null;
    return item;
  }
  function tp59PersistBooking(b){ b.updatedAt=tp59NowIso(); try{ if(typeof dbUpsertRequest==='function') dbUpsertRequest(b).catch(()=>{}); }catch(_){} }
  function tp59PersistTx(tx){ try{ if(typeof dbUpsertTransaction==='function') dbUpsertTransaction(tx).catch(()=>{}); }catch(_){} }
  function tp59Notify(phone,payload){ try{ if(typeof createNotification==='function') createNotification(phone,payload); }catch(_){} }
  function tp59View(b){
    return {...b,
      id:String(b.serviceBookingId||b.id||''),
      serviceBookingId:String(b.serviceBookingId||b.id||''),
      buyerPhone:b.buyerPhone||b.fromPhone,
      providerPhone:b.providerPhone||b.toPhone,
      status:String(b.serviceWorkflowStatus||b.status||''),
      workflowStatus:String(b.serviceWorkflowStatus||b.status||'')
    };
  }
  function tp59ExistingTx(b){
    const bid=String(b && (b.serviceBookingId||b.id)||'');
    return (Array.isArray(transactions)?transactions:[]).find(tx=>tx &&
      (String(tx.serviceBookingId||tx.requestedServiceBookingId||'')===bid || (b.transactionId && String(tx.id)===String(b.transactionId))) &&
      !['cancelled','canceled','refunded','failed'].includes(String(tx.status||'').toLowerCase())) || null;
  }
  function tp59AllowedMethods(b,item){
    const fromBooking=Array.isArray(b.allowedFulfilmentMethods)?b.allowedFulfilmentMethods.filter(Boolean):[];
    if(fromBooking.length) return fromBooking;
    const mode=String(item && item.deliveryMode || '').toLowerCase();
    if(mode==='remote')return['remote'];
    if(mode==='provider_location')return['provider_location'];
    if(mode==='hybrid')return['client_location','remote','provider_location'];
    return['client_location'];
  }

  app.get('/api/tp59/service-payment-health',(req,res)=>res.json({ok:true,version:'0.59',servicePayment:true,usesExistingPaymentRail:true}));

  app.post('/api/services/bookings/:id/payment-transaction', requireAuth, idempotencyMiddleware, async (req,res)=>{
    const b=tp59Booking(req.params.id);
    if(!b)return res.status(404).json({error:'Service agreement not found.'});
    const role=tp59Role(req), buyer=String(b.buyerPhone||b.fromPhone||''), provider=String(b.providerPhone||b.toPhone||'');
    if(role!=='admin' && (role!=='buyer' || String(req.user.phone)!==buyer)) return res.status(403).json({error:'Only the buyer who accepted these service terms can create the protected payment.'});

    const existing=tp59ExistingTx(b);
    if(existing){
      if(!b.transactionId)b.transactionId=existing.id;
      if(tp59Status(b)==='agreement_ready'){b.status='payment_pending';b.serviceWorkflowStatus='payment_pending';tp59PersistBooking(b);}
      return res.json({ok:true,reused:true,transaction:existing,booking:tp59View(b)});
    }
    if(tp59Status(b)!=='agreement_ready') return res.status(409).json({error:'This service request is not an accepted unpaid agreement.'});

    const amount=Number(b.agreedPrice||0);
    if(!Number.isFinite(amount)||amount<=0)return res.status(400).json({error:'The accepted service agreement has no valid payment amount.'});
    const item=tp59Item(b.itemCode);
    if(!item)return res.status(404).json({error:'The service listing linked to this agreement could not be found.'});
    if(String(item.sellerPhone||provider)!==provider)return res.status(409).json({error:'The service provider no longer matches the accepted agreement.'});

    const allowed=tp59AllowedMethods(b,item), requested=String(req.body&&req.body.fulfilmentMethod||b.fulfilmentMethod||'').trim();
    const method=requested||allowed[0]||'client_location';
    if(allowed.length&&!allowed.includes(method))return res.status(400).json({error:'Choose a valid agreed service fulfilment method.'});

    // Apply the same KYC amount controls used by ordinary TutoPay transactions.
    try{
      const buyerUser=findUserByPhone(req.user.phone)||{kycLevel:req.user.kycLevel,kycStatus:req.user.kycStatus};
      ensureUserKycDefaults(buyerUser);
      const kycLevel=tp76Kyc(buyerUser,tp76Role(req)), limits=KYC_LIMITS[kycLevel]||KYC_LIMITS.basic;
      if(amount>limits.maxPerTx)return res.status(400).json({error:`Amount exceeds your per-transaction limit for your KYC level (${limits.maxPerTx} ZMW).`});
      const today=new Date().toISOString().slice(0,10);
      const todayTotal=(Array.isArray(transactions)?transactions:[]).filter(t=>t.fromPhone===req.user.phone&&typeof t.amount==='number'&&t.createdAt&&t.createdAt.startsWith(today)).reduce((sum,t)=>sum+t.amount,0);
      if(todayTotal+amount>limits.maxDaily)return res.status(400).json({error:`This payment would exceed your daily limit for your KYC level (${limits.maxDaily} ZMW total per day).`});
    }catch(e){
      console.error('[TutoPay v0.59] service KYC validation failed:',e&&e.message?e.message:e);
      return res.status(500).json({error:'Could not validate payment limits for this service transaction.'});
    }

    const tx={
      id:uuid(),
      fromPhone:buyer,
      toPhone:provider,
      itemCode:String(b.itemCode||item.code||item.id),
      itemTitle:b.itemTitle||item.title||'Service',
      serviceTitle:b.itemTitle||item.title||'Service',
      amount:Number(amount.toFixed(2)),
      deliveryMethod:'service_fulfilment',
      deliveryPoint:b.location||'',
      liveLocation:null,
      status:'pending_payment',
      createdAt:tp59NowIso(),
      paymentProvider:PAYMENTS_MODE,
      paymentStatus:'unpaid',
      paymentRef:null,
      paidAt:null,
      holdDurationHours:0,
      holdExpiresAt:null,
      holdStartedAt:null,
      transitStartedAt:null,
      completedAt:null,
      disputeActive:false,
      dispute:null,
      disputeDocs:[],
      serviceBookingId:String(b.serviceBookingId||b.id),
      requestedServiceBookingId:String(b.serviceBookingId||b.id),
      serviceFulfilmentMethod:method,
      serviceFulfilmentStatus:'payment_pending',
      serviceStartAt:b.proposedStartAt||b.neededAt||null,
      serviceDurationMinutes:Number(b.durationMinutes||Math.round(Number(b.durationHours||1)*60)||60),
      itemSnapshot:{
        ...(b.itemSnapshot||{}),
        code:item.code,
        title:item.title,
        price:item.price,
        listingType:'service',
        serviceCategory:item.serviceCategory,
        deliveryMode:item.deliveryMode,
        chargeBasis:item.chargeBasis,
        completionEvidence:item.completionEvidence,
        imageUrl:item.imageUrl||'',
        imageUrls:Array.isArray(item.imageUrls)?item.imageUrls:(item.imageUrl?[item.imageUrl]:[])
      }
    };
    try{ if(typeof ensureTxReconDefaults==='function')ensureTxReconDefaults(tx); }catch(_){}
    transactions.push(tx); tp59PersistTx(tx);

    b.fulfilmentMethod=method;
    b.status='payment_pending'; b.serviceWorkflowStatus='payment_pending';
    b.transactionId=tx.id; b.paymentStartedAt=tp59NowIso();
    b.history=Array.isArray(b.history)?b.history:[];
    b.history.push({at:b.paymentStartedAt,actor:'buyer',action:'protected_payment_created',transactionId:tx.id,amount:tx.amount});
    tp59PersistBooking(b);

    try{ if(typeof logAudit==='function')logAudit(req,'service_protected_transaction_created_v059',{bookingId:b.serviceBookingId||b.id,txId:tx.id,amount:tx.amount,providerPhone:provider}); }catch(_){}
    tp59Notify(provider,{type:'service_payment_started',title:'Buyer started protected payment',message:`Protected payment for ${b.itemTitle||'the service'} is awaiting confirmation.`,requestId:b.serviceBookingId||b.id,txId:tx.id,itemCode:b.itemCode});
    return res.status(201).json({ok:true,transaction:tx,booking:tp59View(b)});
  });

  // v0.67: payment sync reads the canonical Classic booking; never reset a started service to booked.
  app.post('/api/services/bookings/:id/payment-sync', requireAuth, async (req,res)=>{
    const e=globalThis.__tp65ClassicEngine;
    if(!e)return res.status(503).json({error:'Service scheduling is unavailable.'});
    try{await e.load();e.prune();}catch(err){return res.status(503).json({error:'Could not synchronize the service schedule.'});}
    const b=e.bookings.find(x=>String(x.id)===String(req.params.id));
    if(!b)return res.status(404).json({error:'Canonical service booking not found.'});
    if(req.user.role!=='admin'&&!tpRequestPhoneMatches(req.user.phone,b.buyerPhone)&&!tpRequestPhoneMatches(req.user.phone,b.providerPhone))return res.status(403).json({error:'You are not part of this service booking.'});
    const tx=transactions.find(t=>String(t.id)===String(b.transactionId||'')&&String(t.serviceBookingId)===String(b.id));
    if(b.servicePaymentReviewRequired||['payment_window_expired','rescheduled','payment_review','reschedule_required_payment'].includes(String(b.status||'').toLowerCase()))return res.status(409).json({error:'This reservation was released or requires payment review.'});
    if(!tx)return res.status(404).json({error:'Protected service transaction not found.'});
    if(req.body?.transactionId&&String(req.body.transactionId)!==String(tx.id))return res.status(409).json({error:'This is not the active transaction for this booking.'});
    return res.json({ok:true,paid:String(tx.paymentStatus||'').toLowerCase()==='paid',transaction:{...tx,serviceDelivery:globalThis.__tp68DeliveryView(tx)},booking:{...b,serviceBookingId:b.id,workflowStatus:b.status,serviceWorkflowStatus:b.status}});
  });

  console.log('[TutoPay] v0.59 Service Protected Payment addon loaded');
} catch(e) {
  console.error('[TutoPay] v0.59 Service Protected Payment addon failed:',e&&e.message?e.message:e);
}
/* =======================================================================
   TutoPay Next v0.60 — Service Payment Agreement Amount Repair (append-only)
   -----------------------------------------------------------------------
   Keep the existing v0.54, v0.55 and v0.59 service patches in server.js.

   Adds:
   - POST /api/services/bookings/:id/payment-prepare-v060
   - GET  /api/tp60/service-payment-health

   Why this exists:
   Some accepted service agreements can be represented in more than one
   request/service shape. v0.59 expected the accepted amount only at the
   top-level `agreedPrice`. v0.60 resolves the authoritative accepted amount
   from the persisted provider proposal/history and normalizes all matching
   records before the existing v0.59 transaction route runs.

   Security:
   - The browser-supplied displayedAmount is never used as the payment amount.
   - The amount must be recoverable from server-side accepted agreement data.
   - Catalogue/listing price is deliberately NOT used as a fallback.
   ======================================================================= */
try {
  function tp60NowIso(){ try { if(typeof nowIso==='function') return nowIso(); } catch(_) {} return new Date().toISOString(); }
  function tp60Role(req){ return String(req&&req.user?req.user.role||'':'').trim().toLowerCase(); }
  function tp60Money(v){
    if(v==null||v==='')return 0;
    const n=Number(String(v).replace(/[^0-9.-]/g,''));
    return Number.isFinite(n)&&n>0?Number(n.toFixed(2)):0;
  }
  function tp60Matches(id){
    const key=String(id||'');
    return (Array.isArray(requests)?requests:[]).filter(r=>r && (
      String(r.id||'')===key ||
      String(r.serviceBookingId||'')===key ||
      String(r.bookingId||'')===key
    ));
  }
  function tp60Status(b){ return String(b&&(b.serviceWorkflowStatus||b.workflowStatus||b.status)||'').trim().toLowerCase(); }
  function tp60Accepted(b){
    const st=tp60Status(b);
    if(['agreement_ready','accepted','agreed','service_agreement_ready'].includes(st))return true;
    const h=Array.isArray(b&&b.history)?b.history:[];
    let accepted=false;
    for(const row of h){
      const a=String(row&&(row.action||row.type)||'').toLowerCase();
      if(['proposal_accepted','buyer_accepted','terms_accepted','service_terms_accepted'].includes(a))accepted=true;
      if(['proposal_declined','buyer_declined','cancelled','canceled'].includes(a))accepted=false;
    }
    return accepted;
  }
  function tp60ProposalAmount(b){
    const h=Array.isArray(b&&b.history)?b.history:[];
    for(let i=h.length-1;i>=0;i--){
      const row=h[i]||{}, action=String(row.action||row.type||'').toLowerCase();
      if(['proposal_sent','provider_proposal','service_terms_proposed','terms_proposed'].includes(action)){
        const n=tp60Money(row.price??row.agreedPrice??row.amount??row.paymentAmount);
        if(n>0)return n;
      }
    }
    return 0;
  }
  function tp60AgreementAmount(b){
    const proposal=tp60ProposalAmount(b);
    if(proposal>0)return proposal;
    const candidates=[
      b&&b.agreedPrice,
      b&&b.agreedAmount,
      b&&b.paymentAmount,
      b&&b.acceptedAmount,
      b&&b.providerProposal&&b.providerProposal.price,
      b&&b.proposal&&b.proposal.price,
      b&&b.reply&&b.reply.price,
      b&&b.serviceTerms&&b.serviceTerms.price,
      b&&b.agreement&&b.agreement.price
    ];
    for(const v of candidates){ const n=tp60Money(v); if(n>0)return n; }
    return 0;
  }
  function tp60Persist(r){
    r.updatedAt=tp60NowIso();
    try{ if(typeof dbUpsertRequest==='function') dbUpsertRequest(r).catch(()=>{}); }catch(_){}
  }
  function tp60View(b,amount){
    return {...b,
      id:String(b.serviceBookingId||b.bookingId||b.id||''),
      serviceBookingId:String(b.serviceBookingId||b.bookingId||b.id||''),
      buyerPhone:b.buyerPhone||b.fromPhone||'',
      providerPhone:b.providerPhone||b.toPhone||'',
      status:String(b.serviceWorkflowStatus||b.workflowStatus||b.status||''),
      workflowStatus:String(b.serviceWorkflowStatus||b.workflowStatus||b.status||''),
      agreedPrice:amount,
      agreedAmount:amount
    };
  }

  app.get('/api/tp60/service-payment-health',(req,res)=>res.json({ok:true,version:'0.60',agreementAmountRepair:true}));

  app.post('/api/services/bookings/:id/payment-prepare-v060', requireAuth, async (req,res)=>{
    const matches=tp60Matches(req.params.id);
    if(!matches.length)return res.status(404).json({error:'Service agreement not found.'});

    const accepted=matches.filter(tp60Accepted);
    const pool=accepted.length?accepted:matches;
    const canonical=pool.slice().sort((a,b)=>{
      const aa=tp60AgreementAmount(a)>0?1:0, ba=tp60AgreementAmount(b)>0?1:0;
      if(aa!==ba)return ba-aa;
      return Date.parse(b.updatedAt||b.agreedAt||b.createdAt||0)-Date.parse(a.updatedAt||a.agreedAt||a.createdAt||0);
    })[0];

    if(!tp60Accepted(canonical))return res.status(409).json({error:'This service request is not an accepted unpaid agreement.'});

    const role=tp60Role(req), buyer=String(canonical.buyerPhone||canonical.fromPhone||'');
    if(role!=='admin' && (role!=='buyer' || String(req.user.phone||'')!==buyer))return res.status(403).json({error:'Only the buyer who accepted these service terms can prepare the protected payment.'});

    let amount=0;
    for(const r of pool){ amount=tp60AgreementAmount(r); if(amount>0)break; }
    if(amount<=0){
      // Last chance: inspect every matching representation, but still never use catalogue price.
      for(const r of matches){ amount=tp60AgreementAmount(r); if(amount>0)break; }
    }
    if(amount<=0)return res.status(400).json({error:'The accepted service agreement has no recoverable payment amount. Ask the provider to resend the service terms.'});

    const bookingId=String(canonical.serviceBookingId||canonical.bookingId||canonical.id||req.params.id);
    const provider=String(canonical.providerPhone||canonical.toPhone||'');
    const itemCode=String(canonical.itemCode||canonical.itemSnapshot?.code||'');

    // Normalize every server-side representation of this same accepted agreement.
    for(const r of matches){
      r.serviceBookingId=String(r.serviceBookingId||bookingId);
      r.buyerPhone=r.buyerPhone||r.fromPhone||buyer;
      r.providerPhone=r.providerPhone||r.toPhone||provider;
      if(!r.fromPhone)r.fromPhone=r.buyerPhone;
      if(!r.toPhone)r.toPhone=r.providerPhone;
      if(!r.itemCode&&itemCode)r.itemCode=itemCode;
      r.agreedPrice=amount;
      r.agreedAmount=amount;
      if(tp60Accepted(r)){
        r.status='agreement_ready';
        r.serviceWorkflowStatus='agreement_ready';
      }
      tp60Persist(r);
    }

    try{ if(typeof logAudit==='function')logAudit(req,'service_payment_amount_normalized_v060',{bookingId,amount,representations:matches.length}); }catch(_){}

    const repaired=matches.find(r=>String(r.id||'')===String(req.params.id)) || matches.find(r=>String(r.serviceBookingId||'')===bookingId) || canonical;
    return res.json({ok:true,version:'0.60',agreedPrice:amount,booking:tp60View(repaired,amount)});
  });

  console.log('[TutoPay] v0.60 Service Payment Agreement Amount Repair loaded');
} catch (e) {
  console.error('[TutoPay] v0.60 Service Payment Amount Repair failed:', e&&e.message?e.message:e);
}
/* =======================================================================
   TutoPay Next v0.61 — Service Payment Fulfilment Normalization (append-only)
   -----------------------------------------------------------------------
   Keep v0.54, v0.55, v0.59 and v0.60 patches in server.js.

   Adds:
   - POST /api/services/bookings/:id/payment-prepare-v061
   - GET  /api/tp61/service-payment-health

   Purpose:
   Older/newer service records can use equivalent fulfilment labels such as
   `on_site` and `client_location`. v0.59 validates the values literally.
   This preflight canonicalizes the agreement immediately before the existing
   protected-payment route runs.
   ======================================================================= */
try {
  function tp61NowIso(){ try { if(typeof nowIso==='function')return nowIso(); } catch(_){} return new Date().toISOString(); }
  function tp61Role(req){ return String(req&&req.user?req.user.role||'':'').trim().toLowerCase(); }
  function tp61Method(v){
    const s=String(v||'').trim().toLowerCase().replace(/[\s-]+/g,'_');
    if(['on_site','onsite','client_location','client_site','customer_location','buyer_location','at_client','at_client_location'].includes(s))return'client_location';
    if(['remote','online','remote_online','remote_or_online','virtual'].includes(s))return'remote';
    if(['provider_location','provider_site','at_provider','at_provider_location','shop_location','business_location'].includes(s))return'provider_location';
    if(s==='hybrid')return'hybrid';
    return s;
  }
  function tp61Matches(id){
    const key=String(id||'');
    return (Array.isArray(requests)?requests:[]).filter(r=>r&&(
      String(r.id||'')===key || String(r.serviceBookingId||'')===key || String(r.bookingId||'')===key
    ));
  }
  function tp61Item(code){
    const key=String(code||''); let item=null;
    try{ if(typeof findItem==='function')item=findItem(key); }catch(_){}
    if(!item)item=(Array.isArray(items)?items:[]).find(x=>String(x.id||'')===key||String(x.code||x.itemCode||'')===key)||null;
    return item;
  }
  function tp61AllowedFromItem(item){
    const mode=tp61Method(item&&item.deliveryMode);
    if(mode==='hybrid')return['client_location','remote','provider_location'];
    if(['client_location','remote','provider_location'].includes(mode))return[mode];
    return['client_location'];
  }
  function tp61Allowed(b,item){
    let source=Array.isArray(b&&b.allowedFulfilmentMethods)?b.allowedFulfilmentMethods:[];
    let out=[];
    for(const v of source){
      const m=tp61Method(v);
      if(m==='hybrid')out.push('client_location','remote','provider_location');
      else if(['client_location','remote','provider_location'].includes(m))out.push(m);
    }
    if(!out.length)out=tp61AllowedFromItem(item);
    return [...new Set(out)];
  }
  function tp61Persist(r){
    r.updatedAt=tp61NowIso();
    try{ if(typeof dbUpsertRequest==='function')dbUpsertRequest(r).catch(()=>{}); }catch(_){}
  }
  function tp61View(b){
    return {...b,
      id:String(b.serviceBookingId||b.bookingId||b.id||''),
      serviceBookingId:String(b.serviceBookingId||b.bookingId||b.id||''),
      buyerPhone:b.buyerPhone||b.fromPhone||'',
      providerPhone:b.providerPhone||b.toPhone||'',
      status:String(b.serviceWorkflowStatus||b.workflowStatus||b.status||''),
      workflowStatus:String(b.serviceWorkflowStatus||b.workflowStatus||b.status||'')
    };
  }

  app.get('/api/tp61/service-payment-health',(req,res)=>res.json({ok:true,version:'0.61',fulfilmentNormalization:true}));

  app.post('/api/services/bookings/:id/payment-prepare-v061', requireAuth, async (req,res)=>{
    const matches=tp61Matches(req.params.id);
    if(!matches.length)return res.status(404).json({error:'Service agreement not found.'});

    const canonical=matches.slice().sort((a,b)=>Date.parse(b.updatedAt||b.agreedAt||b.createdAt||0)-Date.parse(a.updatedAt||a.agreedAt||a.createdAt||0))[0];
    const buyer=String(canonical.buyerPhone||canonical.fromPhone||'');
    const role=tp61Role(req);
    if(role!=='admin'&&(role!=='buyer'||String(req.user.phone||'')!==buyer))return res.status(403).json({error:'Only the buyer can prepare this service payment.'});

    const itemCode=String(canonical.itemCode||canonical.itemSnapshot?.code||'');
    const item=tp61Item(itemCode);
    if(!item)return res.status(404).json({error:'The service listing linked to this agreement could not be found.'});

    let allowed=tp61Allowed(canonical,item);
    // Prefer listing capabilities when legacy booking values disagree with the listing.
    const listingAllowed=tp61AllowedFromItem(item);
    const overlap=allowed.filter(x=>listingAllowed.includes(x));
    if(overlap.length)allowed=overlap; else allowed=listingAllowed;

    const requested=tp61Method(req.body&&req.body.fulfilmentMethod);
    const existing=tp61Method(canonical.fulfilmentMethod||canonical.serviceFulfilmentMethod||canonical.agreedFulfilmentMethod||'');
    let method=requested||existing||'';
    if(method==='hybrid')method='';
    if(method&&!allowed.includes(method)){
      // Legacy aliases have already been canonicalized. A remaining mismatch is real.
      return res.status(400).json({error:'Choose a valid agreed service fulfilment method.'});
    }
    if(!method){
      if(allowed.length===1)method=allowed[0];
      else return res.status(400).json({error:'Choose how this hybrid service will be fulfilled before creating payment.'});
    }

    const bookingId=String(canonical.serviceBookingId||canonical.bookingId||canonical.id||req.params.id);
    for(const r of matches){
      r.serviceBookingId=String(r.serviceBookingId||bookingId);
      r.allowedFulfilmentMethods=[...allowed];
      r.fulfilmentMethod=method;
      r.serviceFulfilmentMethod=method;
      r.agreedFulfilmentMethod=method;
      tp61Persist(r);
    }

    try{ if(typeof logAudit==='function')logAudit(req,'service_fulfilment_normalized_v061',{bookingId,itemCode,method,allowed}); }catch(_){}

    const repaired=matches.find(r=>String(r.id||'')===String(req.params.id))||canonical;
    return res.json({ok:true,version:'0.61',fulfilmentMethod:method,allowedFulfilmentMethods:allowed,booking:tp61View(repaired)});
  });

  console.log('[TutoPay] v0.61 Service Payment Fulfilment Normalization loaded');
} catch(e) {
  console.error('[TutoPay] v0.61 Service Fulfilment Repair failed:',e&&e.message?e.message:e);
}
/* =======================================================================
   TutoPay Next v0.62 — Canonical Service Protected Payment (append-only)
   -----------------------------------------------------------------------
   Keep existing v0.54/v0.55/v0.59/v0.60/v0.61 patches in server.js.

   Adds:
   - POST /api/services/bookings/:id/payment-transaction-v062
   - GET  /api/tp62/service-payment-health

   Purpose:
   v0.59 created service payments from one request representation, while
   v0.60/v0.61 repaired amount/fulfilment in separate preflight requests.
   A stale/duplicate representation could still be selected by v0.59.

   v0.62 resolves agreement, amount, listing, fulfilment and transaction in
   ONE route, so no repaired state is handed back to an older validator.
   ======================================================================= */
try {
  function tp62NowIso(){ try { if(typeof nowIso==='function')return nowIso(); } catch(_){} return new Date().toISOString(); }
  function tp62Role(req){ return String(req&&req.user?req.user.role||'':'').trim().toLowerCase(); }
  function tp62Phone(v){ const d=String(v||'').replace(/\D/g,''); return d.slice(-10); }
  function tp62Money(v){
    if(v==null||v==='')return 0;
    const n=Number(String(v).replace(/[^0-9.-]/g,''));
    return Number.isFinite(n)&&n>0?Number(n.toFixed(2)):0;
  }
  function tp62Method(v){
    const s=String(v||'').trim().toLowerCase().replace(/[\s-]+/g,'_');
    if(['on_site','onsite','client_location','client_site','customer_location','buyer_location','at_client','at_client_location'].includes(s))return'client_location';
    if(['remote','online','remote_online','remote_or_online','virtual'].includes(s))return'remote';
    if(['provider_location','provider_site','at_provider','at_provider_location','shop_location','business_location'].includes(s))return'provider_location';
    if(s==='hybrid')return'hybrid';
    return s;
  }
  function tp62Matches(id){
    const key=String(id||'');
    return (Array.isArray(requests)?requests:[]).filter(r=>r&&(
      String(r.id||'')===key || String(r.serviceBookingId||'')===key || String(r.bookingId||'')===key
    ));
  }
  function tp62Status(b){ return String(b&&(b.serviceWorkflowStatus||b.workflowStatus||b.status)||'').trim().toLowerCase(); }
  function tp62Accepted(b){
    const st=tp62Status(b);
    if(['agreement_ready','accepted','agreed','service_agreement_ready','payment_pending','booked'].includes(st))return true;
    const h=Array.isArray(b&&b.history)?b.history:[]; let accepted=false;
    for(const row of h){
      const a=String(row&&(row.action||row.type)||'').toLowerCase();
      if(['proposal_accepted','buyer_accepted','terms_accepted','service_terms_accepted'].includes(a))accepted=true;
      if(['proposal_declined','buyer_declined','cancelled','canceled'].includes(a))accepted=false;
    }
    return accepted;
  }
  function tp62ProposalAmount(b){
    const h=Array.isArray(b&&b.history)?b.history:[];
    for(let i=h.length-1;i>=0;i--){
      const row=h[i]||{},a=String(row.action||row.type||'').toLowerCase();
      if(['proposal_sent','provider_proposal','service_terms_proposed','terms_proposed'].includes(a)){
        const n=tp62Money(row.price??row.agreedPrice??row.amount??row.paymentAmount);
        if(n>0)return n;
      }
    }
    return 0;
  }
  function tp62AgreementAmount(b){
    const proposal=tp62ProposalAmount(b); if(proposal>0)return proposal;
    const vals=[
      b&&b.agreedPrice,b&&b.agreedAmount,b&&b.paymentAmount,b&&b.acceptedAmount,
      b&&b.providerProposal&&b.providerProposal.price,b&&b.proposal&&b.proposal.price,
      b&&b.reply&&b.reply.price,b&&b.serviceTerms&&b.serviceTerms.price,
      b&&b.agreement&&b.agreement.price
    ];
    for(const v of vals){ const n=tp62Money(v); if(n>0)return n; }
    return 0;
  }
  function tp62Item(code){
    const key=String(code||''); let item=null;
    try{ if(typeof findItem==='function')item=findItem(key); }catch(_){}
    if(!item)item=(Array.isArray(items)?items:[]).find(x=>String(x.id||'')===key||String(x.code||x.itemCode||'')===key)||null;
    return item;
  }
  function tp62AllowedFromItem(item){
    const mode=tp62Method(item&&item.deliveryMode);
    if(mode==='hybrid')return['client_location','remote','provider_location'];
    if(['client_location','remote','provider_location'].includes(mode))return[mode];
    return[];
  }
  function tp62AllowedFromRecords(records){
    const out=[];
    for(const b of records||[]){
      const vals=[];
      if(Array.isArray(b&&b.allowedFulfilmentMethods))vals.push(...b.allowedFulfilmentMethods);
      if(Array.isArray(b&&b.fulfilmentMethods))vals.push(...b.fulfilmentMethods);
      vals.push(b&&b.fulfilmentMethod,b&&b.serviceFulfilmentMethod,b&&b.agreedFulfilmentMethod,b&&b.deliveryMode,b&&b.itemSnapshot&&b.itemSnapshot.deliveryMode);
      for(const v of vals){
        const m=tp62Method(v);
        if(m==='hybrid')out.push('client_location','remote','provider_location');
        else if(['client_location','remote','provider_location'].includes(m))out.push(m);
      }
    }
    return [...new Set(out)];
  }
  function tp62PersistRequest(r){
    r.updatedAt=tp62NowIso();
    try{ if(typeof dbUpsertRequest==='function')dbUpsertRequest(r).catch(()=>{}); }catch(_){}
  }
  function tp62PersistTx(tx){ try{ if(typeof dbUpsertTransaction==='function')dbUpsertTransaction(tx).catch(()=>{}); }catch(_){} }
  function tp62Notify(phone,payload){ try{ if(typeof createNotification==='function')createNotification(phone,payload); }catch(_){} }
  function tp62View(b,bookingId,amount,method){
    return {...b,
      id:String(bookingId||b.serviceBookingId||b.bookingId||b.id||''),
      serviceBookingId:String(bookingId||b.serviceBookingId||b.bookingId||b.id||''),
      buyerPhone:b.buyerPhone||b.fromPhone||'',providerPhone:b.providerPhone||b.toPhone||'',
      status:String(b.serviceWorkflowStatus||b.workflowStatus||b.status||''),
      workflowStatus:String(b.serviceWorkflowStatus||b.workflowStatus||b.status||''),
      agreedPrice:amount,agreedAmount:amount,fulfilmentMethod:method,serviceFulfilmentMethod:method
    };
  }
  function tp62ExistingTx(bookingId,records){
    const ids=new Set([String(bookingId||'')]);
    for(const r of records||[]){ if(r&&r.transactionId)ids.add(String(r.transactionId)); }
    return (Array.isArray(transactions)?transactions:[]).find(tx=>tx&&(
      String(tx.serviceBookingId||tx.requestedServiceBookingId||'')===String(bookingId||'') || ids.has(String(tx.id||''))
    )&&!['cancelled','canceled','refunded','failed'].includes(String(tx.status||'').toLowerCase()))||null;
  }

  app.get('/api/tp62/service-payment-health',(req,res)=>res.json({ok:true,version:'0.62',canonicalServicePayment:true}));

  app.post('/api/services/bookings/:id/payment-transaction-v062', requireAuth, idempotencyMiddleware, async (req,res)=>{
    const schedule=await globalThis.__tp65BeforeCreate(req);if(schedule.error)return res.status(schedule.code||409).json({error:schedule.error});
    const matches=tp62Matches(req.params.id);
    if(!matches.length)return res.status(404).json({error:'Service agreement not found.'});

    const accepted=matches.filter(tp62Accepted);
    if(!accepted.length)return res.status(409).json({error:'This service request is not an accepted unpaid agreement.'});

    const canonical=accepted.slice().sort((a,b)=>{
      const aa=tp62AgreementAmount(a)>0?1:0,ba=tp62AgreementAmount(b)>0?1:0;
      if(aa!==ba)return ba-aa;
      return Date.parse(b.updatedAt||b.agreedAt||b.createdAt||0)-Date.parse(a.updatedAt||a.agreedAt||a.createdAt||0);
    })[0];

    const bookingId=String(canonical.serviceBookingId||canonical.bookingId||req.params.id||canonical.id||'');
    let buyer=String(canonical.buyerPhone||canonical.fromPhone||''),provider=String(canonical.providerPhone||canonical.toPhone||'');
    let itemCode=String(canonical.itemCode||canonical.itemSnapshot?.code||'');
    for(const r of accepted){
      if(!buyer)buyer=String(r.buyerPhone||r.fromPhone||'');
      if(!provider)provider=String(r.providerPhone||r.toPhone||'');
      if(!itemCode)itemCode=String(r.itemCode||r.itemSnapshot?.code||'');
    }

    const role=tp62Role(req);
    if(role!=='admin'&&(role!=='buyer'||tp62Phone(req.user&&req.user.phone)!==tp62Phone(buyer)))return res.status(403).json({error:'Only the buyer who accepted these service terms can create the protected payment.'});

    const existing=tp62ExistingTx(bookingId,matches);
    if(existing){
      for(const r of matches){
        r.serviceBookingId=String(r.serviceBookingId||bookingId);r.transactionId=existing.id;
        if(tp62Status(r)==='agreement_ready'){r.status='payment_pending';r.serviceWorkflowStatus='payment_pending';}
        tp62PersistRequest(r);
      }
      return res.json({ok:true,reused:true,transaction:existing,booking:tp62View(canonical,bookingId,tp62AgreementAmount(canonical),tp62Method(existing.serviceFulfilmentMethod||canonical.fulfilmentMethod))});
    }

    let amount=0;
    for(const r of accepted){amount=tp62AgreementAmount(r);if(amount>0)break;}
    if(amount<=0)for(const r of matches){amount=tp62AgreementAmount(r);if(amount>0)break;}
    if(amount<=0)return res.status(400).json({error:'The accepted service agreement has no recoverable payment amount. Ask the provider to resend the service terms.'});

    const displayed=tp62Money(req.body&&req.body.displayedAmount);
    if(displayed>0&&Math.abs(displayed-amount)>0.009)return res.status(409).json({error:`The accepted service amount changed from K${displayed.toFixed(2)} to K${amount.toFixed(2)}. Review the agreement before paying.`});

    const item=tp62Item(itemCode);
    if(!item)return res.status(404).json({error:'The service listing linked to this agreement could not be found.'});
    if(provider&&tp62Phone(item.sellerPhone)!==tp62Phone(provider))return res.status(409).json({error:'The service provider no longer matches the accepted agreement.'});
    if(!provider)provider=String(item.sellerPhone||'');

    let allowed=tp62AllowedFromItem(item);
    if(!allowed.length)allowed=tp62AllowedFromRecords(accepted.length?accepted:matches);
    if(!allowed.length)return res.status(400).json({error:'The service listing has no usable fulfilment method. The provider must review the service listing.'});

    const requested=tp62Method(req.body&&req.body.fulfilmentMethod);
    let method='';
    if(allowed.length===1){
      // Single-mode listing is authoritative; ignore stale legacy aliases on the booking.
      method=allowed[0];
    }else{
      if(!requested||requested==='hybrid'||!allowed.includes(requested))return res.status(400).json({error:'Choose how this hybrid service will be fulfilled before creating payment.'});
      method=requested;
    }

    // Apply the same KYC amount controls used by ordinary protected transactions.
    try{
      const buyerUser=findUserByPhone(req.user.phone)||{kycLevel:req.user.kycLevel,kycStatus:req.user.kycStatus};
      ensureUserKycDefaults(buyerUser);
      const kycLevel=tp76Kyc(buyerUser,tp76Role(req)),limits=KYC_LIMITS[kycLevel]||KYC_LIMITS.basic;
      if(amount>limits.maxPerTx)return res.status(400).json({error:`Amount exceeds your per-transaction limit for your KYC level (${limits.maxPerTx} ZMW).`});
      const today=new Date().toISOString().slice(0,10);
      const todayTotal=(Array.isArray(transactions)?transactions:[]).filter(t=>tp62Phone(t.fromPhone)===tp62Phone(req.user.phone)&&typeof t.amount==='number'&&t.createdAt&&t.createdAt.startsWith(today)).reduce((sum,t)=>sum+t.amount,0);
      if(todayTotal+amount>limits.maxDaily)return res.status(400).json({error:`This payment would exceed your daily limit for your KYC level (${limits.maxDaily} ZMW total per day).`});
    }catch(e){
      console.error('[TutoPay v0.62] service KYC validation failed:',e&&e.message?e.message:e);
      return res.status(500).json({error:'Could not validate payment limits for this service transaction.'});
    }

    const tx={
      id:uuid(),fromPhone:buyer,toPhone:provider,itemCode:String(itemCode||item.code||item.id),
      itemTitle:canonical.itemTitle||item.title||'Service',serviceTitle:canonical.itemTitle||item.title||'Service',
      amount:Number(amount.toFixed(2)),deliveryMethod:'service_fulfilment',deliveryPoint:canonical.location||canonical.serviceLocation||'',
      liveLocation:null,status:'pending_payment',createdAt:tp62NowIso(),paymentProvider:PAYMENTS_MODE,paymentStatus:'unpaid',paymentRef:null,paidAt:null,
      holdDurationHours:0,holdExpiresAt:null,holdStartedAt:null,transitStartedAt:null,completedAt:null,disputeActive:false,dispute:null,disputeDocs:[],
      serviceBookingId:bookingId,requestedServiceBookingId:bookingId,serviceFulfilmentMethod:method,serviceFulfilmentStatus:'payment_pending',
      serviceStartAt:canonical.proposedStartAt||canonical.agreedStartAt||canonical.neededAt||null,
      serviceDurationMinutes:Number(canonical.durationMinutes||Math.round(Number(canonical.durationHours||1)*60)||60),
      itemSnapshot:{...(canonical.itemSnapshot||{}),code:item.code,title:item.title,price:item.price,listingType:'service',serviceCategory:item.serviceCategory,
        deliveryMode:item.deliveryMode,chargeBasis:item.chargeBasis,completionEvidence:item.completionEvidence,imageUrl:item.imageUrl||'',
        imageUrls:Array.isArray(item.imageUrls)?item.imageUrls:(item.imageUrl?[item.imageUrl]:[])}
    };
    try{ if(typeof ensureTxReconDefaults==='function')ensureTxReconDefaults(tx); }catch(_){}
    if(!globalThis.__tp65ValidateNewTx(schedule.booking,tx))return res.status(409).json({error:'The accepted service terms no longer match the transaction. Review the agreement.'});transactions.push(tx);

    const at=tp62NowIso();
    for(const r of matches){
      r.serviceBookingId=String(r.serviceBookingId||bookingId);r.buyerPhone=r.buyerPhone||r.fromPhone||buyer;r.providerPhone=r.providerPhone||r.toPhone||provider;
      if(!r.fromPhone)r.fromPhone=r.buyerPhone;if(!r.toPhone)r.toPhone=r.providerPhone;if(!r.itemCode)itemCode&& (r.itemCode=itemCode);
      r.agreedPrice=amount;r.agreedAmount=amount;r.allowedFulfilmentMethods=[...allowed];r.fulfilmentMethod=method;r.serviceFulfilmentMethod=method;r.agreedFulfilmentMethod=method;
      r.status='payment_pending';r.serviceWorkflowStatus='payment_pending';r.transactionId=tx.id;r.paymentStartedAt=at;
      r.history=Array.isArray(r.history)?r.history:[];
      if(!r.history.some(h=>String(h&&h.transactionId||'')===String(tx.id)&&String(h&&h.action||'')==='protected_payment_created'))r.history.push({at,actor:'buyer',action:'protected_payment_created',transactionId:tx.id,amount:tx.amount,fulfilmentMethod:method});
      r.updatedAt=tp62NowIso();
    }

    try{ if(typeof logAudit==='function')logAudit(req,'service_protected_transaction_created_v062',{bookingId,txId:tx.id,amount:tx.amount,providerPhone:provider,fulfilmentMethod:method}); }catch(_){}
    await globalThis.__tp65LinkCreated(tx,schedule.booking);
    tp62Notify(provider,{type:'service_payment_started',title:'Buyer started protected payment',message:`Protected payment for ${canonical.itemTitle||item.title||'the service'} is awaiting confirmation.`,requestId:bookingId,txId:tx.id,itemCode});

    return res.status(201).json({ok:true,version:'0.62',transaction:tx,booking:tp62View({...canonical,...schedule.booking,status:'payment_pending',serviceWorkflowStatus:'payment_pending',transactionId:tx.id},bookingId,amount,method),fulfilmentMethod:method,agreedPrice:amount});
  });

  console.log('[TutoPay] v0.62 Canonical Service Protected Payment loaded');
} catch(e) {
  console.error('[TutoPay] v0.62 Canonical Service Payment failed:',e&&e.message?e.message:e);
}
/* =======================================================================
   TutoPay Next v0.63 — Service Payment Gate Bridge (append-only hotfix)
   -----------------------------------------------------------------------
   Keep all existing server code and v0.54-v0.62 patches.

   Root cause fixed:
   The legacy service payment gate can validate against an older Classic
   in-memory booking representation, while TutoPay Next v0.55-v0.62 stores
   the active accepted/payment-pending service agreement in `requests`.
   A newly-created v0.62 transaction can therefore be valid, but the old
   gate still sees the Classic booking as agreement_ready and rejects /pay.

   This patch keeps the original gate as the first authority. If it rejects,
   we only recover when the canonical request-store service agreement proves
   that the exact transaction is the active payment for that exact booking.
   ======================================================================= */
try {
  const __tpServicePaymentGateBeforeV063 =
    (typeof globalThis.__tpServicePaymentGate === 'function')
      ? globalThis.__tpServicePaymentGate
      : null;

  function tp63Phone(v) {
    const d = String(v || '').replace(/\D/g, '');
    return d.slice(-10);
  }
  function tp63Money(v) {
    if (v == null || v === '') return 0;
    const n = Number(String(v).replace(/[^0-9.-]/g, ''));
    return Number.isFinite(n) ? Number(n.toFixed(2)) : 0;
  }
  function tp63Status(r) {
    return String(r && (r.serviceWorkflowStatus || r.workflowStatus || r.status) || '')
      .trim().toLowerCase();
  }
  function tp63ServiceRows(bookingId) {
    const key = String(bookingId || '');
    return (Array.isArray(requests) ? requests : []).filter(r => r && (
      String(r.serviceBookingId || '') === key ||
      String(r.bookingId || '') === key ||
      (!!r.serviceBookingId && String(r.id || '') === key)
    ));
  }
  function tp63Persist(r) {
    try {
      if (typeof dbUpsertRequest === 'function') dbUpsertRequest(r).catch(() => {});
    } catch (_) {}
  }

  globalThis.__tpServicePaymentGate = function tp63ServicePaymentGate(tx) {
    if (!tx || !tx.serviceBookingId) return { ok: true };
    if (String(tx.paymentStatus || '').toLowerCase() === 'paid') return { ok: true };

    let legacy = null;
    try {
      if (__tpServicePaymentGateBeforeV063) {
        legacy = __tpServicePaymentGateBeforeV063(tx);
        if (!legacy || legacy.ok !== false) return legacy || { ok: true };
      }
    } catch (e) {
      console.warn('[TutoPay v0.63] legacy service payment gate threw:', e && e.message ? e.message : e);
    }

    const bookingId = String(tx.serviceBookingId || tx.requestedServiceBookingId || '');
    const rows = tp63ServiceRows(bookingId);
    const linked = rows.find(r =>
      tp63Status(r) === 'payment_pending' &&
      String(r.transactionId || '') === String(tx.id || '')
    );

    if (!linked) {
      return legacy && legacy.ok === false
        ? legacy
        : { ok: false, error: 'This protected-payment window is no longer active. Reopen the agreed service request and start payment again.' };
    }

    const buyer = linked.buyerPhone || linked.fromPhone || '';
    const provider = linked.providerPhone || linked.toPhone || '';
    const itemCode = linked.itemCode || linked.itemSnapshot?.code || '';
    const agreedAmount = tp63Money(
      linked.agreedPrice ?? linked.agreedAmount ?? linked.paymentAmount ?? linked.acceptedAmount
    );
    const txAmount = tp63Money(tx.amount);

    if (buyer && tp63Phone(buyer) !== tp63Phone(tx.fromPhone)) {
      return { ok: false, error: 'The protected payment no longer matches the buyer in the accepted service agreement.' };
    }
    if (provider && tp63Phone(provider) !== tp63Phone(tx.toPhone)) {
      return { ok: false, error: 'The protected payment no longer matches the provider in the accepted service agreement.' };
    }
    if (itemCode && String(itemCode) !== String(tx.itemCode || '')) {
      return { ok: false, error: 'The protected payment no longer matches the accepted service.' };
    }
    if (agreedAmount > 0 && txAmount > 0 && Math.abs(agreedAmount - txAmount) > 0.009) {
      return { ok: false, error: 'The protected payment amount no longer matches the accepted service agreement.' };
    }

    const dueAt = linked.paymentDueAt || null;
    if (dueAt && Number.isFinite(Date.parse(dueAt)) && Date.parse(dueAt) <= Date.now()) {
      return { ok: false, error: 'The protected-payment window expired. Reopen the agreed service request and start payment again.' };
    }

    // Normalize the canonical record so all later Next service-payment syncs
    // see the same link. This does not change amount/counterparty/service.
    linked.serviceBookingId = String(linked.serviceBookingId || bookingId);
    linked.status = 'payment_pending';
    linked.serviceWorkflowStatus = 'payment_pending';
    linked.transactionId = String(tx.id || '');
    linked.updatedAt = (typeof nowIso === 'function' ? nowIso() : new Date().toISOString());
    tp63Persist(linked);

    return {
      ok: true,
      paymentDueAt: dueAt,
      source: 'next_request_store_v063'
    };
  };

  app.get('/api/tp63/service-payment-gate-health', (req, res) => {
    res.json({ ok: true, version: '0.63', servicePaymentGateBridge: true });
  });

  console.log('[TutoPay] v0.63 Service Payment Gate Bridge loaded');
} catch (e) {
  console.error('[TutoPay] v0.63 Service Payment Gate Bridge failed:', e && e.message ? e.message : e);
}
/* =======================================================================
   TutoPay Next v0.64 — Canonical Service Payment Options (append-only)
   -----------------------------------------------------------------------
   Keep all existing server code and v0.54-v0.63 patches.

   Fixes the Hybrid service dead-end where the frontend payment sheet could
   render without a fulfilment selector while v0.62 correctly required one.
   The frontend now asks this endpoint for the exact fulfilment choices that
   the server derives from the live service listing/agreement.
   ======================================================================= */
try {
  function tp64Phone(v){ const d=String(v||'').replace(/\D/g,''); return d.slice(-10); }
  function tp64Method(v){
    const s=String(v||'').trim().toLowerCase().replace(/[\s-]+/g,'_');
    if(['on_site','onsite','client_location','client_site','customer_location','buyer_location','at_client','at_client_location'].includes(s))return'client_location';
    if(['remote','online','remote_online','remote_or_online','virtual'].includes(s))return'remote';
    if(['provider_location','provider_site','at_provider','at_provider_location','shop_location','business_location'].includes(s))return'provider_location';
    if(s==='hybrid')return'hybrid';
    return s;
  }
  function tp64Rows(id){
    const key=String(id||'');
    return (Array.isArray(requests)?requests:[]).filter(r=>r&&(
      String(r.id||'')===key || String(r.serviceBookingId||'')===key || String(r.bookingId||'')===key
    ));
  }
  function tp64Item(code){
    const key=String(code||''); let it=null;
    try{ if(typeof findItem==='function')it=findItem(key); }catch(_){}
    if(!it)it=(Array.isArray(items)?items:[]).find(x=>String(x.id||'')===key||String(x.code||x.itemCode||'')===key)||null;
    return it;
  }
  function tp64AllowedFromMode(v){
    const m=tp64Method(v);
    if(m==='hybrid')return['client_location','remote','provider_location'];
    if(['client_location','remote','provider_location'].includes(m))return[m];
    return[];
  }
  function tp64AllowedFromRows(rows){
    const out=[];
    for(const r of rows||[]){
      const vals=[];
      if(Array.isArray(r&&r.allowedFulfilmentMethods))vals.push(...r.allowedFulfilmentMethods);
      if(Array.isArray(r&&r.fulfilmentMethods))vals.push(...r.fulfilmentMethods);
      vals.push(r&&r.fulfilmentMethod,r&&r.serviceFulfilmentMethod,r&&r.agreedFulfilmentMethod,r&&r.deliveryMode,r&&r.itemSnapshot&&r.itemSnapshot.deliveryMode);
      for(const v of vals){
        const m=tp64Method(v);
        if(m==='hybrid')out.push('client_location','remote','provider_location');
        else if(['client_location','remote','provider_location'].includes(m))out.push(m);
      }
    }
    return [...new Set(out)];
  }

  app.get('/api/services/bookings/:id/payment-options-v064', requireAuth, (req,res)=>{
    const rows=tp64Rows(req.params.id);
    if(!rows.length)return res.status(404).json({error:'Service agreement not found.'});

    const canonical=rows.slice().sort((a,b)=>Date.parse(b.updatedAt||b.agreedAt||b.createdAt||0)-Date.parse(a.updatedAt||a.agreedAt||a.createdAt||0))[0];
    const buyer=String(canonical.buyerPhone||canonical.fromPhone||rows.find(r=>r.buyerPhone||r.fromPhone)?.buyerPhone||rows.find(r=>r.fromPhone)?.fromPhone||'');
    const role=String(req.user&&req.user.role||'').toLowerCase();
    if(role!=='admin' && (role!=='buyer'||tp64Phone(req.user&&req.user.phone)!==tp64Phone(buyer))){
      return res.status(403).json({error:'Only the buyer can view service payment options.'});
    }

    let itemCode=String(canonical.itemCode||canonical.itemSnapshot?.code||'');
    if(!itemCode){
      const withItem=rows.find(r=>r.itemCode||r.itemSnapshot?.code);
      itemCode=String(withItem?.itemCode||withItem?.itemSnapshot?.code||'');
    }
    const item=tp64Item(itemCode);
    let allowed=item?tp64AllowedFromMode(item.deliveryMode):[];
    if(!allowed.length)allowed=tp64AllowedFromRows(rows);
    if(!allowed.length)return res.status(400).json({error:'This service has no usable fulfilment method. The provider must review the service listing.'});

    const stored=tp64Method(canonical.fulfilmentMethod||canonical.serviceFulfilmentMethod||canonical.agreedFulfilmentMethod||'');
    const selected=allowed.includes(stored)?stored:(allowed.length===1?allowed[0]:'');

    return res.json({
      ok:true,
      version:'0.64',
      bookingId:String(canonical.serviceBookingId||canonical.bookingId||req.params.id||canonical.id||''),
      itemCode,
      deliveryMode:tp64Method(item&&item.deliveryMode||canonical.deliveryMode||canonical.itemSnapshot?.deliveryMode||''),
      allowedFulfilmentMethods:allowed,
      selectedFulfilmentMethod:selected,
      requiresChoice:allowed.length>1,
      source:item?'live_service_listing':'service_agreement_fallback'
    });
  });

  app.get('/api/tp64/service-payment-options-health',(req,res)=>res.json({ok:true,version:'0.64',canonicalServicePaymentOptions:true}));
  console.log('[TutoPay] v0.64 Canonical Service Payment Options loaded');
} catch(e){
  console.error('[TutoPay] v0.64 Canonical Service Payment Options failed:',e&&e.message?e.message:e);
}


/* v0.66: requires APPLY_v066.js to install the Classic-engine hooks. */
(() => {
  const lower = v => String(v || '').trim().toLowerCase();
  const ms = v => { if (!v) return 0; const x = Date.parse(v); return Number.isFinite(x) ? x : 0; };
  const iso = n => new Date(n).toISOString();
  const phone = v => {const d=String(v||'').replace(/\D/g,'');return /^260\d{9}$/.test(d)?'0'+d.slice(3):/^\d{9}$/.test(d)?'0'+d:d;};
  const bid = b => String(b?.serviceBookingId || b?.bookingId || b?.id || '');
  const status = b => lower(engine()?.bookings.includes(b) ? b?.status : (b?.serviceWorkflowStatus || b?.workflowStatus || b?.status));
  const rows = id => requests.filter(r => r && r.serviceBookingId && bid(r) === String(id));
  const txs = id => transactions.filter(t => t && String(t.serviceBookingId || t.requestedServiceBookingId || '') === String(id));
  const amount = b => Number(b?.agreedPrice || b?.agreedAmount || b?.reply?.price || 0);
  const same = (b,t) => !!b && !!t && bid(b)===String(t.serviceBookingId||t.requestedServiceBookingId||'') && !!phone(b.buyerPhone || b.fromPhone) && phone(b.buyerPhone || b.fromPhone) === phone(t.fromPhone) && !!phone(b.providerPhone || b.toPhone) && phone(b.providerPhone || b.toPhone) === phone(t.toPhone) && String(b.itemCode || b.itemSnapshot?.code || '') === String(t.itemCode || '') && amount(b)>0 && Math.abs(amount(b)-Number(t.amount))<0.009;
  const paid = t => !!t && (lower(t.paymentStatus)==='paid' || !!t.paidAt);
  const outstanding = t => !!t && !paid(t) && (!!t.disputeActive || lower(t.status)==='disputed' || lower(t.paymentStatus)!=='failed' && (!!t.serviceCollectionInFlight || !!t.paymentRef || ['pending','processing','initiated','unknown'].includes(lower(t.paymentStatus))));
  const closed = t => ['cancelled','canceled','refunded','failed'].includes(lower(t?.status)) || ['payment_window_expired','reschedule_required_payment','payment_superseded'].includes(lower(t?.serviceFulfilmentStatus));
  const notify = (p,data) => { try { if (typeof createNotification==='function') createNotification(p,data); } catch(e) { console.warn('[v065] notification:',e.message); } };
  const logError = e => console.error('[v065] persistence:',e.message || e);
  const saveR = r => { if(typeof dbUpsertRequest==='function') return Promise.resolve(dbUpsertRequest(r)); return Promise.resolve(); };
  const saveT = t => { if(typeof dbUpsertTransaction==='function') return Promise.resolve(dbUpsertTransaction(t)); return Promise.resolve(); };
  const engine = () => globalThis.__tp65ClassicEngine;
  const find = id => engine()?.bookings.find(b=>String(b.id)===String(id)) || rows(id)[0] || requests.find(r=>r?.serviceBookingId&&String(r.id)===String(id));
  const stateFields = (b,s) => { b.status=s; if(b.serviceBookingId) {b.serviceWorkflowStatus=s;b.workflowStatus=s;} };
  function syncRows(b, persist=true) {
    const id=bid(b), s=status(b), at=b.updatedAt||iso(Date.now());
    for(const r of rows(id)) {
      if(r===b)continue;
      const data={serviceWorkflowStatus:s,workflowStatus:s, paymentDueAt:b.paymentDueAt||null, reservationExpiresAt:b.reservationExpiresAt||null, paymentExpiredAt:b.paymentExpiredAt||null, paymentExpiryReason:b.paymentExpiryReason||null, transactionId:b.transactionId||null, rescheduledToBookingId:b.rescheduledToBookingId||null,rescheduledFromBookingId:b.rescheduledFromBookingId||null, paymentVerificationRequired:!!b.paymentVerificationRequired, servicePaymentReviewRequired:!!b.servicePaymentReviewRequired};
      if(['payment_window_expired','rescheduled','payment_review','payment_pending','booked'].includes(s))data.status=s;
      if(b.agreedPrice>0)data.agreedPrice=b.agreedPrice;
      if(b.proposedStartAt)data.proposedStartAt=b.proposedStartAt;
      if(b.agreedAt)data.agreedAt=b.agreedAt;
      if(b.durationMinutes)data.durationMinutes=b.durationMinutes;
      if(b.paidAt)data.paidAt=b.paidAt;
      if(Object.entries(data).some(([k,v])=>r[k]!==v)) {Object.assign(r,data,{updatedAt:at});if(persist)saveR(r).catch(logError);}
    }
  }
  function saveB(b) { if(engine()?.bookings.includes(b)) return Promise.resolve(engine().persist('booking',b)); return saveR(b); }
  function history(b,action,data={}) { b.history=Array.isArray(b.history)?b.history:[];b.history.push({at:iso(Date.now()),actor:'system',action,...data}); }
  function update(b) { b.updatedAt=iso(Date.now());syncRows(b);saveB(b).catch(logError); }
  function deadline(b,t) {
    const rawStart=b.proposedStartAt || b.agreedStartAt || b.serviceRequest?.proposedStartAt || b.reply?.preOrderDate || t?.serviceStartAt || b.neededAt || b.serviceRequest?.neededAt;
    const parsedStart=engine()?.dateMs(rawStart);const start=Number.isFinite(parsedStart)?parsedStart:ms(rawStart);
    const pending=!!t || status(b)==='payment_pending';
    const base=pending?(ms(b.paymentStartedAt)||ms(t?.createdAt)):(ms(b.agreedAt)||ms(b.repliedAt)||ms(b.createdAt));
    const explicit=pending?(ms(b.paymentDueAt)||ms(t?.servicePaymentDueAt)):ms(b.reservationExpiresAt);
    const window=explicit||(base?base+(pending?30:10)*60000:0);
    const valid=[start,window].filter(n=>n>0);return valid.length?Math.min(...valid):0;
  }
  function cancelUnsubmitted(t,reason='payment_superseded'){if(!paid(t)&&!outstanding(t)&&!['cancelled','canceled','refunded','failed'].includes(lower(t.status))){t.status='cancelled';t.serviceFulfilmentStatus=reason;t.updatedAt=iso(Date.now());saveT(t).catch(logError);}}
  function expire(b, linked, due) {
    const at=iso(Date.now());stateFields(b,'payment_window_expired');b.paymentExpiredAt=at;b.paymentExpiryReason='unpaid_deadline_elapsed';b.paymentDueAt=due?iso(due):b.paymentDueAt||null;b.reservationExpiresAt=null;b.paymentVerificationRequired=false;
    b.expiredTransactionId=b.transactionId||linked[0]?.id||null;b.transactionId=null;
    history(b,'unpaid_service_slot_released',{transactionId:b.expiredTransactionId,deadline:b.paymentDueAt});
    for(const t of linked)if(!paid(t)&&!outstanding(t)&&!['cancelled','canceled','refunded','failed'].includes(lower(t.status))) {t.status='cancelled';t.serviceFulfilmentStatus='payment_window_expired';t.servicePaymentWindowExpiredAt=at;t.updatedAt=at;saveT(t).catch(logError);}
    update(b);
    for(const p of [b.buyerPhone||b.fromPhone,b.providerPhone||b.toPhone])notify(p,{type:'service_payment_expired',title:'Unpaid service reservation expired',message:'The payment deadline passed and the reserved slot was released. A fresh service enquiry can be submitted.',requestId:bid(b),itemCode:b.itemCode});
  }
  function reconcileOne(b) {
    if(!b)return;let s=status(b);const all=txs(bid(b)), linked=all.filter(t=>same(b,t));
    if(all.some(t=>!same(b,t)&&(paid(t)||outstanding(t)))&&['agreement_ready','payment_pending','payment_window_expired','rescheduled'].includes(s)){if(!b.servicePaymentReviewRequired){b.servicePaymentReviewRequired=true;history(b,'inconsistent_payment_requires_review');update(b);}return;}
    // Do not resurrect settled/declined requests. An unexpected late payment on a released slot requires review.
    if(['payment_window_expired','rescheduled'].includes(s)) {
      if(linked.some(t=>paid(t)||outstanding(t))&&!b.servicePaymentReviewRequired){b.servicePaymentReviewRequired=true;history(b,'late_payment_requires_review');update(b);}
      else syncRows(b);for(const t of linked)if(!paid(t)&&!outstanding(t)&&lower(t.status)==='pending_payment'){t.status='cancelled';t.serviceFulfilmentStatus='payment_window_expired';t.updatedAt=iso(Date.now());saveT(t).catch(logError);}return;
    }
    if(['reschedule_required_payment','payment_expired'].includes(s)){if(linked.some(t=>paid(t)||outstanding(t))){b.servicePaymentReviewRequired=true;stateFields(b,'payment_review');update(b);}else expire(b,linked,deadline(b,null));return;}
    if(!['agreement_ready','payment_pending','payment_review'].includes(s)){
      if(engine()?.bookings.includes(b)&&['booked','awaiting_client_start','awaiting_provider_start','in_progress','completion_overdue','service_stale','service_resolution_review','provider_delivered','awaiting_rating','ready_for_release','start_window_expired','reschedule_pending_client','reschedule_pending_provider','completed','case_resolved'].includes(s)){
        const t=linked.find(t=>String(t.id)===String(b.transactionId||''));
        if(t&&lower(t.paymentStatus)==='paid'&&!closed(t)&&!b.servicePaymentReviewRequired&&!t.disputeActive&&lower(t.status)!=='disputed'&&all.filter(x=>paid(x)||outstanding(x)).length===1&&b.paymentVerificationRequired){b.paymentVerificationRequired=false;history(b,'confirmed_payment_verification_cleared');engine().syncTx(b);update(b);}
        syncRows(b);
      }return;
    }
    if(linked.some(t=>closed(t)&&(paid(t)||outstanding(t)))){if(!b.servicePaymentReviewRequired){b.servicePaymentReviewRequired=true;history(b,'late_payment_requires_review');update(b);}return;}
    let active=linked.filter(t=>!closed(t));let confirmed=active.filter(paid), uncertain=active.filter(outstanding);
    if(active.length>1&&confirmed.length+uncertain.length===1){const keep=confirmed[0]||uncertain[0];for(const t of active)if(t!==keep)cancelUnsubmitted(t);active=[keep];}
    if(active.length>1&&!confirmed.length&&!uncertain.length){const exact=active.find(t=>String(t.id)===String(b.transactionId||''))||active.find(t=>rows(bid(b)).some(r=>String(r.transactionId||'')===String(t.id)));if(exact){for(const t of active)if(t!==exact)cancelUnsubmitted(t);active=[exact];}}
    if(confirmed.length===1 && active.length===1){const t=confirmed[0];stateFields(b,'booked');b.transactionId=t.id;b.paidAt=t.paidAt||iso(Date.now());b.bookedAt=b.bookedAt||b.paidAt;b.paymentDueAt=null;b.reservationExpiresAt=null;b.paymentVerificationRequired=false;t.serviceFulfilmentStatus='booked';t.serviceBookedAt=b.bookedAt;history(b,'protected_payment_confirmed',{transactionId:t.id});if(engine()?.bookings.includes(b))engine().syncTx(b);update(b);saveT(t).catch(logError);return;}
    // Never release a slot with a submitted or uncertain payment (including duplicate attempts).
    if(active.length>1&&(confirmed.length||uncertain.length)) {if(!b.paymentVerificationRequired){b.paymentVerificationRequired=true;update(b);}return;}
    // v0.62 previously created a transaction without updating the Classic booking.
    const t=active.find(t=>String(t.id)===String(b.transactionId||''))||active[0]||null;
    let adopted=false;
    if(t&&s==='agreement_ready'&&!uncertain.length&&!confirmed.length){const oldDue=deadline(b,null);if(oldDue&&ms(t.createdAt)>oldDue){expire(b,linked,oldDue);return;}}
    if(t&&s==='agreement_ready') {stateFields(b,'payment_pending');b.transactionId=t.id;b.paymentStartedAt=t.createdAt||iso(Date.now());b.reservationExpiresAt=null;s='payment_pending';adopted=true;}
    const due=deadline(b,t);if(!due){syncRows(b);return;}
    if((due<=Date.now()||b.paymentExpiredAt&&!t)&&!uncertain.length&&!confirmed.length){expire(b,linked,due);return;}
    let changed=adopted;
    if(t&&String(b.transactionId||'')!==String(t.id)){b.transactionId=t.id;changed=true;}
    if(s==='payment_pending'&&b.paymentDueAt!==iso(due)){b.paymentDueAt=iso(due);changed=true;}
    if(s==='agreement_ready'&&b.reservationExpiresAt!==iso(due)){b.reservationExpiresAt=iso(due);changed=true;}
    const verification=uncertain.length>0&&(due<=Date.now()||!!t?.serviceCollectionInFlight);
    if(!!b.paymentVerificationRequired!==verification){b.paymentVerificationRequired=verification;changed=true;}
    if(t){if(t.servicePaymentDueAt!==iso(due)){t.servicePaymentDueAt=iso(due);saveT(t).catch(logError);}}
    if(changed||t&&s==='payment_pending'&&rows(bid(b)).some(r=>status(r)!=='payment_pending'||r.transactionId!==t.id))update(b);else syncRows(b);
  }
  globalThis.__tp65Reconcile = (bookings) => {
    const ids=new Set();for(const b of bookings){ids.add(bid(b));reconcileOne(b);}
    if(engine()?.isLoaded())for(const r of requests)if(r?.serviceBookingId&&!ids.has(bid(r))){ids.add(bid(r));reconcileOne(r);}
  };
  function failure(message,code=409){return {error:message,code};}
  globalThis.__tp65BeforeCreate = async(req) => {
    const e=engine();if(!e)return failure('Scheduling engine is not installed correctly.',503);
    try{await e.load();}catch(err){logError(err);return failure('Could not load the service schedule. Try again.',503);}e.prune();const b=find(req.params.id);if(!b)return failure('Service agreement not found.',404);
    if(lower(req.user?.role)!=='buyer'||phone(req.user.phone)!==phone(b.buyerPhone||b.fromPhone))return failure('Only the agreeing buyer can start payment.',403);
    if(tp75SameAccount(b.buyerPhone||b.fromPhone,b.providerPhone||b.toPhone))return failure('You cannot transact with your own account.',400);
    if(!['agreement_ready','payment_pending'].includes(status(b))||b.paymentVerificationRequired||b.servicePaymentReviewRequired)return failure('Payment window closed or requires verification. Open the service request in R&R.');
    if(!deadline(b,txs(bid(b)).find(t=>String(t.id)===String(b.transactionId||'')))||deadline(b,txs(bid(b)).find(t=>String(t.id)===String(b.transactionId||'')))<=Date.now())return failure('Payment window expired. Request rescheduling in R&R.');
    const parentId=b.rescheduledFromBookingId||rows(bid(b)).find(r=>r.rescheduledFromBookingId)?.rescheduledFromBookingId;
    if(parentId){const previous=find(parentId);if(previous?.servicePaymentReviewRequired||txs(parentId).some(t=>paid(t)||outstanding(t)))return failure('A payment on the previous reservation requires support review before you can pay for the replacement.');}
    const active=txs(bid(b)).filter(t=>!closed(t));if(active.length>1||active.some(t=>!same(b,t)))return failure('Multiple or inconsistent payment attempts require support review. Do not pay another transaction.');
    if(!engine().bookings.includes(b))return failure('This older agreement has no verified Classic scheduling record. Request a fresh service time after its unpaid reservation expires, or contact support.');
    if(status(b)==='agreement_ready') {const item=e.itemByCode(b.itemCode),choice=e.selectStreamForBooking(item,b,b.streamId);if(choice.error)return failure(choice.error);}
    return {ok:true,booking:b};
  };
  globalThis.__tp65ValidateNewTx=(b,t)=>same(b,t)&&status(b)==='agreement_ready'&&deadline(b,null)>Date.now();
  globalThis.__tp65LinkCreated = async(tx,b) => {
    if(!b||!same(b,tx))throw Error('Service transaction does not match its accepted booking.');
    stateFields(b,'payment_pending');b.transactionId=tx.id;b.paymentStartedAt=tx.createdAt||iso(Date.now());b.reservationExpiresAt=null;const start=engine()?.dateMs(b.proposedStartAt||b.agreedStartAt||b.serviceRequest?.proposedStartAt||tx.serviceStartAt);b.paymentDueAt=iso(Math.min(ms(b.paymentStartedAt)+30*60000,Number.isFinite(start)?start:Infinity));b.updatedAt=iso(Date.now());
    tx.servicePaymentDueAt=b.paymentDueAt;tx.serviceFulfilmentStatus='payment_pending';
    syncRows(b,false);await Promise.all([saveB(b),saveT(tx),...rows(bid(b)).filter(r=>r!==b).map(saveR)]);
  };
  const priorGate=globalThis.__tpServicePaymentGate;
  globalThis.__tpServicePaymentGate=(t,operation='pay')=>{
    if(!t?.serviceBookingId)return priorGate?priorGate(t):{ok:true};
    if(paid(t))return {ok:true};
    const e=engine();if(e)e.prune();const b=find(t.serviceBookingId);
    if(!b)return priorGate?priorGate(t):{ok:false,error:'Service agreement not found.'};
    const no=message=>({ok:false,error:message});
    if(!same(b,t))return no('Payment does not match the accepted service agreement.');
    // Re-query an already-submitted payment even after a deadline. Never initiate a replacement blindly.
    if(operation==='requery'&&outstanding(t)){if(!t.paymentRef)return no('Payment initiation is being verified. Contact support if this does not resolve; do not pay again.');return {ok:true};}
    if(status(b)!=='payment_pending'||String(b.transactionId||'')!==String(t.id)||closed(t)||b.servicePaymentReviewRequired)return no('Payment window expired or replaced. Open the service request in R&R to reschedule.');
    if(operation==='pay'&&(outstanding(t)||b.paymentVerificationRequired))return no('A payment has already been submitted. Re-check the payment instead of sending another request.');
    if(operation==='pay'&&!engine()?.bookings.includes(b))return no('This older service agreement has no verified schedule. Contact support or reschedule after the reservation expires.');
    const due=deadline(b,t);if(!due||due<=Date.now())return no('Payment window expired. Request rescheduling in R&R.');
    return {ok:true,paymentDueAt:iso(due)};
  };
  // Shared live availability for the preview and the ordinary/replacement enquiry POST.
  // Queue position is intentionally not a reservation. Use Classic's exact stream validator.
  const scheduleBlockedStates=new Set(['paused','offline','suspended','setup_required','no_active_streams']);
  const minuteCeil=n=>Math.ceil(n/60000)*60000;
  function scheduleDuration(item,parent){
    const advertised=Number(engine().serviceHours(item))*60;
    const previous=parent?Number(parent.durationMinutes||Number(parent.durationHours||0)*60||0):0;
    return Math.max(15,Math.min(43200,Math.ceil(Math.max(advertised||60,previous||0))));
  }
  function scheduleEstimate(item,neededAt,parent=null,preferredStreamId=''){
    const e=engine(),when=e.dateMs(neededAt),now=Date.now();
    if(!Number.isFinite(when)||when<=now)return {available:false,kind:'invalid_time',message:'Choose a future service date and time.'};
    const minutes=scheduleDuration(item,parent),turnaround=Math.max(0,Number(item.turnaroundMinutes||0)||0);
    const base={requestedAt:iso(when),durationMinutes:minutes,turnaroundMinutes:turnaround,checkedAt:iso(now),nextAvailableAt:null,available:false};
    if(tp72ListingIssue(item)||item.archivedAt)return {...base,kind:'unavailable',message:'This listing is temporarily unavailable while its delivery settings are corrected.'};
    const a=e.snapshot(item)||{};
    if(scheduleBlockedStates.has(lower(a.status)))return {...base,kind:'unavailable',message:'This service is currently '+String(a.status).replaceAll('_',' ')+'. Try again when the provider is available.'};
    const streams=e.eligibleStreams(item).filter(x=>!preferredStreamId||String(x.id)===String(preferredStreamId)),duration=e.usesMinutes?minutes:minutes/60;
    if(!streams.length)return {...base,kind:'unavailable',message:'No eligible service staff are currently available.'};
    const checks=at=>streams.map(stream=>({stream,check:e.streamCanTake(stream,iso(at),duration,turnaround,null)}));
    const initial=checks(when);
    if(initial.some(x=>x.check.ok))return {...base,available:true,kind:'available',nextAvailableAt:iso(when),message:'Available at your selected time. Subject to provider confirmation.'};
    // Only consider intervals which the real validator treats as blocking.
    // No client/booking identities are exposed in the response.
    const streamIds=new Set(streams.map(x=>String(x.id)));
    const blockers=e.bookings.filter(b=>streamIds.has(String(b.streamId||''))&&e.slotBlockingStatuses.has(lower(b.status))&&e.activeSlotReservation(b)).map(b=>({b,start:e.bookingStartMs(b),end:e.bookingEndMs(b)})).filter(x=>Number.isFinite(x.start)&&Number.isFinite(x.end));
    const requestedEnd=when+(minutes*1.30+turnaround)*60000;
    const overlapping=blockers.filter(x=>x.start<requestedEnd&&when<x.end);
    const temporary=x=>['agreement_ready','payment_pending'].includes(lower(x.b.status))&&!x.b.paymentVerificationRequired&&!x.b.servicePaymentReviewRequired&&!txs(bid(x.b)).some(t=>paid(t)||outstanding(t));
    const waitingVerification=x=>['agreement_ready','payment_pending'].includes(lower(x.b.status))&&!temporary(x);
    const couldFree=initial.some(({stream,check})=>{
      if(!/overlap/i.test(check.reason||''))return false;
      const own=overlapping.filter(x=>String(x.b.streamId)===String(stream.id));
      const cap=Math.max(1,Math.min(20,Number(stream.concurrentCapacity||1)));
      return own.some(temporary)&&own.filter(x=>!temporary(x)).length<cap;
    });
    const hasVerification=overlapping.some(waitingVerification);
    // A vacant interval can begin at the end of a blocking interval. Round UP to a minute
    // because datetime-local is minute precision; check the entire new duration + turnaround.
    const horizon=when+7*86400000;
    const candidates=[...new Set(blockers.map(x=>minuteCeil(x.end)).filter(t=>t>when&&t<=horizon))].sort((x,y)=>x-y);
    let alternative=null;
    for(const t of candidates){if(checks(t).some(x=>x.check.ok)){alternative=iso(t);break;}}
    const kind=couldFree?'temporary':hasVerification?'verification':initial.some(x=>/overlap/i.test(x.check.reason||''))?'booked':'unavailable';
    const message=kind==='temporary'?'Your selected time is temporarily reserved by another client. It may become free if their unpaid reservation expires.':kind==='verification'?'Your selected time is unavailable; a payment may still be under verification.':kind==='booked'?'Your selected time overlaps an existing booking.':'The provider has no available capacity at your selected time.';
    return {...base,kind,message,nextAvailableAt:alternative};
  }
  function scheduleError(plan){
    if(plan.available)return null;
    if(plan.kind==='invalid_time')return failure(plan.message,400);
    const next=plan.nextAvailableAt?new Date(plan.nextAvailableAt).toLocaleString('en-GB',{timeZone:'Africa/Lusaka',dateStyle:'medium',timeStyle:'short'}):null;
    return failure(plan.message+(next?` Next estimated vacancy: ${next} (Zambia time).`:' No confirmed vacancy found for this request time; try another time.'),plan.kind==='invalid_time'?400:409);
  }
  app.get('/api/tp66/services/:itemCode/schedule',requireAuth,async(req,res)=>{
    try{
      if(lower(req.user?.role)!=='buyer')return res.status(403).json({error:'Buyer access required.'});
      const e=engine();if(!e)return res.status(503).json({error:'Scheduling engine unavailable.'});
      await e.load();e.prune();const item=e.itemByCode(req.params.itemCode);if(!e.isService(item))return res.status(404).json({error:'Service listing not found.'});
      let parent=null;const parentId=String(req.query.rescheduleFromBookingId||'');
      if(parentId){parent=find(parentId);if(!parent||phone(parent.buyerPhone||parent.fromPhone)!==phone(req.user.phone)||String(parent.itemCode)!==String(item.code))return res.status(404).json({error:'Original service request not found.'});if(status(parent)!=='payment_window_expired'||parent.rescheduledToBookingId||parent.servicePaymentReviewRequired||txs(bid(parent)).some(t=>paid(t)||outstanding(t)))return res.status(409).json({error:'This reservation is no longer eligible for rescheduling. Open R&R.'});}
      res.set('Cache-Control','no-store');res.json({ok:true,...scheduleEstimate(item,String(req.query.neededAt||''),parent,String(req.query.preferredStreamId||''))});
    }catch(err){logError(err);res.status(503).json({error:'Could not check the current service schedule. Try again.'});}
  });
  globalThis.__tp65RescheduleCheck=(req,item,neededAt)=>{
    const parentId=String(req.body?.rescheduleFromBookingId||'');if(!parentId){const error=scheduleError(scheduleEstimate(item,neededAt,null,String(req.body?.preferredStreamId||'')));return error||{ok:true};}
    const b=find(parentId);if(!b)return failure('Original service request was not found.',404);
    if(lower(req.user?.role)!=='buyer'||phone(req.user.phone)!==phone(b.buyerPhone||b.fromPhone))return failure('Only the original buyer can reschedule.',403);
    if(status(b)==='rescheduled'||b.rescheduledToBookingId||engine().bookings.some(c=>String(c.rescheduledFromBookingId||'')===parentId))return failure('A replacement request already exists. Open it in R&R.');
    if(status(b)!=='payment_window_expired'||b.servicePaymentReviewRequired||txs(bid(b)).some(t=>paid(t)||outstanding(t)))return failure('This service cannot be rescheduled while a payment is active or requires verification.');
    if(String(item.code)!==String(b.itemCode)||phone(item.sellerPhone)!==phone(b.providerPhone||b.toPhone))return failure('Rescheduling must use the same service and provider.');
    const e=engine(), when=e.dateMs(neededAt);if(!Number.isFinite(when)||when<=Date.now())return failure('Choose a future service date and time.',400);
    const minutes=Math.max(15,Number(b.durationMinutes||Number(b.durationHours||1)*60)||60), turnaround=Number(item.turnaroundMinutes||0);
    const duplicate=e.bookings.find(c=>String(c.id)!==String(b.id)&&phone(c.buyerPhone)===phone(b.buyerPhone||b.fromPhone)&&String(c.itemCode)===String(b.itemCode)&&['pending_provider','pending','awaiting_buyer','agreement_ready','payment_pending','booked'].includes(status(c))&&e.dateMs(c.neededAt)===when);if(duplicate)return failure('You already have a request for this service at that time. Follow the existing request in R&R instead.');
    const error=scheduleError(scheduleEstimate(item,neededAt,b));if(error)return error;
    return {ok:true,parent:b};
  };
  globalThis.__tp65RescheduleFinish=async(parent,child)=>{
    if(!parent)return;stateFields(parent,'rescheduled');parent.rescheduledToBookingId=child.id;parent.updatedAt=iso(Date.now());history(parent,'rescheduled_to_new_enquiry',{bookingId:child.id});syncRows(parent,false);
    for(const r of rows(child.id)){r.rescheduledFromBookingId=bid(parent);await saveR(r);}
    await Promise.all([saveB(parent),...rows(bid(parent)).filter(r=>r!==parent).map(saveR)]);
    notify(parent.providerPhone||parent.toPhone,{type:'service_reschedule_requested',title:'Client requested a new time',message:'A new service enquiry has joined your normal queue.',requestId:child.id,itemCode:child.itemCode});
  };
  app.get('/api/tp65/scheduling-health',(req,res)=>res.json({ok:!!engine(),version:'0.66',classicSchedulingHook:!!engine(),dynamicAvailability:true,agreementWindowMinutes:10,paymentWindowMinutes:30}));
  app.get('/api/tp66/scheduling-health',(req,res)=>res.json({ok:!!engine(),version:'0.66',classicSchedulingHook:!!engine(),dynamicAvailability:true,agreementWindowMinutes:10,paymentWindowMinutes:30}));
  console.log('[TutoPay] v0.66 dynamic scheduling and expired-payment reconciliation installed');
})();


// v0.67 service delivery lifecycle (Classic engine retained)
app.get('/api/tp67/service-health',(req,res)=>res.json({ok:!!globalThis.__tp65ClassicEngine,version:'0.67',schedulingVersion:'0.66',completionThreshold:0.70}));

// v0.68: delivery view derived exclusively from the Classic booking, with a visible blocker.
globalThis.__tp68DeliveryView=(t,readError=false)=>{
  const low=v=>String(v||'').toLowerCase();
  const e=globalThis.__tp65ClassicEngine, now=Date.now();
  const b=e?.bookings.find(x=>String(x.id)===String(t.serviceBookingId));
  const st=low(t.status), pay=low(t.paymentStatus);
  const result={version:'0.72',serverNow:new Date(now).toISOString(),state:b?low(b.status):low(t.serviceFulfilmentStatus),bookingId:t.serviceBookingId,blockedReason:null,verified:false};
  if(readError||!e?.isLoaded()||!b){result.blockedReason='Service schedule could not be verified. Refresh or contact support; do not pay again.';return result;}
  if(String(b.transactionId||'')!==String(t.id)||!tpRequestPhoneMatches(b.buyerPhone,t.fromPhone)||!tpRequestPhoneMatches(b.providerPhone,t.toPhone)){result.blockedReason='Service booking and payment link do not match. Contact support.';return result;}
  Object.assign(result,{startAt:b.proposedStartAt||b.neededAt||null,graceEndsAt:b.startGraceEndsAt||null,providerStartDeadline:b.providerStartDeadline||null,startedAt:b.actualStartedAt||null,completionEligibleAt:b.completionEligibleAt||null,expectedCompletionAt:b.expectedCompletionAt||null,providerDeliveredAt:b.providerDeliveredAt||null,buyerReviewDueAt:b.buyerReviewDueAt||null,clientRatingSubmittedAt:b.clientRatingSubmittedAt||null,proposedRescheduleAt:b.proposedRescheduleAt||null});
  if(b.overrun70)result.overrun={...JSON.parse(JSON.stringify(b.overrun70)),financialSummary:globalThis.__tp71ExtensionSummary(b.overrun70),demoTopupAvailable:PAYMENTS_MODE==='demo'&&low(t.paymentProvider)==='demo',sandboxCurrency:String(process.env.MOMO_CURRENCY||'ZMW'),sandboxTopupAvailable:PAYMENTS_MODE==='mtn_sandbox'&&low(t.paymentProvider)==='mtn_momo'&&/^https:\/\/sandbox\.momodeveloper\.mtn\.com\/?$/i.test(String(process.env.MOMO_BASE_URL||''))&&dbEnabled()};
  if(pay!=='paid'){result.blockedReason='Collection is not yet confirmed by the payment partner. Re-check the existing payment; do not pay again while verification is pending.';return result;}
  const matches=transactions.filter(x=>String(x.serviceBookingId||x.requestedServiceBookingId||'')===String(b.id));
  const financial=matches.filter(x=>low(x.paymentStatus)==='paid'||x.paidAt||(!['failed','unpaid'].includes(low(x.paymentStatus))&&(x.serviceCollectionInFlight||x.paymentRef||['pending','processing','initiated','unknown'].includes(low(x.paymentStatus)))));
  if(financial.length!==1||financial[0]!==t||String(b.itemCode)!==String(t.itemCode)||!(Number(b.agreedPrice)>0)||Math.abs(Number(b.agreedPrice)-Number(t.amount))>=0.009){result.blockedReason='Payment and accepted service terms need review. Do not pay again.';return result;}
  if(t.disputeActive||b.disputeActive||st==='disputed'){result.blockedReason='Service actions paused while a dispute is open.';return result;}
  if(['completed','released','settled','refunded','partially_refunded','cancelled','canceled','failed'].includes(st))return result;
  if(b.servicePaymentReviewRequired||b.paymentVerificationRequired||t.servicePaymentReviewRequired||t.servicePaymentVerificationRequired){result.blockedReason='Payment requires verification or review. Do not pay again.';return result;}
  if(['payment_window_expired','reschedule_required_payment','payment_superseded','payment_review','rescheduled'].includes(result.state)){result.blockedReason='This payment needs review before service can start.';return result;}
  if(!['booked','awaiting_client_start','awaiting_provider_start','in_progress','completion_overdue','service_stale','service_resolution_review','provider_delivered','awaiting_rating','ready_for_release','start_window_expired','reschedule_pending_client','reschedule_pending_provider'].includes(result.state)){result.blockedReason='Payment is recorded but the booking has not entered delivery. Contact support with this transaction ID.';return result;}
  if(['booked','awaiting_client_start'].includes(result.state)&&!Number.isFinite(e.dateMs(result.startAt))){result.blockedReason='Agreed start time is missing or invalid. Contact support.';return result;}
  result.verified=true;return result;
};
app.get('/api/tp68/service-health',(req,res)=>res.json({ok:!!globalThis.__tp65ClassicEngine,version:'0.68',schedulingVersion:'0.66',completionThreshold:0.70}));

// v0.69 deployment verification (public, no account or booking details).
app.get('/api/tp69/service-health',(req,res)=>{res.set('Cache-Control','no-store');res.json({ok:!!globalThis.__tp65ClassicEngine,version:'0.69',schedulingVersion:'0.66',completionThreshold:0.70,serviceEngineLoaded:!!globalThis.__tp65ClassicEngine?.isLoaded()});});
console.log('[TutoPay] v0.69 collection confirmation and service diagnostics loaded');

// v0.70: durable booking deadlines are re-evaluated after restart and every 15 seconds.
let tp70SweepRunning=false;
setInterval(async()=>{if(tp70SweepRunning||!dbReady)return;tp70SweepRunning=true;try{const e=globalThis.__tp65ClassicEngine;await e.load();e.prune();await globalThis.__tp71ExtensionSweep?.();}catch(err){console.error('[v071] deadline sweep',err.message);}finally{tp70SweepRunning=false;}},15000).unref?.();
app.get('/api/tp70/service-health',(req,res)=>{res.set('Cache-Control','no-store');res.json({ok:!!globalThis.__tp65ClassicEngine,version:'0.70',schedulingVersion:'0.66',completionThreshold:.70,deliveryGrace:.30,staleHours:72,maxExtensions:2,liveExtensionCollections:false,serviceEngineLoaded:!!globalThis.__tp65ClassicEngine?.isLoaded()});});
app.get('/api/tp70/service-review',requireAuth,async(req,res)=>{if(!['admin','risk_agent','finance_agent','accounts_agent','accounts','compliance_agent','compliance_officer'].includes(req.user.role))return res.status(403).json({error:'Staff only'});try{const e=globalThis.__tp65ClassicEngine;await e.load();e.prune();res.set('Cache-Control','no-store');res.json({ok:true,bookings:e.bookings.filter(b=>b.overrun70&&(['service_stale','service_resolution_review'].includes(String(b.status))||(b.overrun70.settlementReviewRequired&&!['completed','case_resolved','cancelled','refunded'].includes(String(b.status))))).map(b=>({id:b.id,transactionId:b.transactionId,status:b.status,originalPrice:b.overrun70.originalPrice,extraCharge:b.overrun70.extraCharge,discount:b.overrun70.discount,staleAt:b.overrun70.staleAt,resolveBy:b.overrun70.resolveBy,reviewDueAt:b.overrun70.reviewDueAt,reason:b.overrun70.reviewReason,extensions:b.overrun70.extensions,pending:b.overrun70.pending,financialSummary:globalThis.__tp71ExtensionSummary(b.overrun70),collectionRecords:[...b.overrun70.extensions,...(b.overrun70.pending?[b.overrun70.pending]:[])].filter(q=>q.collection).map(q=>({proposalId:q.id,status:q.status,collection:q.collection}))}))});}catch(err){res.status(503).json({error:'Service review queue unavailable'});}});

app.get('/api/tp71/service-health',(req,res)=>{res.set('Cache-Control','no-store');res.json({ok:!!globalThis.__tp65ClassicEngine,version:'0.71',schedulingVersion:'0.66',completionThreshold:.70,deliveryGrace:.30,staleHours:72,maxExtensions:2,paymentMode:PAYMENTS_MODE,sandboxCurrency:String(process.env.MOMO_CURRENCY||'ZMW'),sandboxExtensionCollections:PAYMENTS_MODE==='mtn_sandbox'&&/^https:\/\/sandbox\.momodeveloper\.mtn\.com\/?$/i.test(String(process.env.MOMO_BASE_URL||''))&&dbEnabled(),liveExtensionCollections:false,adjustedSettlementExecution:false,serviceEngineLoaded:!!globalThis.__tp65ClassicEngine?.isLoaded()});});


// v0.72 — correction of service delivery configuration only.
app.get('/api/tp72/listing-health',(req,res)=>{res.set('Cache-Control','no-store');res.json({ok:true,version:'0.72',serviceEngineVersion:'0.71',deliveryCompatibility:true,existingListingCorrection:true,privatePremisesPin:true});});
app.patch('/api/tp72/services/:id/delivery',requireAuth,async(req,res)=>{
  try{
    if(!['seller','service_provider','admin'].includes(String(req.user.role||'')))return res.status(403).json({error:'Service provider access required.'});
    const key=String(req.params.id||'');
    const e=globalThis.__tp65ClassicEngine;if(!e)return res.status(503).json({error:'Service engine unavailable.'});
    await e.load();
    let item;
    if(dbEnabled()){
      const r=await _pgPool.query('SELECT data FROM tutopay_items WHERE id=$1 OR code=$1 ORDER BY updated_at DESC LIMIT 1',[key]);item=r.rows?.[0]?.data;
    }else item=items.find(x=>String(x.id)===key||String(x.code)===key);
    if(!tp72IsService(item)||item.archivedAt)return res.status(404).json({error:'Service listing not found.'});
    if(req.user.role!=='admin'&&!tpRequestPhoneMatches(req.user.phone,item.sellerPhone))return res.status(403).json({error:'You can only correct your own service listings.'});
    const body=req.body||{},deliveryMode=String(body.deliveryMode||'').trim(),operatingMode=String(body.operatingMode||'').trim();
    const needsPin=['provider_location','hybrid'].includes(deliveryMode);
    const pin=needsPin?(Object.prototype.hasOwnProperty.call(body,'serviceLocationPin')?tp72Pin(body.serviceLocationPin):tp72Pin(item.serviceLocationPin)):null;
    const issue=tp72DeliveryError(deliveryMode,operatingMode,!!pin);if(issue)return res.status(400).json({error:issue,code:'SERVICE_LISTING_INVALID'});
    const changed=deliveryMode!==item.deliveryMode||operatingMode!==item.operatingMode||(needsPin&&Object.prototype.hasOwnProperty.call(body,'serviceLocationPin'));
    // Don't change a valid advertised configuration while unfinalized agreements are being negotiated.
    // A previously invalid listing can be repaired; existing paid agreements use their own stored fulfilment data.
    if(changed&&e.bookings.some(b=>String(b.itemCode)===String(item.code)&&(['agreement_ready','payment_pending','awaiting_payment','fulfilment_pending','awaiting_fulfilment','awaiting_client_fulfilment','reschedule_required_payment'].includes(String(b.status||'').toLowerCase())||(!tp72ListingIssue(item)&&['pending','pending_provider','awaiting_buyer'].includes(String(b.status||'').toLowerCase())))))return res.status(409).json({error:'Resolve current unpaid service agreements before changing delivery settings. Existing paid services retain their own terms.'});
    const patch={deliveryMode,operatingMode,serviceLocationPin:pin,updatedAt:nowIso()};
    let saved={...item,...patch};
    if(dbEnabled()){
      // Merge only these fields; optimistic comparison prevents concurrent delivery edits overwriting each other.
      const r=await _pgPool.query(`UPDATE tutopay_items SET data=data || $2::jsonb,updated_at=NOW() WHERE id=$1 AND COALESCE(data->>'deliveryMode','')=$3 AND COALESCE(data->>'operatingMode','')=$4 AND COALESCE(data->'serviceLocationPin','null'::jsonb)=$5::jsonb AND COALESCE(data->>'archivedAt','')='' RETURNING data`,[String(item.id),JSON.stringify(patch),String(item.deliveryMode||''),String(item.operatingMode||''),JSON.stringify(item.serviceLocationPin??null)]);
      if(!r.rows?.length)return res.status(409).json({error:'The listing changed. Refresh and try again.'});saved=r.rows[0].data;
    }
    const index=items.findIndex(x=>String(x.id)===String(saved.id));if(index>=0)Object.assign(items[index],saved);else items.push(saved);
    try{logAudit(req,'service_delivery_settings_corrected_v072',{itemCode:saved.code,deliveryMode,operatingMode,hasPin:!!pin});}catch(_){}
    return res.json({ok:true,item:tp72CatalogueItem(saved)});
  }catch(err){console.error('[tp72] listing correction failed',err.message);return res.status(503).json({error:'Could not save service delivery settings. Please retry.'});}
});
