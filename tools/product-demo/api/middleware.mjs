/**
 * Security middleware for the ClaimCheck HTTP API.
 *
 * - API key authentication (Bearer token)
 * - Tenant isolation (key → tenant_id)
 * - Sliding-window rate limiting (per tenant)
 * - Per-tenant audit logging
 *
 * Usage:
 *   const mw = createMiddleware({ keys: { 'key1': { tenant: 't1' } } });
 *   // in request handler:
 *   const ctx = mw.authenticate(req, res); // returns null on failure (already responded)
 *   if (!ctx) return;
 *   mw.audit(ctx, 'adjudicate', { claims: 1 }, 'supported');
 */

import { createHash, timingSafeEqual } from 'node:crypto';

const DEFAULT_RATE_LIMIT = { windowMs: 60_000, maxRequests: 60 };

export function createMiddleware(config = {}) {
  const keys = config.keys || {};
  const rateConfig = { ...DEFAULT_RATE_LIMIT, ...config.rateLimit };
  const auditLog = [];
  const rateBuckets = new Map();

  function hashKey(key) {
    return createHash('sha256').update(key).digest('hex').slice(0, 16);
  }

  const keyCount = Object.keys(keys).length;

  function authenticate(req, res) {
    const path = (req.url || '').split('?')[0];

    if (path === '/v1/health' || !path.startsWith('/v1/')) {
      return { tenant_id: '_public', role: 'public', authenticated: false };
    }

    // No keys configured — open mode (dev/testing)
    if (keyCount === 0) {
      return { tenant_id: '_default', role: 'admin', authenticated: false };
    }

    const authHeader = req.headers['authorization'];
    if (!authHeader) {
      sendErr(res, 401, 'Missing Authorization header');
      return null;
    }

    const match = authHeader.match(/^Bearer\s+(\S+)$/i);
    if (!match) {
      sendErr(res, 401, 'Invalid Authorization format — expected: Bearer <api-key>');
      return null;
    }

    const providedKey = match[1];
    const keyConfig = keys[providedKey];
    if (!keyConfig) {
      sendErr(res, 403, 'Invalid API key');
      return null;
    }

    const rateLimitResult = checkRateLimit(keyConfig.tenant);
    if (!rateLimitResult.allowed) {
      res.setHeader('Retry-After', Math.ceil(rateLimitResult.retryAfterMs / 1000));
      sendErr(res, 429, `Rate limit exceeded — ${rateConfig.maxRequests} requests per ${rateConfig.windowMs / 1000}s`);
      return null;
    }

    return {
      tenant_id: keyConfig.tenant,
      role: keyConfig.role || 'user',
      authenticated: true,
      key_fingerprint: hashKey(providedKey),
    };
  }

  function checkRateLimit(tenantId) {
    const now = Date.now();
    const windowStart = now - rateConfig.windowMs;

    if (!rateBuckets.has(tenantId)) {
      rateBuckets.set(tenantId, []);
    }

    const bucket = rateBuckets.get(tenantId);
    while (bucket.length > 0 && bucket[0] < windowStart) {
      bucket.shift();
    }

    if (bucket.length >= rateConfig.maxRequests) {
      const oldestInWindow = bucket[0];
      const retryAfterMs = oldestInWindow + rateConfig.windowMs - now;
      return { allowed: false, retryAfterMs };
    }

    bucket.push(now);
    return { allowed: true };
  }

  function audit(ctx, operation, input, outcomeSummary) {
    const entry = {
      id: `audit_${Date.now()}_${auditLog.length}`,
      timestamp: new Date().toISOString(),
      tenant_id: ctx.tenant_id,
      key_fingerprint: ctx.key_fingerprint || null,
      operation,
      input_summary: input,
      outcome_summary: outcomeSummary,
    };
    auditLog.push(entry);
    return entry;
  }

  function getAuditLog(tenantId, opts = {}) {
    let entries = auditLog.filter(e => e.tenant_id === tenantId);
    if (opts.operation) entries = entries.filter(e => e.operation === opts.operation);
    if (opts.since) entries = entries.filter(e => e.timestamp >= opts.since);
    if (opts.limit) entries = entries.slice(-opts.limit);
    return entries;
  }

  function getTenantIds() {
    const tenants = new Set();
    for (const cfg of Object.values(keys)) {
      tenants.add(cfg.tenant);
    }
    return [...tenants];
  }

  function sendErr(res, code, message) {
    const body = JSON.stringify({ error: message });
    res.writeHead(code, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  return {
    authenticate,
    audit,
    getAuditLog,
    getTenantIds,
    get auditLog() { return auditLog; },
  };
}
