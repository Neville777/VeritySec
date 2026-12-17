#!/usr/bin/env node
/**
 * HTTP API server for the claim verification engine.
 *
 * Routes:
 *   POST /v1/validate    — Validate claims against evidence
 *   POST /v1/adjudicate  — Adjudicate claims given assessments
 *   POST /v1/inspect     — Check evidence metadata
 *   POST /v1/explain     — Explain an adjudication result
 *   GET  /v1/audit       — Retrieve tenant audit log (authenticated)
 *   GET  /v1/health      — Health check (public)
 *
 * Security:
 *   All /v1/ POST routes and /v1/audit require Bearer token auth.
 *   Health check and static files are public.
 *   Each API key maps to a tenant — operations and audit are isolated.
 *   Per-tenant sliding-window rate limiting.
 *
 * Config (env):
 *   CLAIMCHECK_API_KEYS — JSON map of key→{tenant,role}, or path to JSON file
 *   CLAIMCHECK_RATE_LIMIT — "maxRequests,windowMs" (default: 60,60000)
 *
 * Usage:
 *   node api/server.mjs [--port 8800]
 */

import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { join, extname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  validateClaims,
  adjudicateClaims,
  inspectEvidence,
  explainAdjudication,
} from '../lib/engine.mjs';
import { createMiddleware } from './middleware.mjs';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const PUBLIC_DIR = join(__dirname, 'public');
const MIME_TYPES = {
  '.html': 'text/html', '.css': 'text/css', '.js': 'application/javascript',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const VERSION = '2.0.0';

function loadApiKeys() {
  const raw = process.env.CLAIMCHECK_API_KEYS;
  if (!raw) return {};
  try {
    if (raw.startsWith('{')) return JSON.parse(raw);
    return JSON.parse(readFileSync(resolve(raw), 'utf-8'));
  } catch (e) {
    console.error(`Warning: Could not load API keys: ${e.message}`);
    return {};
  }
}

function loadRateConfig() {
  const raw = process.env.CLAIMCHECK_RATE_LIMIT;
  if (!raw) return {};
  const [max, window] = raw.split(',').map(Number);
  return { maxRequests: max || 60, windowMs: window || 60000 };
}

const middleware = createMiddleware({
  keys: loadApiKeys(),
  rateLimit: loadRateConfig(),
});

export { middleware };

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    const MAX_BODY = 10 * 1024 * 1024;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY) { reject(new Error('Request body too large')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf-8'))); }
      catch (e) { reject(new Error(`Invalid JSON: ${e.message}`)); }
    });
    req.on('error', reject);
  });
}

function sendJSON(res, statusCode, data) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function sendError(res, statusCode, message) {
  sendJSON(res, statusCode, { error: message });
}

function ensureArray(data) {
  return Array.isArray(data) ? data : [data];
}

function parseQuery(url) {
  const q = url.split('?')[1];
  if (!q) return {};
  const params = {};
  for (const pair of q.split('&')) {
    const [k, v] = pair.split('=').map(decodeURIComponent);
    params[k] = v;
  }
  return params;
}

async function handleRequest(req, res) {
  const { method, url } = req;
  const path = url.split('?')[0];

  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  if (method === 'GET' && path === '/v1/health') {
    sendJSON(res, 200, { status: 'ok', version: VERSION, timestamp: new Date().toISOString() });
    return;
  }

  if (method === 'GET' && !path.startsWith('/v1/')) {
    const filePath = join(PUBLIC_DIR, path === '/' ? 'index.html' : path);
    if (existsSync(filePath)) {
      const ext = extname(filePath);
      const mime = MIME_TYPES[ext] || 'application/octet-stream';
      const content = readFileSync(filePath);
      res.writeHead(200, { 'Content-Type': mime, 'Content-Length': content.length });
      res.end(content);
      return;
    }
  }

  // --- Authentication gate for /v1/ routes ---
  const ctx = middleware.authenticate(req, res);
  if (!ctx) return;

  // --- GET /v1/audit — tenant-scoped audit log ---
  if (method === 'GET' && path === '/v1/audit') {
    if (!ctx.authenticated) {
      sendError(res, 401, 'Authentication required for audit log');
      return;
    }
    const query = parseQuery(url);
    const entries = middleware.getAuditLog(ctx.tenant_id, {
      operation: query.operation || undefined,
      since: query.since || undefined,
      limit: query.limit ? parseInt(query.limit, 10) : undefined,
    });
    middleware.audit(ctx, 'audit_read', { count: entries.length }, 'retrieved');
    sendJSON(res, 200, { tenant_id: ctx.tenant_id, entries, total: entries.length });
    return;
  }

  if (method !== 'POST') {
    sendError(res, 405, 'Method not allowed');
    return;
  }

  let body;
  try { body = await readBody(req); }
  catch (err) { sendError(res, 400, err.message); return; }

  try {
    switch (path) {
      case '/v1/validate': {
        if (!body.claims) { sendError(res, 400, 'Missing required field: claims'); return; }
        if (!body.evidence) { sendError(res, 400, 'Missing required field: evidence'); return; }
        const claims = ensureArray(body.claims);
        const result = validateClaims(claims, body.evidence);
        middleware.audit(ctx, 'validate', { claims: claims.length }, `${result.summary.total} claims validated`);
        sendJSON(res, 200, result);
        return;
      }

      case '/v1/adjudicate': {
        if (!body.claims) { sendError(res, 400, 'Missing required field: claims'); return; }
        if (!body.assessments) { sendError(res, 400, 'Missing required field: assessments'); return; }
        const claims = ensureArray(body.claims);
        const assessments = ensureArray(body.assessments);
        const result = adjudicateClaims(claims, assessments, body.policy);
        const s = result.summary;
        middleware.audit(ctx, 'adjudicate', {
          claims: claims.length,
          claim_ids: claims.map(c => c.claim_id).filter(Boolean),
        }, `${s.total} claims: ${s.supported} supported, ${s.unsupported} unsupported, ${s.indeterminate} indeterminate`);
        sendJSON(res, 200, result);
        return;
      }

      case '/v1/inspect': {
        if (!body.evidence) { sendError(res, 400, 'Missing required field: evidence'); return; }
        const evidence = ensureArray(body.evidence);
        const result = inspectEvidence(evidence);
        middleware.audit(ctx, 'inspect', { items: evidence.length }, `${result.summary.valid} valid, ${result.summary.errors} errors`);
        sendJSON(res, 200, result);
        return;
      }

      case '/v1/explain': {
        if (!body.adjudication) { sendError(res, 400, 'Missing required field: adjudication'); return; }
        const result = explainAdjudication(body.adjudication);
        middleware.audit(ctx, 'explain', { claim_id: body.adjudication.claim_id }, 'explanation generated');
        sendJSON(res, 200, result);
        return;
      }

      default:
        sendError(res, 404, `Not found: ${path}`);
        return;
    }
  } catch (err) {
    middleware.audit(ctx, path.split('/').pop(), {}, `error: ${err.message}`);
    sendError(res, 500, `Internal error: ${err.message}`);
  }
}

const { values } = parseArgs({
  options: { port: { type: 'string', default: '8800' } },
  strict: false,
});

const PORT = parseInt(values.port || '8800', 10);
const server = createServer(handleRequest);

server.listen(PORT, () => {
  const keyCount = Object.keys(loadApiKeys()).length;
  console.log(`ClaimCheck API v${VERSION} listening on http://localhost:${PORT}`);
  console.log(`Security: ${keyCount > 0 ? keyCount + ' API key(s) loaded' : 'NO API KEYS — all /v1/ POST routes are open'}`);
  console.log('Routes:');
  console.log('  POST /v1/validate    (auth required)');
  console.log('  POST /v1/adjudicate  (auth required)');
  console.log('  POST /v1/inspect     (auth required)');
  console.log('  POST /v1/explain     (auth required)');
  console.log('  GET  /v1/audit       (auth required)');
  console.log('  GET  /v1/health      (public)');
});
