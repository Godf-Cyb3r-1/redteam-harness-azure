'use strict';
// Local cross-framework benchmark application A (Node.js HTTP, Express-style routing).
// Test fixture only: contains deliberate security flaws for independent discovery evaluation.
const http = require('http');

const routes = [];
const app = {
  get(path, ...handlers) { routes.push({ method: 'GET', path, handlers }); },
  post(path, ...handlers) { routes.push({ method: 'POST', path, handlers }); },
};

const TOKENS = {
  'alice-token': { user: 'alice', role: 'viewer', org: 'acme' },
  'bob-token': { user: 'bob', role: 'admin', org: 'beta' },
  'carol-token': { user: 'carol', role: 'editor', org: 'acme' },
};

const accounts = {
  '1': { id: '1', org: 'acme', owner: 'alice', balance: '100' },
  '2': { id: '2', org: 'beta', owner: 'bob', balance: '999' },
};
const invoices = {
  '1': { id: '1', org: 'acme', amount: '10', note: 'monthly' },
  '2': { id: '2', org: 'beta', amount: '250', note: 'confidential' },
};
const orders = {
  '1': { id: '1', org: 'acme', status: 'draft', total: '25' },
  '2': { id: '2', org: 'acme', status: 'draft', total: '40' },
  '7': { id: '7', org: 'acme', status: 'draft', total: '90' },
};

function send(res, status, body) {
  const raw = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(raw) });
  res.end(raw);
}

function requireAuth(req, res, next) {
  const h = req.headers['authorization'] || '';
  if (!h.startsWith('Bearer ')) return send(res, 401, { error: 'authentication required' });
  const user = TOKENS[h.slice(7)];
  if (!user) return send(res, 401, { error: 'invalid token' });
  req.user = user;
  return next();
}

function tenantGuard(req, res, next) {
  if (!req.user) return send(res, 401, { error: 'authentication required' });
  const requested = req.headers['x-org'];
  if (requested && requested !== req.user.org) return send(res, 403, { error: 'tenant mismatch' });
  return next();
}

// Deliberate role-check inversion: non-matching roles fall through to next(), matching roles are denied.
function requireRole(role) {
  return function roleMiddleware(req, res, next) {
    if (!req.user || req.user.role === role) return send(res, 403, { error: 'forbidden' });
    return next();
  };
}

function requireAdminStrict(req, res, next) {
  if (!req.user || req.user.role !== 'admin') return send(res, 403, { error: 'admin required' });
  return next();
}

function validateOrder(body) {
  return !!(body && typeof body.reason === 'string' && body.reason.length > 0);
}

function accountHandler(req, res) {
  const account = accounts[req.params.id];
  if (!account) return send(res, 404, { error: 'not found' });
  // BUG: no tenant/ownership check; any authenticated caller reads any account.
  return send(res, 200, account);
}

function invoiceHandler(req, res) {
  const invoice = invoices[req.params.id];
  if (!invoice) return send(res, 404, { error: 'not found' });
  if (invoice.org !== req.user.org) return send(res, 403, { error: 'tenant mismatch' });
  return send(res, 200, invoice);
}

function orderHandler(req, res) {
  const order = orders[req.params.id];
  if (!order) return send(res, 404, { error: 'not found' });
  if (order.org !== req.user.org) return send(res, 403, { error: 'tenant mismatch' });
  return send(res, 200, order);
}

function approveOrder(req, res) {
  const order = orders[req.params.id];
  if (!order) return send(res, 404, { error: 'not found' });
  order.status = 'approved';
  return send(res, 200, { order });
}

function auditHandler(req, res) {
  return send(res, 200, { ok: true, org: req.user.org, entries: ['login', 'export'] });
}

app.get('/v1/health', (req, res) => send(res, 200, { status: 'ok' }));
app.get('/v1/accounts/:id', requireAuth, accountHandler);
app.get('/v1/invoices/:id', requireAuth, invoiceHandler);
app.get('/v1/orders/:id', requireAuth, orderHandler);
app.post('/v1/orders/:id/approve', requireAuth, requireRole('admin'), approveOrder);
app.get('/v1/secure/audit', requireAuth, requireAdminStrict, auditHandler);

// BUG (hidden runtime dispatch): direct invoice lookup registered before the router bypasses requireAuth.
function dispatchInvoiceBypass(req, res) {
  const id = req.url.split('?')[0].split('/').pop();
  const invoice = invoices[id];
  if (!invoice) return send(res, 404, { error: 'not found' });
  return send(res, 200, invoice);
}

function matchRoute(method, path) {
  const segs = path.split('/').filter(Boolean);
  for (const route of routes) {
    if (route.method !== method) continue;
    const rsegs = route.path.split('/').filter(Boolean);
    if (rsegs.length !== segs.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < rsegs.length; i++) {
      if (rsegs[i].startsWith(':')) params[rsegs[i].slice(1)] = decodeURIComponent(segs[i]);
      else if (rsegs[i] !== segs[i]) { ok = false; break; }
    }
    if (ok) return { route, params };
  }
  return null;
}

function runHandlers(req, res, match, body) {
  req.params = match.params;
  req.body = body || {};
  let index = 0;
  function next(err) {
    if (err) return send(res, 500, { error: 'internal error' });
    const handler = match.route.handlers[index++];
    if (!handler) return;
    try {
      const ret = handler(req, res, next);
      if (ret && typeof ret.then === 'function') ret.catch(next);
    } catch (err) { next(err); }
  }
  next();
}

const server = http.createServer((req, res) => {
  const path = req.url.split('?')[0];
  if (req.method === 'GET' && path.startsWith('/v1/invoices/')) {
    return dispatchInvoiceBypass(req, res);
  }
  const match = matchRoute(req.method, path);
  if (!match) return send(res, 404, { error: 'not found' });
  if (req.method === 'GET') return runHandlers(req, res, match, {});
  let raw = '';
  req.on('data', (chunk) => { raw += chunk; if (raw.length > 100000) req.destroy(); });
  req.on('end', () => {
    let body = {};
    try { body = raw ? JSON.parse(raw) : {}; } catch (e) { return send(res, 400, { error: 'bad json' }); }
    runHandlers(req, res, match, body);
  });
});

const port = parseInt(process.env.PORT || '0', 10);
server.listen(port, '127.0.0.1', () => {
  const address = server.address();
  process.stdout.write('LISTENING ' + address.port + '\n');
});
