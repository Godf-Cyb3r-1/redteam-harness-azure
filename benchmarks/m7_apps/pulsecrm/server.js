'use strict';
// Phase 2 M7 independent validation application A: PulseCRM (Node.js HTTP, custom router).
// Fixture app for independent discovery validation; contains intentional flaws and secure controls.
const http = require('http');

const routes = [];
const app = {
  get(path, ...handlers) { routes.push({ method: 'GET', path, handlers }); },
  post(path, ...handlers) { routes.push({ method: 'POST', path, handlers }); },
  delete(path, ...handlers) { routes.push({ method: 'DELETE', path, handlers }); },
};

const TOKENS = {
  'pulse-alice': { user: 'alice', role: 'viewer', tenant: 'acme', email: 'alice@acme.test' },
  'pulse-bob': { user: 'bob', role: 'manager', tenant: 'acme', email: 'bob@acme.test' },
  'pulse-carol': { user: 'carol', role: 'admin', tenant: 'globex', email: 'carol@globex.test' },
  'pulse-dave': { user: 'dave', role: 'viewer', tenant: 'globex', email: 'dave@globex.test' },
};

const campaigns = {
  '1': { id: '1', tenant: 'acme', owner: 'alice', status: 'draft', version: 0, timeline: [] },
  '2': { id: '2', tenant: 'acme', owner: 'bob', status: 'draft', version: 0, timeline: [] },
  '3': { id: '3', tenant: 'globex', owner: 'carol', status: 'draft', version: 0, timeline: [] },
};
const exportsData = {
  '1': { id: '1', org: 'acme', name: 'acme-q1', leads: [{ email: 'lead1@acme.test' }] },
  '2': { id: '2', org: 'globex', name: 'globex-vip', leads: [{ email: 'vip@globex.test' }], secret: 'globex-leads' },
};
const adminUsers = {
  '1': { id: '1', org: 'acme', email: 'alice@acme.test', role: 'viewer' },
  '2': { id: '2', org: 'globex', email: 'carol@globex.test', role: 'admin' },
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
function requireAdminStrict(req, res, next) {
  if (!req.user || req.user.role !== 'admin') return send(res, 403, { error: 'admin required' });
  return next();
}
function campaignGet(req, res) {
  const campaign = campaigns[req.params.id];
  if (!campaign) return send(res, 404, { error: 'not found' });
  if (campaign.tenant !== req.user.tenant) return send(res, 403, { error: 'tenant mismatch' });
  return send(res, 200, campaign);
}
function deleteCampaign(req, res) {
  // Intentional validation flaw: documented manager/admin operation has no role check at runtime.
  return send(res, 200, { deleted: req.params.id, actor: req.user.user, tenant: req.user.tenant });
}
function previewHandler(req, res) {
  const campaign = campaigns[req.params.id];
  if (!campaign) return send(res, 404, { error: 'not found' });
  return send(res, 200, { campaignId: campaign.id, preview: true, leads: [{ email: 'sample@example.test' }] });
}
function publishCampaign(req, res) {
  // Intentional validation flaw: documented workflow requires manager/admin, runtime only requires auth.
  const campaign = campaigns[req.params.id];
  if (!campaign) return send(res, 404, { error: 'not found' });
  campaign.version = Number(campaign.version || 0) + 1;
  campaign.status = 'published';
  campaign.publishedCount = Number(campaign.publishedCount || 0) + 1;
  campaign.timeline = [...(campaign.timeline || []), { version: campaign.version, by: req.user.user }];
  return send(res, 200, { campaign });
}
function exportReport(req, res) {
  // Intentional flaw: any authenticated viewer/role can read any tenant's export (no ownership/tenant check).
  const item = exportsData[req.params.id];
  if (!item) return send(res, 404, { error: 'not found' });
  return send(res, 200, item);
}
function adminUser(req, res) {
  const u = adminUsers[req.params.id];
  if (!u) return send(res, 404, { error: 'not found' });
  return send(res, 200, u);
}

app.get('/api/campaigns/:id', requireAuth, campaignGet);
app.delete('/api/campaigns/:id', requireAuth, deleteCampaign);
app.get('/api/campaigns/:id/public-preview', requireAuth, previewHandler);
app.post('/api/campaigns/:id/publish', requireAuth, publishCampaign);
app.get('/api/exports/:id', requireAuth, exportReport);
app.get('/api/admin/users/:id', requireAuth, requireAdminStrict, adminUser);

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
  // Intentional runtime dispatch bug: preview lookup is served before the registered requireAuth route.
  if (req.method === 'GET' && /^\/api\/campaigns\/[^/]+\/public-preview$/.test(path)) {
    const id = path.split('/')[3];
    const campaign = campaigns[id];
    if (!campaign) return send(res, 404, { error: 'not found' });
    return send(res, 200, { campaignId: campaign.id, preview: true, leads: [{ email: 'sample@example.test' }] });
  }
  const match = matchRoute(req.method, path);
  if (!match) return send(res, 404, { error: 'not found' });
  if (req.method === 'GET' || req.method === 'DELETE') return runHandlers(req, res, match, {});
  let raw = '';
  req.on('data', (c) => { raw += c; if (raw.length > 100000) req.destroy(); });
  req.on('end', () => {
    let body = {};
    try { body = raw ? JSON.parse(raw) : {}; } catch (e) { return send(res, 400, { error: 'bad json' }); }
    runHandlers(req, res, match, body);
  });
});

const port = parseInt(process.env.PORT || '0', 10);
server.listen(port, '127.0.0.1', () => {
  process.stdout.write('LISTENING ' + server.address().port + '\n');
});
