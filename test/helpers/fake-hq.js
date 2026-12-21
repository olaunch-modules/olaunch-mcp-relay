// A fake HQ for enrolment (G27 5): the request, the signed poll (checked as HQ will: the JWS
// verifies with the request's JWK, its kid, the request id, the poll secret, a ts within 60 s),
// the decline (the same checks, its own typ), and test hooks to approve or deny by the code the
// person typed. As HQ does, an approval by another account than the request's approver_login is
// refused, and every approved answer names the approver's login.

import http from 'node:http';
import crypto from 'node:crypto';
import { verifyCompactJws, thumbprint } from '../../src/keys.js';

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export const APPROVER = 'sam@acme.com';

export async function startFakeHq({ approveUrl, declineStatus = 200, confirms = 1 } = {}) {
  const requests = new Map();
  const log = [];
  const pollFailures = [];
  const declines = [];
  let onRequest = null;
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      log.push({ method: req.method, url: req.url, headers: { ...req.headers }, body });
      const json = (status, value) => res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(value));
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        return json(400, { code: 'bad_request' });
      }
      if (req.method === 'POST' && req.url === '/mcp-relay/v1/requests') {
        // as HQ: a command that doesn't confirm the approver (or not as this HQ wants) is told to update
        if (parsed?.confirms !== confirms) return json(426, { error: 'update_required', message: 'Update the command.' });
        const code = Array.from(crypto.randomBytes(8), (b) => CROCKFORD[b & 31]).join('');
        const id = `rq_${crypto.randomBytes(9).toString('base64url')}`;
        const entry = { id, code, pollSecret: crypto.randomBytes(24).toString('base64url'), body: parsed, state: 'pending', answer: null };
        requests.set(id, entry);
        onRequest?.(entry);
        return json(201, {
          request_id: id,
          code: `${code.slice(0, 4)}-${code.slice(4)}`,
          poll_secret: entry.pollSecret,
          approve_url: approveUrl ? approveUrl(entry) : `http://127.0.0.1:${server.address().port}/my/mcp-relay`,
          expires_in: 600,
        });
      }
      const m = /^\/mcp-relay\/v1\/requests\/([^/]+)\/(poll|decline)$/.exec(req.url);
      if (req.method === 'POST' && m) {
        const entry = requests.get(decodeURIComponent(m[1]));
        if (!entry) return json(404, { code: 'not_found' });
        const checked = verifyCompactJws(parsed.jws, entry.body.jwk);
        const p = checked?.payload;
        const ok = checked && checked.header.kid === thumbprint(entry.body.jwk) && checked.header.typ === `olaunch-mcp-relay-${m[2]}`
          && p.request_id === entry.id && p.poll_secret === entry.pollSecret && Math.abs(p.ts - Date.now() / 1000) <= 60;
        if (!ok) {
          pollFailures.push(entry.id);
          return json(401, { code: 'bad_signature' });
        }
        if (m[2] === 'decline') {
          if (declineStatus !== 200) return json(declineStatus, { code: 'unavailable' });
          entry.state = 'declined';
          declines.push(entry.id);
          return json(200, { state: 'declined' });
        }
        if (entry.state === 'declined') return json(200, { state: 'closed' });
        if (entry.state === 'approved') {
          entry.state = 'claimed';
          return json(200, entry.answer);
        }
        return json(200, { state: entry.state });
      }
      return json(404, { code: 'not_found' });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    port,
    base: `http://127.0.0.1:${port}`,
    requests,
    log,
    pollFailures,
    declines,
    onRequest: (fn) => { onRequest = fn; },
    // the person types the code on the approve page; `unchecked` lets a test play an HQ that
    // ignores the request's approver_login
    approveByCode(code, answer, { unchecked = false } = {}) {
      const typed = code.replace(/-/g, '');
      const entry = [...requests.values()].find((e) => e.code === typed && e.state === 'pending');
      if (!entry) return false;
      const full = { approver_login: APPROVER, ...answer };
      const wanted = entry.body.approver_login;
      if (!unchecked && wanted && wanted.toLowerCase() !== full.approver_login.toLowerCase()) return false;
      entry.state = 'approved';
      entry.answer = full;
      return entry;
    },
    deny(code) {
      const entry = [...requests.values()].find((e) => e.code === code.replace(/-/g, ''));
      if (entry) entry.state = 'denied';
      return entry;
    },
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }),
  };
}
