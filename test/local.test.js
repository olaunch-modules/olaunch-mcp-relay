// The relay's session with a real local MCP server, over stdio and over loopback HTTP (JSON and
// SSE): ids remapped so callers never collide, initialize answered from the session, the
// server's own requests refused, notifications dropped, limits, deadlines, cancels, restarts and
// redirects.

import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { LocalSession, LocalError } from '../src/local/session.js';
import { StdioTransport, MAX_LINE_BYTES } from '../src/local/stdio.js';
import { HttpTransport } from '../src/local/http.js';
import { startHttpMcp } from './fixtures/http-server.js';

const FIXTURE = fileURLToPath(new URL('./fixtures/stdio-server.js', import.meta.url));
const fast = { clientVersion: '0.1.0', restarts: [30, 100, 200], healthyMs: 1000 };

async function up(session) {
  if (session.state === 'up') return;
  const run = session.run();
  session.runPromise = run;
  while (session.state !== 'up') {
    const [s] = await once(session, 'status');
    if (s.local === 'up') break;
  }
}

const call = (session, id, name, args, opts) => session.call({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }, opts);
const textOf = (answer) => answer.result.content[0].text;

test('stdio: initialize is answered from the session, ids are remapped and restored', async () => {
  const session = new LocalSession(new StdioTransport([process.execPath, FIXTURE], { stderr: 'tail' }), fast);
  try {
    await up(session);
    assert.equal(session.toolsCount, 9);
    assert.match(session.toolsHash, /^[0-9a-f]{64}$/);
    const init = await session.call({ jsonrpc: '2.0', id: 'caller-init', method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: { sampling: {} }, clientInfo: { name: 'x', version: '1' } } });
    assert.equal(init.id, 'caller-init');
    assert.equal(init.result.serverInfo.name, 'fixture-stdio');
    // two callers both using id 1 at once
    const [a, b] = await Promise.all([call(session, 1, 'echo', { text: 'A' }), call(session, 1, 'echo', { text: 'B' })]);
    assert.deepEqual([a.id, b.id, textOf(a), textOf(b)], [1, 1, 'A', 'B']);
    const ids = JSON.parse(textOf(await call(session, 'x', 'ids', {})));
    assert.ok(ids.every((id) => /^olr-(i)?[0-9]+$/.test(id)), JSON.stringify(ids));
    assert.equal(new Set(ids).size, ids.length, 'every id the server saw was unique');
    const who = JSON.parse(textOf(await call(session, 2, 'whoami', {})));
    assert.equal(who.initializeCount, 1, 'the caller\'s initialize never reached the server');
    assert.equal(await session.call({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  } finally {
    await session.stop();
  }
});

test('stdio: the server\'s sampling request is refused with a JSON-RPC error', async () => {
  const session = new LocalSession(new StdioTransport([process.execPath, FIXTURE], { stderr: 'tail' }), fast);
  try {
    await up(session);
    const answer = JSON.parse(textOf(await call(session, 3, 'sample', {})));
    assert.equal(answer.code, -32601);
    assert.match(answer.message, /does not support sampling\/createMessage/);
  } finally {
    await session.stop();
  }
});

test('stdio: a deadline or cancel aborts the call and tells the server', async () => {
  const session = new LocalSession(new StdioTransport([process.execPath, FIXTURE], { stderr: 'tail' }), fast);
  try {
    await up(session);
    const controller = new AbortController();
    setTimeout(() => controller.abort(new LocalError('deadline')), 50);
    await assert.rejects(call(session, 4, 'slow', { ms: 2000 }, { signal: controller.signal }), (e) => e.code === 'deadline');
    const who = JSON.parse(textOf(await call(session, 5, 'whoami', {})));
    assert.equal(who.cancelled.length, 1);
    assert.match(who.cancelled[0], /^olr-[0-9]+$/);
  } finally {
    await session.stop();
  }
});

test('stdio: an answer line over the frame limit is too_large, and the session carries on', async () => {
  const session = new LocalSession(new StdioTransport([process.execPath, FIXTURE], { stderr: 'tail' }), fast);
  try {
    await up(session);
    await assert.rejects(call(session, 6, 'big', { bytes: MAX_LINE_BYTES + 10 }), (e) => e.code === 'too_large');
    assert.equal(textOf(await call(session, 7, 'echo', { text: 'still here' })), 'still here');
  } finally {
    await session.stop();
  }
});

test('stdio: a crash fails calls local_down, reports down, and the server is started again', async () => {
  const session = new LocalSession(new StdioTransport([process.execPath, FIXTURE], { stderr: 'tail' }), fast);
  const states = [];
  session.on('status', (s) => states.push(s.local));
  try {
    await up(session);
    const first = JSON.parse(textOf(await call(session, 8, 'whoami', {}))).pid;
    await assert.rejects(call(session, 9, 'crash', {}), (e) => e.code === 'local_down');
    await assert.rejects(call(session, 10, 'echo', { text: 'x' }), (e) => e.code === 'local_down');
    while (session.state !== 'up') await once(session, 'status');
    const second = JSON.parse(textOf(await call(session, 11, 'whoami', {}))).pid;
    assert.notEqual(first, second);
    assert.deepEqual(states.slice(0, 3), ['up', 'down', 'up']);
  } finally {
    await session.stop();
  }
});

test('stdio: tools/list_changed makes the relay list the tools again', async () => {
  const session = new LocalSession(new StdioTransport([process.execPath, FIXTURE], { stderr: 'tail' }), fast);
  try {
    await up(session);
    const before = session.toolsHash;
    const changed = once(session, 'status');
    await call(session, 12, 'change', {});
    const [s] = await changed;
    assert.equal(s.toolsCount, 10);
    assert.notEqual(s.toolsHash, before);
  } finally {
    await session.stop();
  }
});

test('stdio: a command that doesn\'t exist is local down, not a crash', async () => {
  const session = new LocalSession(new StdioTransport(['olaunch-relay-no-such-command-xyz'], { stderr: 'tail' }), fast);
  try {
    session.run();
    const [s] = await once(session, 'status');
    assert.equal(s.local, 'down');
    assert.equal(s.why.kind, 'not_found');
  } finally {
    await session.stop();
  }
});

test('http: JSON and SSE answers, the session id kept, nothing but the relay\'s own headers', async () => {
  const server = await startHttpMcp();
  const session = new LocalSession(new HttpTransport(server.url, { clientVersion: '0.1.0' }), fast);
  try {
    await up(session);
    assert.equal(session.toolsCount, 2);
    const a = await call(session, 1, 'echo', { text: 'json' });
    assert.equal(textOf(a), 'echo:json');
    const b = await call(session, 'two', 'sse_echo', { text: 'stream' });
    assert.deepEqual([b.id, textOf(b)], ['two', 'sse:stream']);
    // the SSE stream's elicitation request was refused by POSTing an error back
    while (!server.clientReplies.length) await new Promise((r) => setTimeout(r, 5));
    assert.equal(server.clientReplies[0].id, 'elicit-1');
    assert.equal(server.clientReplies[0].error.code, -32601);
    const sids = new Set(server.requests.filter((r) => r.headers['mcp-session-id']).map((r) => r.headers['mcp-session-id']));
    assert.equal(sids.size, 1, 'one session for every call');
    const allowed = new Set(['host', 'content-type', 'accept', 'content-length', 'user-agent', 'mcp-session-id', 'mcp-protocol-version', 'connection']);
    for (const r of server.requests) {
      for (const h of Object.keys(r.headers)) assert.ok(allowed.has(h), `unexpected header ${h}`);
      assert.equal(r.headers.host, `127.0.0.1:${server.port}`);
    }
    assert.ok(server.requests.slice(1).every((r) => r.headers['mcp-protocol-version'] === '2025-06-18'));
  } finally {
    await session.stop();
    await server.close();
  }
  assert.equal(server.deleted.length, 1, 'the session is deleted when the relay stops');
});

test('http: an answer over the limit is too_large (JSON and SSE)', async () => {
  const server = await startHttpMcp();
  const session = new LocalSession(new HttpTransport(server.url, { clientVersion: '0.1.0' }), fast);
  try {
    await up(session);
    await assert.rejects(call(session, 1, 'big', { bytes: 1100000 }), (e) => e.code === 'too_large');
    await assert.rejects(call(session, 2, 'sse_big', { bytes: 1100000 }), (e) => e.code === 'too_large');
    assert.equal(textOf(await call(session, 3, 'echo', { text: 'ok' })), 'echo:ok');
  } finally {
    await session.stop();
    await server.close();
  }
});

test('http: a redirect from the local server is refused, never followed', async () => {
  const server = await startHttpMcp();
  const session = new LocalSession(new HttpTransport(server.url, { clientVersion: '0.1.0' }), fast);
  try {
    await up(session);
    const before = server.requests.length;
    await assert.rejects(call(session, 1, 'redirect', {}), (e) => e.code === 'bad_answer' && e.why.kind === 'redirect');
    assert.equal(server.requests.length, before + 1);
  } finally {
    await session.stop();
    await server.close();
  }
  const redirecting = await startHttpMcp();
  const s2 = new LocalSession(new HttpTransport(redirecting.url.replace('/mcp', '/redirect'), { clientVersion: '0.1.0' }), fast);
  try {
    s2.run();
    const [s] = await once(s2, 'status');
    assert.equal(s.local, 'down');
    assert.equal(s.why.kind, 'redirect');
    assert.ok(redirecting.requests.every((r) => r.url === '/redirect'));
  } finally {
    await s2.stop();
    await redirecting.close();
  }
});

test('http: deadline, an expired session (404) and a server that goes away', async () => {
  const server = await startHttpMcp();
  const session = new LocalSession(new HttpTransport(server.url, { clientVersion: '0.1.0' }), fast);
  try {
    await up(session);
    const controller = new AbortController();
    setTimeout(() => controller.abort(new LocalError('deadline')), 50);
    await assert.rejects(call(session, 1, 'slow', { ms: 1000 }, { signal: controller.signal }), (e) => e.code === 'deadline');
    await call(session, 2, 'expire', {});
    await assert.rejects(call(session, 3, 'echo', { text: 'x' }), (e) => e.code === 'local_down');
    while (session.state !== 'up') await once(session, 'status');
    assert.equal(textOf(await call(session, 4, 'echo', { text: 'again' })), 'echo:again');
    assert.equal(server.sessions.size, 1, 'a new session');
  } finally {
    await session.stop();
    await server.close();
  }
  const dead = new LocalSession(new HttpTransport(server.url, { clientVersion: '0.1.0' }), fast);
  try {
    dead.run();
    const [s] = await once(dead, 'status');
    assert.deepEqual([s.local, s.why.kind], ['down', 'refused']);
  } finally {
    await dead.stop();
  }
});

test('http: an IPv6 loopback target works', async (t) => {
  let server;
  try {
    server = await startHttpMcp({ host: '::1' });
  } catch {
    t.skip('no IPv6 loopback here');
    return;
  }
  const session = new LocalSession(new HttpTransport(server.url, { clientVersion: '0.1.0' }), fast);
  try {
    await up(session);
    assert.equal(textOf(await call(session, 1, 'echo', { text: 'v6' })), 'echo:v6');
    assert.equal(server.requests[0].headers.host, `[::1]:${server.port}`);
  } finally {
    await session.stop();
    await server.close();
  }
});
