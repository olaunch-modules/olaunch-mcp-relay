// The relay's hub connection against a fake hub: the signed hello, the frames, busy, too_large,
// cancel, deadline, and the attacks a hub could try (frames outside the contract, headers, a new
// target, a forged challenge, an oversized frame).

import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import crypto from 'node:crypto';
import { HubConnection, Revoked, backoffDelay } from '../src/hub.js';
import { LocalError } from '../src/local/session.js';
import { generateKey, publicJwk, thumbprint } from '../src/keys.js';
import { Ui } from '../src/ui.js';
import { startFakeHub } from './helpers/fake-hub.js';
import { MAX_IN_FLIGHT } from '../src/protocol.js';

const UID = 'rl_TestRelay0123456789abc';

class FakeSession extends EventEmitter {
  constructor(handler) {
    super();
    this.handler = handler ?? ((m) => ({ jsonrpc: '2.0', id: m.id, result: { ok: true } }));
    this.seen = [];
    this.signals = [];
    this.local = 'up';
  }
  status() {
    return { local: this.local, toolsHash: this.local === 'up' ? 'a'.repeat(64) : null, toolsCount: 1 };
  }
  async call(message, { signal }) {
    this.seen.push(message);
    this.signals.push(signal);
    return this.handler(message, signal);
  }
}

const never = (m, signal) => new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));

function capture() {
  const lines = [];
  return { lines, ui: new Ui({ mode: 'json', out: { write: (s) => lines.push(JSON.parse(s)) }, err: { write() {} } }) };
}

async function setup({ hubOptions, session = new FakeSession(), config = {}, options = {} } = {}) {
  const hub = await startFakeHub(hubOptions);
  const key = generateKey();
  const jwk = publicJwk(key);
  hub.relays.set(UID, { jwk });
  const { lines, ui } = capture();
  const relay = new HubConnection({
    config: { relay_uid: UID, region: 'au', hub_url: hub.url, hub: null, target: { kind: 'stdio' }, ...config },
    privateKey: key, kid: thumbprint(jwk), session, ui, clientVersion: '0.1.0',
    backoffStartMs: 20, backoffMaxMs: 100, ...options,
  });
  relay.onFirstServe = () => ui.connected(true);
  const running = relay.run();
  running.catch(() => {});
  return { hub, relay, running, session, lines, key, jwk };
}

async function teardown({ hub, relay, running }) {
  relay.stop();
  await running.catch(() => {});
  await hub.close();
}

test('full jitter backoff from 1 s to 300 s', () => {
  assert.equal(backoffDelay(0, { random: () => 1 }), 1000);
  assert.equal(backoffDelay(3, { random: () => 1 }), 8000);
  assert.equal(backoffDelay(30, { random: () => 1 }), 300000);
  assert.equal(backoffDelay(5, { random: () => 0 }), 0);
});

test('handshake: a hello the hub verifies, then status, then a call answered with its id', async () => {
  const s = await setup();
  try {
    const [c] = await s.hub.next('ready');
    const hello = s.hub.helloLog[0];
    assert.deepEqual(Object.keys(hello).sort(), ['client_version', 'kid', 'protocol', 'relay_uid', 'sig', 'target_kind', 'ts', 'type']);
    assert.equal(hello.kid, thumbprint(s.jwk));
    const [, status] = await s.hub.next('status');
    assert.deepEqual(status, { type: 'status', local: 'up', tools_hash: 'a'.repeat(64) });
    const answer = await s.hub.call(c, { jsonrpc: '2.0', id: 7, method: 'tools/list' });
    assert.equal(answer.type, 'result');
    assert.deepEqual(answer.message, { jsonrpc: '2.0', id: 7, result: { ok: true } });
    assert.ok(s.lines.some((l) => l.event === 'connected'));
    const callLine = s.lines.find((l) => l.event === 'call');
    assert.deepEqual(Object.keys(callLine).sort(), ['bytes_in', 'bytes_out', 'caller', 'event', 'id', 'method', 'ms', 'outcome', 'tool', 'ts']);
  } finally {
    await teardown(s);
  }
});

test('the caller\'s name goes to the call line only, never to the local server', async () => {
  const s = await setup();
  try {
    const [c] = await s.hub.next('ready');
    const message = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'SECRET-ARG' } } };
    const answer = await s.hub.call(c, message, { caller: 'Sam Lee (Acme)' });
    assert.equal(answer.type, 'result');
    assert.deepEqual(s.session.seen, [message], 'exactly the JSON-RPC message, nothing added');
    const line = s.lines.find((l) => l.event === 'call');
    assert.equal(line.caller, 'Sam Lee (Acme)');
    assert.equal(line.tool, 'read_file');
    assert.doesNotMatch(JSON.stringify(s.lines), /SECRET-ARG/);
    // a caller over 128 characters is a protocol error
    s.hub.call(c, message, { caller: 'x'.repeat(129) });
    const [, code] = await s.hub.next('close');
    assert.equal(code, 4009);
  } finally {
    await teardown(s);
  }
});

test('status frames follow the local server going down and up', async () => {
  const s = await setup();
  try {
    await s.hub.next('ready');
    await s.hub.next('status');
    s.session.local = 'down';
    s.session.emit('status', s.session.status());
    const [, down] = await s.hub.next('status');
    assert.deepEqual(down, { type: 'status', local: 'down', tools_hash: null });
  } finally {
    await teardown(s);
  }
});

test('busy: the ninth call in flight is answered busy at once', async () => {
  const s = await setup({ session: new FakeSession(never) });
  try {
    const [c] = await s.hub.next('ready');
    const pending = [];
    for (let i = 0; i < MAX_IN_FLIGHT; i += 1) pending.push(s.hub.call(c, { jsonrpc: '2.0', id: i, method: 'tools/call', params: { name: 'x' } }));
    while (s.session.seen.length < MAX_IN_FLIGHT) await new Promise((r) => setTimeout(r, 5));
    const ninth = await s.hub.call(c, { jsonrpc: '2.0', id: 99, method: 'ping' });
    assert.equal(ninth.type, 'error');
    assert.equal(ninth.code, 'busy');
    assert.equal(s.session.seen.length, MAX_IN_FLIGHT);
  } finally {
    await teardown(s);
  }
});

test('too_large: an answer over 1 MiB is not sent; the call gets too_large', async () => {
  const session = new FakeSession((m) => ({ jsonrpc: '2.0', id: m.id, result: { text: 'x'.repeat(1024 * 1024) } }));
  const s = await setup({ session });
  try {
    const [c] = await s.hub.next('ready');
    const answer = await s.hub.call(c, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'big' } });
    assert.deepEqual([answer.type, answer.code], ['error', 'too_large']);
  } finally {
    await teardown(s);
  }
});

test('local errors map to their codes', async () => {
  const codes = ['local_down', 'bad_answer', 'too_large'];
  let i = 0;
  const s = await setup({ session: new FakeSession(() => { throw new LocalError(codes[i++]); }) });
  try {
    const [c] = await s.hub.next('ready');
    for (const code of codes) {
      const answer = await s.hub.call(c, { jsonrpc: '2.0', id: 1, method: 'ping' });
      assert.equal(answer.code, code);
    }
  } finally {
    await teardown(s);
  }
});

test('deadline: a call past its deadline_ms is answered deadline and its local call aborted', async () => {
  const s = await setup({ session: new FakeSession(never) });
  try {
    const [c] = await s.hub.next('ready');
    const started = Date.now();
    const answer = await s.hub.call(c, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 's' } }, { deadline_ms: 700 });
    assert.deepEqual([answer.type, answer.code], ['error', 'deadline']);
    const took = Date.now() - started;
    assert.ok(took >= 150 && took < 700, `answered in ${took} ms, inside the deadline`);
    assert.ok(s.session.signals[0].aborted);
  } finally {
    await teardown(s);
  }
});

test('cancel: the local call is aborted and nothing is sent for it', async () => {
  const s = await setup({ session: new FakeSession(never) });
  try {
    const [c] = await s.hub.next('ready');
    const id = crypto.randomUUID();
    let answered = false;
    s.hub.call(c, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 's' } }, { id }).then(() => { answered = true; });
    while (!s.session.signals.length) await new Promise((r) => setTimeout(r, 5));
    c.conn.sendText(JSON.stringify({ type: 'cancel', id }));
    while (!s.session.signals[0].aborted) await new Promise((r) => setTimeout(r, 5));
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(answered, false);
    assert.ok(!c.frames.some((f) => f.id === id));
    // a cancel for an unknown id is ignored, and the connection carries on
    c.conn.sendText(JSON.stringify({ type: 'cancel', id: crypto.randomUUID() }));
    const answer = await s.hub.call(c, { jsonrpc: '2.0', id: 2, method: 'ping' }, { deadline_ms: 600 });
    assert.deepEqual([answer.type, answer.code], ['error', 'deadline']);
  } finally {
    await teardown(s);
  }
});

for (const [name, frame] of [
  ['an unknown frame type', { type: 'exec', command: 'calc.exe' }],
  ['a target change', { type: 'target', url: 'http://10.0.0.1/mcp' }],
  ['a call with headers', { type: 'call', id: '0f8c1f7e-2b3a-4c5d-8e9f-a0b1c2d3e4f5', message: { jsonrpc: '2.0', id: 1, method: 'ping' }, deadline_ms: 1000, headers: { Authorization: 'Bearer stolen' } }],
  ['a call whose message has headers', { type: 'call', id: '0f8c1f7e-2b3a-4c5d-8e9f-a0b1c2d3e4f5', message: { jsonrpc: '2.0', id: 1, method: 'ping', headers: { Cookie: 'x' } }, deadline_ms: 1000 }],
  ['a call with a url', { type: 'call', id: '0f8c1f7e-2b3a-4c5d-8e9f-a0b1c2d3e4f5', message: { jsonrpc: '2.0', id: 1, method: 'ping' }, deadline_ms: 1000, url: 'http://10.0.0.1/' }],
  ['a second challenge', { type: 'challenge', nonce: crypto.randomBytes(32).toString('base64url'), hub: 'server-tools-au-1', region: 'au', protocol: 1 }],
  ['a binary-looking non-object', [1, 2, 3]],
]) {
  test(`attack: ${name} closes the connection 4009, and nothing reaches the local server`, async () => {
    const s = await setup();
    try {
      const [c] = await s.hub.next('ready');
      c.conn.sendText(JSON.stringify(frame));
      const [code] = await once(c, 'close');
      assert.equal(code, 4009);
      assert.equal(s.session.seen.length, 0);
      assert.equal(s.relay.config.hub_url, s.hub.url);
      // and it reconnects, to the same hub, with the same target
      const [again] = await s.hub.next('ready');
      assert.notEqual(again, c);
    } finally {
      await teardown(s);
    }
  });
}

test('attack: a binary frame closes the connection 4009', async () => {
  const s = await setup();
  try {
    const [c] = await s.hub.next('ready');
    c.conn.sendRaw(0x2, Buffer.from('{"type":"ping","seq":1}'));
    const [code] = await once(c, 'close');
    assert.equal(code, 4009);
  } finally {
    await teardown(s);
  }
});

test('attack: an oversized frame closes the connection (1009) before it is read', async () => {
  const s = await setup();
  try {
    const [c] = await s.hub.next('ready');
    c.conn.sendText(JSON.stringify({ type: 'call', id: crypto.randomUUID(), message: { jsonrpc: '2.0', id: 1, method: 'x', params: { p: 'y'.repeat(1024 * 1024) } }, deadline_ms: 1000 }));
    const [code] = await once(c, 'close');
    assert.equal(code, 1009);
    assert.equal(s.session.seen.length, 0);
  } finally {
    await teardown(s);
  }
});

test('attack: a challenge for another region is refused (4001) and no hello is sent', async () => {
  const s = await setup({ hubOptions: { region: 'us', hub: 'server-tools-us-1' } });
  try {
    const [c] = await s.hub.events.constructor.once(s.hub.events, 'close');
    assert.equal(c.closedWith, 4001);
    assert.equal(s.hub.helloLog.length, 0);
    assert.ok(!c.frames.some((f) => f.type === 'hello'));
    const said = () => s.lines.some((l) => l.event === 'disconnected' && /region/.test(l.reason));
    for (let i = 0; i < 100 && !said(); i += 1) await new Promise((r) => setTimeout(r, 10));
    assert.ok(said());
  } finally {
    await teardown(s);
  }
});

test('attack: a challenge from another hub than the one saved is refused', async () => {
  const s = await setup({ config: { hub: 'server-tools-au-1' }, hubOptions: { hub: 'evil-hub' } });
  try {
    const [c] = await once(s.hub.events, 'close');
    assert.equal(c.closedWith, 4001);
    assert.equal(s.hub.helloLog.length, 0);
  } finally {
    await teardown(s);
  }
});

test('attack: a replayed nonce is refused', async () => {
  const nonce = crypto.randomBytes(32).toString('base64url');
  const s = await setup({ hubOptions: { challenge: ({ hub, region }) => ({ type: 'challenge', nonce, hub, region, protocol: 1 }) } });
  try {
    await s.hub.next('ready');
    s.hub.live()[0].conn.close(4000);
    const [c] = await s.hub.next('close', (cc) => cc.closedWith === 4001);
    assert.equal(c.closedWith, 4001);
    assert.equal(s.hub.helloLog.length, 1);
  } finally {
    await teardown(s);
  }
});

test('attack: a malformed challenge (bad nonce) is a protocol error', async () => {
  const s = await setup({ hubOptions: { challenge: ({ hub, region }) => ({ type: 'challenge', nonce: 'short', hub, region, protocol: 1 }) } });
  try {
    const [c] = await once(s.hub.events, 'close');
    assert.equal(c.closedWith, 4009);
    assert.equal(s.hub.helloLog.length, 0);
  } finally {
    await teardown(s);
  }
});

test('a hello with a key HQ no longer holds is closed 4003, and the relay stops (re-enrol)', async () => {
  const s = await setup();
  try {
    await s.hub.next('ready');
    s.hub.relays.set(UID, { jwk: publicJwk(generateKey()) });
    s.hub.live()[0].conn.close(4000);
    const [c] = await s.hub.next('close', (cc) => cc.closedWith === 4003);
    assert.equal(c.closedWith, 4003);
    await assert.rejects(s.running, Revoked);
  } finally {
    await teardown(s);
  }
});

test('revoked: close 4003 stops the relay for good', async () => {
  const s = await setup();
  try {
    const [c] = await s.hub.next('ready');
    c.conn.close(4003);
    await assert.rejects(s.running, Revoked);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(s.hub.connections.length, 1, 'no reconnect after a revoke');
  } finally {
    await teardown(s);
  }
});

test('revoked: a bye stops the relay for good', async () => {
  const s = await setup();
  try {
    const [c] = await s.hub.next('ready');
    c.conn.sendText(JSON.stringify({ type: 'bye', reason: 'revoked' }));
    c.conn.close(4003);
    await assert.rejects(s.running, Revoked);
  } finally {
    await teardown(s);
  }
});

test('unknown relay (4004) and replaced (4008) are retried, with a message', async () => {
  const s = await setup();
  try {
    await s.hub.next('ready');
    s.hub.relays.delete(UID);
    s.hub.live()[0].conn.close(4000);
    await s.hub.next('close', (cc) => cc.closedWith === 4004);
    s.hub.relays.set(UID, { jwk: s.jwk });
    await s.hub.next('ready');
    assert.ok(s.lines.some((l) => l.event === 'unknown_relay'));
    s.hub.live()[0].conn.close(4008);
    await s.hub.next('ready');
    assert.ok(s.lines.some((l) => l.event === 'replaced'));
  } finally {
    await teardown(s);
  }
});

test('only a bye or 4003 is a revoke: a relay closed 4004 with no bye (in neither list) comes back', async () => {
  const s = await setup();
  try {
    await s.hub.next('ready');
    const entry = s.hub.unlist(UID);
    await s.hub.next('close', (cc) => cc.closedWith === 4004);
    s.hub.relays.set(UID, entry);
    await s.hub.next('ready');
    s.hub.live()[0].conn.close(4000);
    await s.hub.next('ready');
    assert.equal(s.relay.stopped, false);
    assert.ok(!s.lines.some((l) => l.event === 'removed'));
  } finally {
    await teardown(s);
  }
});

test('revoked while offline: the hello is closed 4003 and the relay stops, never having served', async () => {
  const hub = await startFakeHub();
  const key = generateKey();
  const jwk = publicJwk(key);
  hub.revoked.set(UID, thumbprint(jwk));
  const { ui } = capture();
  const relay = new HubConnection({
    config: { relay_uid: UID, region: 'au', hub_url: hub.url, hub: null, target: { kind: 'stdio' } },
    privateKey: key, kid: thumbprint(jwk), session: new FakeSession(), ui, clientVersion: '0.1.0',
    backoffStartMs: 20, backoffMaxMs: 100,
  });
  try {
    await assert.rejects(relay.run(), Revoked);
    assert.equal(relay.everServed, false);
    const [c] = hub.connections;
    if (c.closedWith === null) await once(c, 'close');
    assert.equal(c.closedWith, 4003);
  } finally {
    relay.stop();
    await hub.close();
  }
});

test('heartbeat: pings are answered; no ping for too long closes 4011 and reconnects', async () => {
  const s = await setup({ options: { noPingMs: 300 } });
  try {
    const [c] = await s.hub.next('ready');
    c.conn.sendText(JSON.stringify({ type: 'ping', seq: 41 }));
    while (!c.frames.some((f) => f.type === 'pong')) await new Promise((r) => setTimeout(r, 5));
    assert.deepEqual(c.frames.find((f) => f.type === 'pong'), { type: 'pong', seq: 41 });
    const [code] = await once(c, 'close');
    assert.equal(code, 4011);
    await s.hub.next('ready');
  } finally {
    await teardown(s);
  }
});

test('a hub that sends no welcome: the first ping or call counts as connected', async () => {
  const s = await setup({ hubOptions: { sendWelcome: false } });
  try {
    const [c] = await s.hub.next('ready');
    assert.ok(!s.lines.some((l) => l.event === 'connected'));
    const answer = await s.hub.call(c, { jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.equal(answer.type, 'result');
    assert.ok(s.lines.some((l) => l.event === 'connected'));
  } finally {
    await teardown(s);
  }
});
