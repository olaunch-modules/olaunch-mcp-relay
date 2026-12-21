// The hub frames the relay accepts, and the enrolment answers it reads.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseHubFrame, ProtocolError, HUB_FRAME_TYPES, MAX_FRAME_BYTES, checkRelayFrame, parseEnrolAnswer, parsePollAnswer,
  isJsonRpcRequest, isJsonRpcResponse,
} from '../src/protocol.js';

const ID = '0f8c1f7e-2b3a-4c5d-8e9f-a0b1c2d3e4f5';
const NONCE = 'w9R-XeSgXWX3UU5-Binp7UIsd7O7OLalWen7_W4Yv7w';
const good = {
  challenge: { type: 'challenge', nonce: NONCE, hub: 'server-tools-au-1', region: 'au', protocol: 1 },
  welcome: { type: 'welcome', relay_uid: 'rl_AAAAAAAAAAAAAAAAAAAAAA', heartbeat_seconds: 25 },
  ping: { type: 'ping', seq: 3 },
  call: { type: 'call', id: ID, message: { jsonrpc: '2.0', id: 1, method: 'tools/list' }, deadline_ms: 30000 },
  cancel: { type: 'cancel', id: ID },
  bye: { type: 'bye', reason: 'revoked' },
};

test('the hub frame set is exactly the contract set', () => {
  assert.deepEqual([...HUB_FRAME_TYPES].sort(), ['bye', 'call', 'cancel', 'challenge', 'ping', 'welcome']);
  for (const frame of Object.values(good)) assert.deepEqual(parseHubFrame(JSON.stringify(frame)), frame);
});

test('an unknown frame type is a protocol error', () => {
  for (const type of ['target', 'config', 'exec', 'set_target', 'headers', 'result', 'hello', 'status', '', null]) {
    assert.throws(() => parseHubFrame(JSON.stringify({ type })), ProtocolError, String(type));
  }
  assert.throws(() => parseHubFrame(JSON.stringify({ id: ID })), ProtocolError);
});

test('a frame with any key outside its set is a protocol error (headers, target, url, env...)', () => {
  for (const extra of [{ headers: { Authorization: 'Bearer x' } }, { target: 'http://10.0.0.1/' }, { url: 'http://x/' },
    { command: ['sh'] }, { env: { A: '1' } }, { args: ['x'] }, { path: '/etc' }]) {
    for (const frame of Object.values(good)) {
      assert.throws(() => parseHubFrame(JSON.stringify({ ...frame, ...extra })), ProtocolError);
    }
  }
});

test('a call carries one JSON-RPC request or notification, nothing else', () => {
  const call = (message, more = {}) => JSON.stringify({ ...good.call, message, ...more });
  assert.throws(() => parseHubFrame(call([{ jsonrpc: '2.0', id: 1, method: 'a' }])), ProtocolError, 'batch');
  assert.throws(() => parseHubFrame(call({ jsonrpc: '2.0', id: 1, method: 'a', headers: {} })), ProtocolError, 'extra key in message');
  assert.throws(() => parseHubFrame(call({ jsonrpc: '1.0', id: 1, method: 'a' })), ProtocolError);
  assert.throws(() => parseHubFrame(call({ jsonrpc: '2.0', id: 1, result: {} })), ProtocolError, 'a response is not a call');
  assert.throws(() => parseHubFrame(call({ jsonrpc: '2.0', id: {}, method: 'a' })), ProtocolError);
  assert.throws(() => parseHubFrame(call(good.call.message, { deadline_ms: 90001 })), ProtocolError);
  assert.throws(() => parseHubFrame(call(good.call.message, { deadline_ms: 0 })), ProtocolError);
  assert.throws(() => parseHubFrame(call(good.call.message, { id: 'not-a-uuid' })), ProtocolError);
  assert.ok(parseHubFrame(call({ jsonrpc: '2.0', method: 'notifications/x' })));
  assert.ok(isJsonRpcRequest({ jsonrpc: '2.0', id: 'a', method: 'm', params: [] }));
  assert.ok(!isJsonRpcRequest({ jsonrpc: '2.0', id: null, method: 'm' }));
});

test('frames over 1 MiB, binary, non-object or non-JSON are protocol errors', () => {
  const big = JSON.stringify({ ...good.call, message: { jsonrpc: '2.0', id: 1, method: 'm', params: { x: 'y'.repeat(MAX_FRAME_BYTES) } } });
  assert.throws(() => parseHubFrame(big), /over the frame limit/);
  assert.throws(() => parseHubFrame(Buffer.from('{}')), ProtocolError);
  assert.throws(() => parseHubFrame('[1]'), ProtocolError);
  assert.throws(() => parseHubFrame('{'), ProtocolError);
  // multi-byte characters count as bytes, not characters
  const nearly = JSON.stringify({ type: 'ping', seq: 1, pad: 'é'.repeat(MAX_FRAME_BYTES / 2) });
  assert.throws(() => parseHubFrame(nearly), /over the frame limit/);
});

test('challenge fields are checked', () => {
  const ch = (more) => JSON.stringify({ ...good.challenge, ...more });
  assert.throws(() => parseHubFrame(ch({ nonce: 'short' })), ProtocolError);
  assert.throws(() => parseHubFrame(ch({ region: 'AU' })), ProtocolError);
  assert.throws(() => parseHubFrame(ch({ hub: 'a b' })), ProtocolError);
  assert.throws(() => parseHubFrame(ch({ protocol: 2 })), ProtocolError);
});

test('frames the relay sends are checked before they go', () => {
  checkRelayFrame({ type: 'result', id: ID, message: { jsonrpc: '2.0', id: 1, result: {} } });
  checkRelayFrame({ type: 'result', id: ID, message: null });
  checkRelayFrame({ type: 'error', id: ID, code: 'busy' });
  checkRelayFrame({ type: 'status', local: 'down', tools_hash: null });
  checkRelayFrame({ type: 'pong', seq: 1 });
  assert.throws(() => checkRelayFrame({ type: 'error', id: ID, code: 'other' }));
  assert.throws(() => checkRelayFrame({ type: 'result', id: ID, message: { jsonrpc: '2.0', id: 1 } }));
  assert.throws(() => checkRelayFrame({ type: 'status', local: 'up', tools_hash: 'x' }));
  assert.throws(() => checkRelayFrame({ type: 'log', text: 'x' }));
  assert.ok(isJsonRpcResponse({ jsonrpc: '2.0', id: 1, error: { code: -1, message: 'm' } }));
  assert.ok(!isJsonRpcResponse({ jsonrpc: '2.0', id: 1, error: { code: 'x', message: 'm' } }));
});

test('enrolment answer', () => {
  const answer = { request_id: 'rq_1', code: 'ABCD-EFGH', poll_secret: 'p'.repeat(32), approve_url: 'https://www.olaunch.com/my/mcp-relay', expires_in: 600 };
  assert.equal(parseEnrolAnswer(answer).code, 'ABCDEFGH');
  assert.throws(() => parseEnrolAnswer({ ...answer, code: 'ABCD-EFGI' }), ProtocolError, 'I is not Crockford');
  assert.throws(() => parseEnrolAnswer({ ...answer, code: 'ABC' }), ProtocolError);
  assert.throws(() => parseEnrolAnswer({ ...answer, expires_in: 601 }), ProtocolError);
  assert.throws(() => parseEnrolAnswer({ ...answer, request_id: '../x' }), ProtocolError);
});

test('poll answers', () => {
  assert.deepEqual(parsePollAnswer({ state: 'pending' }), { state: 'pending', reason: null, team: null, limit: null });
  assert.equal(parsePollAnswer({ state: 'pending', reason: 'team_full', team: 'Acme', limit: 3 }).reason, 'team_full');
  for (const reason of ['denied', 'expired', 'team_full', 'claimed']) {
    assert.equal(parsePollAnswer({ state: 'closed', reason }).reason, reason);
  }
  // show and tick: no wrong_fingerprint; any reason the relay doesn't know is a plain "not connected"
  assert.equal(parsePollAnswer({ state: 'closed', reason: 'wrong_fingerprint' }).reason, 'other');
  assert.equal(parsePollAnswer({ state: 'closed', reason: 'x\u001b[2J' }).reason, 'other');
  assert.equal(parsePollAnswer({ state: 'closed' }).reason, 'other');
  const ok = parsePollAnswer({
    state: 'approved', relay_uid: 'rl_AAAAAAAAAAAAAAAAAAAAAA', region: 'au', hub_url: 'wss://h/v1/relay/connect',
    name: 'files\u001b[31m', destination: 'gateway', team: 'Acme \u202e', roles: ['support'], approved_by: 'Sam',
    approver_login: 'sam@acme.com',
  });
  assert.equal(ok.destination, 'gateway');
  assert.equal(ok.approverLogin, 'sam@acme.com');
  assert.deepEqual(ok.roles, ['support']);
  const bare = { relay_uid: 'rl_AAAAAAAAAAAAAAAAAAAAAA', region: 'au', hub_url: 'wss://h/v1/relay/connect' };
  assert.equal(parsePollAnswer({ ...bare, approver_login: 's' }).state, 'approved');
  // nothing is saved or connected without the account the person confirms (G27 10.2)
  for (const approverLogin of [undefined, null, '', 'x'.repeat(129), 7]) {
    assert.throws(() => parsePollAnswer({ ...bare, approver_login: approverLogin }), ProtocolError);
  }
  assert.throws(() => parsePollAnswer({ relay_uid: 'nope', region: 'au', hub_url: 'wss://h' }), ProtocolError);
  assert.throws(() => parsePollAnswer({ state: 'weird' }), ProtocolError);
});
