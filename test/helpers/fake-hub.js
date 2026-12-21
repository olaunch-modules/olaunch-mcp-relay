// A fake tools hub: sends the challenge, checks the hello as the real hub does (G27 9.1: the
// relay's JWK from HQ's list, the thumbprint, the signature over the canonical JSON, a fresh ts),
// then sends a welcome and lets the test drive calls.
//
// Its lists are HQ's (G27 10.4): `relays` (uid -> {jwk}), the active relays, and `revoked`
// (uid -> kid), the revoked and removed ones. A hello from a listed uid with another kid, or from
// a revoked uid and kid, is closed 4003; any other unknown uid 4004. revoke() is a poll that finds
// the relay revoked (bye, then 4003); unlist() one that finds it in neither list (4004, no bye).

import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { startWsServer } from './ws-server.js';
import { SUBPROTOCOL, CONNECT_PATH, helloSigningInput } from '../../src/protocol.js';
import { verify, unb64url, thumbprint } from '../../src/keys.js';

export async function startFakeHub({ hub = 'server-tools-au-1', region = 'au', challenge: makeChallenge, sendWelcome = true } = {}) {
  const relays = new Map(); // relay_uid -> {jwk}
  const revoked = new Map(); // relay_uid -> kid
  const events = new EventEmitter();
  const connections = [];
  const helloLog = [];

  const server = await startWsServer({
    path: CONNECT_PATH,
    protocol: SUBPROTOCOL,
    onConnection(conn) {
      const nonce = crypto.randomBytes(32).toString('base64url');
      const challenge = makeChallenge ? makeChallenge({ nonce, hub, region }) : { type: 'challenge', nonce, hub, region, protocol: 1 };
      const c = new EventEmitter();
      Object.assign(c, { conn, challenge, frames: [], calls: new Map(), relayUid: null, closedWith: null });
      connections.push(c);
      conn.on('close', (code) => {
        c.closedWith = code;
        c.emit('close', code);
        events.emit('close', c, code);
      });
      conn.on('message', (text) => {
        let frame;
        try {
          frame = JSON.parse(text);
        } catch {
          conn.close(4009);
          return;
        }
        c.frames.push(frame);
        c.emit('frame', frame);
        if (frame.type === 'hello') {
          helloLog.push(frame);
          const entry = relays.get(frame.relay_uid);
          if (!entry) return conn.close(revoked.get(frame.relay_uid) === frame.kid ? 4003 : 4004);
          if (frame.kid !== thumbprint(entry.jwk)) return conn.close(4003);
          const input = helloSigningInput(challenge, frame);
          if (!verify(entry.jwk, input, unb64url(frame.sig)) || Math.abs(frame.ts - Date.now() / 1000) > 300) return conn.close(4001);
          for (const other of connections) {
            if (other !== c && other.relayUid === frame.relay_uid && other.closedWith === null) other.conn.close(4008);
          }
          c.relayUid = frame.relay_uid;
          if (sendWelcome) conn.sendText(JSON.stringify({ type: 'welcome', relay_uid: frame.relay_uid, heartbeat_seconds: 25 }));
          events.emit('ready', c);
          return undefined;
        }
        if (frame.type === 'result' || frame.type === 'error') {
          const waiter = c.calls.get(frame.id);
          if (waiter) {
            c.calls.delete(frame.id);
            waiter(frame);
          }
        }
        if (frame.type === 'status') events.emit('status', c, frame);
        return undefined;
      });
      conn.sendText(JSON.stringify(challenge));
    },
  });

  const call = (c, message, { deadline_ms = 30000, id = crypto.randomUUID(), caller } = {}) => new Promise((resolve) => {
    c.calls.set(id, resolve);
    c.conn.sendText(JSON.stringify({ type: 'call', id, message, deadline_ms, ...(caller === undefined ? {} : { caller }) }));
  });

  const next = (name, filter = () => true, timeoutMs = 10000) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => { events.off(name, on); reject(new Error(`no ${name} within ${timeoutMs} ms`)); }, timeoutMs);
    const on = (...args) => {
      if (!filter(...args)) return;
      clearTimeout(timer);
      events.off(name, on);
      resolve(args);
    };
    events.on(name, on);
  });

  const liveFor = (uid) => connections.filter((c) => c.closedWith === null && c.relayUid === uid);

  // HQ revoked or removed the relay: off `relays`, onto `revoked`; a connected one gets a bye and 4003
  const revoke = (uid) => {
    const entry = relays.get(uid);
    if (entry) revoked.set(uid, thumbprint(entry.jwk));
    relays.delete(uid);
    for (const c of liveFor(uid)) {
      c.conn.sendText(JSON.stringify({ type: 'bye', reason: 'revoked' }));
      c.conn.close(4003);
    }
  };

  // HQ names the relay in neither list: a connected one is closed 4004, with no bye
  const unlist = (uid) => {
    const entry = relays.get(uid);
    relays.delete(uid);
    for (const c of liveFor(uid)) c.conn.close(4004);
    return entry;
  };

  return {
    ...server,
    hub,
    region,
    relays,
    revoked,
    revoke,
    unlist,
    connections,
    helloLog,
    events,
    call,
    next,
    live: () => connections.filter((c) => c.closedWith === null && c.relayUid),
  };
}
