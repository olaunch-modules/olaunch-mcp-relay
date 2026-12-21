// The relay's connection to its region's hub (6.1, 7): dial out, answer the challenge with a
// signed hello, then serve call frames into the local session, answering pings, until the hub
// closes. Reconnects with full-jitter backoff from 1 s to 300 s (as G24's agent); stops for good on
// close 4003 or a bye (revoked).
//
// The relay takes nothing from upstream but calls (am. 152 rider (h)): the frames it accepts are
// protocol.HUB_FRAME_TYPES, each with a closed key set, and any other frame closes the connection
// 4009. Nothing in a frame can change the target, and only the JSON-RPC message of a call reaches
// the local server.

import {
  SUBPROTOCOL, MAX_FRAME_BYTES, MAX_IN_FLIGHT, NO_PING_MS, CHALLENGE_TIMEOUT_MS, WELCOME_TIMEOUT_MS,
  ANSWER_MARGIN_MS, BACKOFF_START_MS, BACKOFF_MAX_MS, CLOSE, ProtocolError, parseHubFrame, helloSigningInput,
  helloFrame, pongFrame, resultFrame, errorFrame, statusFrame, checkRelayFrame,
} from './protocol.js';
import { connectWebSocket } from './ws.js';
import { sign, b64url } from './keys.js';
import { LocalError } from './local/session.js';
import { M } from './messages.js';

export class Revoked extends Error {}

const NONCES_KEPT = 256;

// Full jitter: a random wait up to start * 2^attempt, at most max.
export function backoffDelay(attempt, { start = BACKOFF_START_MS, max = BACKOFF_MAX_MS, random = Math.random } = {}) {
  return random() * Math.min(max, start * 2 ** Math.min(attempt, 20));
}

function closeWords(code) {
  switch (code) {
    case null: case undefined: return M.why.network;
    case CLOSE.SHUTDOWN: return M.why.shutdown;
    case CLOSE.HANDSHAKE: return M.why.handshake;
    case CLOSE.PROTOCOL: return M.why.protocol;
    case CLOSE.HEARTBEAT: return M.why.heartbeat;
    default: return M.why.closeCode(code);
  }
}

// The method and tool name of a call, for the log (never its params beyond the tool's name).
function callSummary(message) {
  const method = String(message.method).replace(/[^\x21-\x7e]/g, '?').slice(0, 64);
  let tool = null;
  if (message.method === 'tools/call' && typeof message.params?.name === 'string') {
    tool = message.params.name.replace(/[^\x21-\x7e]/g, '?').slice(0, 128);
  }
  return { method, tool };
}

export class HubConnection {
  constructor({
    config, privateKey, kid, session, ui, clientVersion,
    connect = connectWebSocket, random = Math.random, now = () => Date.now(),
    backoffStartMs = BACKOFF_START_MS, backoffMaxMs = BACKOFF_MAX_MS, noPingMs = NO_PING_MS,
    challengeTimeoutMs = CHALLENGE_TIMEOUT_MS, welcomeTimeoutMs = WELCOME_TIMEOUT_MS,
  }) {
    this.config = config;
    this.privateKey = privateKey;
    this.kid = kid;
    this.session = session;
    this.ui = ui;
    this.clientVersion = clientVersion;
    this.connect = connect;
    this.random = random;
    this.now = now;
    this.backoffStartMs = backoffStartMs;
    this.backoffMaxMs = backoffMaxMs;
    this.noPingMs = noPingMs;
    this.challengeTimeoutMs = challengeTimeoutMs;
    this.welcomeTimeoutMs = welcomeTimeoutMs;
    this.ws = null;
    this.stopped = false;
    this.everServed = false;
    this.saidUnknown = false;
    this.wake = null;
    this.seenNonces = [];
    this.lastStatus = null;
    this.onStatus = () => this.sendStatus();
  }

  stop() {
    this.stopped = true;
    this.ws?.close(CLOSE.NORMAL);
    this.wake?.();
  }

  // Runs until stop() or a revoke (Revoked). everServed says whether any connection of this run
  // got as far as serving: a revoke before that means the relay was removed while it was off.
  async run() {
    this.session.on('status', this.onStatus);
    let attempt = 0;
    let outage = false;
    try {
      while (!this.stopped) {
        const { welcomed, code, revoked } = await this.once();
        if (revoked || code === CLOSE.REVOKED) throw new Revoked();
        if (this.stopped) break;
        if (welcomed) attempt = 0;
        const delay = backoffDelay(attempt, { start: this.backoffStartMs, max: this.backoffMaxMs, random: this.random });
        attempt += 1;
        if (code === CLOSE.UNKNOWN) {
          if (!this.saidUnknown) this.ui.notKnownYet();
          this.saidUnknown = true;
        } else if (code === CLOSE.REPLACED) {
          this.ui.replaced();
        } else if (!outage) {
          this.ui.lost(this.everServed);
        }
        outage = true;
        this.ui.disconnected?.(code, this.lastWhy ?? closeWords(code), delay);
        this.lastWhy = null;
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, delay);
          this.wake = () => { clearTimeout(timer); resolve(); };
        });
        this.wake = null;
        if (welcomed) outage = false;
      }
    } finally {
      this.session.off('status', this.onStatus);
    }
  }

  // One connection, start to close: {welcomed, code, revoked}.
  async once() {
    let ws;
    try {
      ws = await this.connect(this.config.hub_url, {
        protocol: SUBPROTOCOL, maxPayload: MAX_FRAME_BYTES, timeoutMs: 30000, userAgent: `olaunch-mcp-relay/${this.clientVersion}`,
      });
    } catch {
      return { welcomed: false, code: null, revoked: false };
    }
    if (this.stopped) {
      ws.close(CLOSE.NORMAL);
      return { welcomed: false, code: CLOSE.NORMAL, revoked: false };
    }
    this.ws = ws;
    const state = { phase: 'challenge', welcomed: false, revoked: false, calls: new Map(), lastPing: this.now() };
    this.currentState = state;
    const closed = new Promise((resolve) => ws.on('close', (code) => resolve(code)));
    const timers = [];
    const after = (ms, fn) => { const t = setTimeout(fn, ms); timers.push(t); return t; };
    const challengeTimer = after(this.challengeTimeoutMs, () => {
      if (state.phase === 'challenge') this.fail(ws, CLOSE.HANDSHAKE, M.why.handshake);
    });
    const watchdog = setInterval(() => {
      if (state.phase === 'serving' && this.now() - state.lastPing > this.noPingMs) this.fail(ws, CLOSE.HEARTBEAT, M.why.heartbeat);
    }, Math.min(5000, Math.max(50, Math.floor(this.noPingMs / 4))));
    ws.on('message', (text, binary) => {
      try {
        if (binary) throw new ProtocolError('not a text frame');
        this.onFrame(ws, state, parseHubFrame(text), after);
      } catch (error) {
        // a frame outside the contract is the hub's; anything else (a frame of ours failing its
        // own check) is the relay's, and says so
        this.fail(ws, CLOSE.PROTOCOL, error instanceof ProtocolError && !error.ours ? M.why.protocol : M.err.internal);
      }
    });
    ws.start();
    const code = await closed;
    clearTimeout(challengeTimer);
    for (const t of timers) clearTimeout(t);
    clearInterval(watchdog);
    for (const call of state.calls.values()) call.controller.abort(new LocalError('cancelled'));
    state.calls.clear();
    this.ws = null;
    this.currentState = null;
    this.lastStatus = null;
    return { welcomed: state.welcomed, code, revoked: state.revoked };
  }

  fail(ws, code, why) {
    this.lastWhy = why;
    ws.close(code);
  }

  send(ws, frame) {
    try {
      checkRelayFrame(frame);
    } catch (error) {
      error.ours = true;
      throw error;
    }
    return ws.sendText(JSON.stringify(frame));
  }

  markServing(ws, state) {
    if (state.phase === 'serving') return;
    state.phase = 'serving';
    state.welcomed = true;
    state.lastPing = this.now();
    if (this.everServed) this.ui.connectedAgain();
    else this.onFirstServe?.();
    this.everServed = true;
    this.saidUnknown = false;
    this.sendStatus();
  }

  // Sends the local server's status when it changed since the last frame.
  sendStatus() {
    const status = this.session.status();
    const ws = this.ws;
    if (ws?.open && this.serving) {
      const frame = statusFrame(status.local, status.toolsHash);
      const key = JSON.stringify(frame);
      if (key !== this.lastStatus) {
        this.lastStatus = key;
        this.send(ws, frame);
      }
    }
  }

  get serving() {
    return this.currentState?.phase === 'serving' && this.ws !== null;
  }

  onFrame(ws, state, frame, after) {
    switch (frame.type) {
      case 'challenge': {
        if (state.phase !== 'challenge') throw new ProtocolError('unexpected challenge');
        if (frame.region !== this.config.region) return this.fail(ws, CLOSE.HANDSHAKE, M.why.wrongRegion);
        if (this.config.hub && frame.hub !== this.config.hub) return this.fail(ws, CLOSE.HANDSHAKE, M.why.wrongHub);
        if (this.seenNonces.includes(frame.nonce)) return this.fail(ws, CLOSE.HANDSHAKE, M.why.handshake);
        this.seenNonces.push(frame.nonce);
        if (this.seenNonces.length > NONCES_KEPT) this.seenNonces.shift();
        const fields = {
          relay_uid: this.config.relay_uid,
          kid: this.kid,
          ts: Math.floor(this.now() / 1000),
          client_version: this.clientVersion,
          target_kind: this.config.target.kind,
        };
        const sig = b64url(sign(this.privateKey, helloSigningInput(frame, fields)));
        state.phase = 'welcome';
        this.send(ws, helloFrame(fields, sig));
        after(this.welcomeTimeoutMs, () => {
          if (state.phase === 'welcome') this.fail(ws, CLOSE.HANDSHAKE, M.why.handshake);
        });
        return undefined;
      }
      case 'welcome':
        if (state.phase !== 'welcome') throw new ProtocolError('unexpected welcome');
        if (frame.relay_uid !== this.config.relay_uid) throw new ProtocolError('welcome for another relay');
        this.markServing(ws, state);
        return undefined;
      case 'bye':
        if (state.phase === 'challenge') throw new ProtocolError('unexpected bye');
        state.revoked = true;
        after(5000, () => ws.close(CLOSE.REVOKED));
        return undefined;
      case 'ping':
        if (state.phase === 'challenge') throw new ProtocolError('unexpected ping');
        // G24 sends a welcome; a hub that doesn't is serving once it pings or calls
        this.markServing(ws, state);
        state.lastPing = this.now();
        this.send(ws, pongFrame(frame.seq));
        return undefined;
      case 'call':
        if (state.phase === 'challenge') throw new ProtocolError('unexpected call');
        this.markServing(ws, state);
        this.startCall(ws, state, frame);
        return undefined;
      case 'cancel': {
        if (state.phase !== 'serving') throw new ProtocolError('unexpected cancel');
        const call = state.calls.get(frame.id);
        if (call) {
          call.cancelled = true;
          call.controller.abort(new LocalError('cancelled'));
        }
        return undefined;
      }
      default:
        throw new ProtocolError('unknown frame type');
    }
  }

  startCall(ws, state, frame) {
    if (state.calls.has(frame.id)) return;
    const started = this.now();
    const summary = callSummary(frame.message);
    // display only: the caller's name is never part of what reaches the local server
    if (typeof frame.caller === 'string') summary.caller = frame.caller;
    const bytesIn = Buffer.byteLength(JSON.stringify(frame.message), 'utf8');
    const log = (outcome, bytesOut = 0) => this.ui.call({
      id: frame.id, ...summary, bytesIn, bytesOut, ms: this.now() - started, outcome,
    });
    if (state.calls.size >= MAX_IN_FLIGHT) {
      this.send(ws, errorFrame(frame.id, 'busy'));
      log('busy');
      return;
    }
    const controller = new AbortController();
    const call = { controller, cancelled: false };
    state.calls.set(frame.id, call);
    const budget = Math.max(100, frame.deadline_ms - ANSWER_MARGIN_MS);
    const timer = setTimeout(() => controller.abort(new LocalError('deadline')), budget);
    this.session.call(frame.message, { signal: controller.signal }).then(
      (answer) => {
        if (call.cancelled || state.calls.get(frame.id) !== call) return;
        const out = resultFrame(frame.id, answer);
        const text = JSON.stringify(out);
        const bytesOut = Buffer.byteLength(text, 'utf8');
        if (bytesOut > MAX_FRAME_BYTES) {
          this.send(ws, errorFrame(frame.id, 'too_large'));
          log('too_large', bytesOut);
          return;
        }
        try {
          checkRelayFrame(out);
        } catch {
          this.send(ws, errorFrame(frame.id, 'bad_answer'));
          log('bad_answer');
          return;
        }
        ws.sendText(text);
        let outcome = 'ok';
        if (answer === null) outcome = 'notification';
        else if (answer.error) outcome = 'rpc_error';
        else if (answer.result?.isError === true) outcome = 'tool_error';
        log(outcome, bytesOut);
      },
      (error) => {
        if (call.cancelled || state.calls.get(frame.id) !== call) {
          log('cancelled');
          return;
        }
        const code = error instanceof LocalError && ['local_down', 'deadline', 'too_large', 'bad_answer'].includes(error.code)
          ? error.code : (controller.signal.aborted ? 'deadline' : 'bad_answer');
        this.send(ws, errorFrame(frame.id, code));
        log(code);
      },
    ).finally(() => {
      clearTimeout(timer);
      if (state.calls.get(frame.id) === call) state.calls.delete(frame.id);
    });
  }
}
