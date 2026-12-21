// The relay's one MCP session with the local server (6.4). The relay is the local server's only
// client: it initializes the session itself, keeps it (and its Mcp-Session-Id) for as long as the
// server lives, and starts it again when the server goes away. Calls from OLaunch run inside it:
//
// - initialize is answered from the session's own initialize result;
// - every other request is forwarded with a relay id (olr-<n>) in place of the caller's, so two
//   callers' ids never collide in the one session, and the answer goes back with the caller's id;
// - notifications from OLaunch are dropped: the relay owns the session's lifecycle, and a cancel
//   comes as a cancel frame;
// - the local server's own requests (sampling, elicitation, roots) are refused with a JSON-RPC
//   error, and its notifications are dropped (tools/list_changed only makes the relay list the
//   tools again for tools_hash).
//
// Events: 'status' {local: 'up' | 'down', toolsHash, toolsCount, why, lastLines} on a change, and
// 'restart' {delayMs, steady} before each new start.

import { EventEmitter } from 'node:events';
import { isJsonRpcResponse } from '../protocol.js';
import { canonicalBytes } from '../canonical.js';
import { sha256hex } from '../keys.js';

export const MCP_PROTOCOL_VERSION = '2025-06-18';
const INTERNAL_TIMEOUT_MS = 30000;
const MAX_TOOL_PAGES = 20;

// The waits before each start again: a command 2 s, 10 s, then every 30 s; an address every 5 s
// (design state 4.4). Back to the first after a minute up.
export const RESTARTS = Object.freeze({ stdio: [2000, 10000, 30000], http: [5000] });

export class LocalError extends Error {
  // code is one of protocol.ERROR_CODES; why is {kind, exitCode?, status?} for the person's
  // words, never a body
  constructor(code, why = { kind: code }) {
    super(code);
    this.code = code;
    this.why = why;
  }
}

export const METHOD_NOT_FOUND = -32601;

// The answer to a request from the local server: refused in this release.
export function refusal(request) {
  return {
    jsonrpc: '2.0',
    id: request.id,
    error: { code: METHOD_NOT_FOUND, message: `The OLaunch MCP relay does not support ${String(request.method).slice(0, 64)}.` },
  };
}

export function classify(message) {
  if (message === null || typeof message !== 'object' || Array.isArray(message)) return 'junk';
  if (typeof message.method === 'string') return Object.hasOwn(message, 'id') ? 'request' : 'notification';
  if (Object.hasOwn(message, 'id') && (Object.hasOwn(message, 'result') || Object.hasOwn(message, 'error'))) return 'response';
  return 'junk';
}

export function toolsHash(tools) {
  return sha256hex(canonicalBytes(tools, { numbers: 'js' }));
}

const sleep = (ms, signal) => new Promise((resolve) => {
  const timer = setTimeout(resolve, ms);
  signal?.addEventListener('abort', () => { clearTimeout(timer); resolve(); }, { once: true });
});

export class LocalSession extends EventEmitter {
  constructor(transport, { clientVersion, restarts = RESTARTS.stdio, healthyMs = 60000 } = {}) {
    super();
    this.transport = transport;
    this.clientVersion = clientVersion;
    this.restarts = restarts;
    this.healthyMs = healthyMs;
    this.state = 'starting';
    this.toolsHash = null;
    this.toolsCount = 0;
    this.initResult = null;
    this.seq = 0;
    this.stopping = new AbortController();
    this.goneWaiter = null;
    this.lastWhy = null;
    transport.on('gone', (why) => this.markGone(why));
    transport.on('list_changed', () => {
      if (this.state === 'up') this.refreshTools().catch(() => {});
    });
  }

  nextId(prefix = 'olr-') {
    this.seq += 1;
    return `${prefix}${this.seq}`;
  }

  status() {
    const up = this.state === 'up';
    return { local: up ? 'up' : 'down', toolsHash: up ? this.toolsHash : null, toolsCount: this.toolsCount };
  }

  setState(state, why = null) {
    if (this.state === state) return;
    this.state = state;
    this.emit('status', { ...this.status(), why, lastLines: this.transport.lastLines?.() ?? [] });
  }

  markGone(why) {
    this.lastWhy = why;
    if (this.state === 'up') this.setState('down', why);
    this.goneWaiter?.(why);
  }

  // Starts the server and initializes it once, with no retry: the check before a code is asked for
  // (design 4.4). Resolves {ok: true} or {ok: false, why, lastLines}; on success run() carries on
  // with the same session.
  async preflight() {
    try {
      await this.transport.open();
      await this.initialize();
      this.setState('up');
      return { ok: true };
    } catch (error) {
      const why = error instanceof LocalError ? (this.lastWhy ?? error.why) : { kind: 'error' };
      const lastLines = this.transport.lastLines?.() ?? [];
      await this.transport.close();
      this.state = 'starting';
      return { ok: false, why, lastLines };
    }
  }

  // Runs until stop(): opens the transport, initializes, waits for it to go, backs off, again.
  async run() {
    let attempt = 0;
    while (!this.stopping.signal.aborted) {
      const gone = new Promise((resolve) => { this.goneWaiter = resolve; });
      let upSince = null;
      let why;
      try {
        if (this.state !== 'up') {
          this.lastWhy = null;
          await this.transport.open();
          await this.initialize();
          this.setState('up');
        }
        upSince = Date.now();
        why = await Promise.race([gone, new Promise((r) => this.stopping.signal.addEventListener('abort', () => r(null), { once: true }))]);
      } catch (error) {
        why = error instanceof LocalError ? (this.lastWhy ?? error.why) : { kind: 'error' };
      }
      this.goneWaiter = null;
      if (this.stopping.signal.aborted) break;
      this.setState('down', why);
      await this.transport.close();
      if (upSince !== null && Date.now() - upSince >= this.healthyMs) attempt = 0;
      const delayMs = this.restarts[Math.min(attempt, this.restarts.length - 1)];
      this.emit('restart', { delayMs, steady: attempt >= this.restarts.length - 1 && this.restarts.length > 1 });
      attempt += 1;
      await sleep(delayMs, this.stopping.signal);
    }
  }

  async stop() {
    this.stopping.abort();
    this.goneWaiter?.(null);
    await this.transport.close();
  }

  async internal(method, params) {
    const signal = AbortSignal.any([AbortSignal.timeout(INTERNAL_TIMEOUT_MS), this.stopping.signal]);
    const id = this.nextId('olr-i');
    let answer;
    try {
      answer = await this.transport.send({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) }, { signal, initialize: method === 'initialize' });
    } catch (error) {
      if (error instanceof LocalError) throw error;
      throw new LocalError('local_down', { kind: method === 'initialize' ? 'no_answer' : 'error' });
    }
    if (!isJsonRpcResponse(answer) || answer.id !== id) throw new LocalError('bad_answer', { kind: 'bad_answer' });
    return answer;
  }

  async initialize() {
    const answer = await this.internal('initialize', {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: 'olaunch-mcp-relay', version: this.clientVersion },
    });
    const result = answer.result;
    if (!result || typeof result !== 'object' || typeof result.protocolVersion !== 'string') {
      throw new LocalError('bad_answer', { kind: 'bad_answer' });
    }
    this.initResult = result;
    this.transport.setProtocolVersion?.(result.protocolVersion);
    await this.transport.notify({ jsonrpc: '2.0', method: 'notifications/initialized' });
    await this.refreshTools(false);
  }

  async refreshTools(announce = true) {
    let tools = [];
    let hash = null;
    if (this.initResult?.capabilities?.tools) {
      try {
        let cursor;
        for (let page = 0; page < MAX_TOOL_PAGES; page += 1) {
          const answer = await this.internal('tools/list', cursor ? { cursor } : undefined);
          const list = answer.result?.tools;
          if (!Array.isArray(list)) break;
          tools = tools.concat(list);
          cursor = answer.result.nextCursor;
          if (typeof cursor !== 'string' || !cursor) break;
        }
        hash = toolsHash(tools);
      } catch {
        tools = [];
        hash = null;
      }
    } else {
      hash = toolsHash([]);
    }
    const changed = hash !== this.toolsHash || tools.length !== this.toolsCount;
    this.toolsHash = hash;
    this.toolsCount = tools.length;
    if (announce && changed && this.state === 'up') this.emit('status', { ...this.status(), why: null, lastLines: [] });
  }

  // One call from OLaunch: its JSON-RPC response with the caller's id, or null for a
  // notification. Throws LocalError.
  async call(message, { signal } = {}) {
    if (!Object.hasOwn(message, 'id')) return null;
    if (this.state !== 'up') throw new LocalError('local_down');
    if (message.method === 'initialize') {
      return { jsonrpc: '2.0', id: message.id, result: this.initResult };
    }
    const id = this.nextId();
    const forwarded = { jsonrpc: '2.0', id, method: message.method };
    if (Object.hasOwn(message, 'params')) forwarded.params = message.params;
    const answer = await this.transport.send(forwarded, { signal });
    if (!isJsonRpcResponse(answer) || answer.id !== id) throw new LocalError('bad_answer');
    const back = { jsonrpc: '2.0', id: message.id };
    if (Object.hasOwn(answer, 'result')) back.result = answer.result;
    else back.error = answer.error;
    return back;
  }
}
