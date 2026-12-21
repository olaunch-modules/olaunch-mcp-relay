// A Streamable HTTP MCP server on this machine. Every request goes to the loopback IP literal
// saved at enrolment (checked again before each one) through the relay's own http.Agent, which
// reads no proxy variable. Redirects are refused, never followed. The only headers sent are the
// relay's own: Host, Content-Type, Accept, Content-Length, User-Agent, and the session's
// Mcp-Session-Id and MCP-Protocol-Version. Nothing from OLaunch's frames becomes a header.

import { EventEmitter } from 'node:events';
import http from 'node:http';
import https from 'node:https';
import { dialAddress } from '../target.js';
import { LocalError, classify, refusal } from './session.js';
import { MAX_FRAME_BYTES } from '../protocol.js';

const MAX_BODY_BYTES = MAX_FRAME_BYTES + 1024;
const MAX_ERROR_BODY_BYTES = 64 * 1024;
const SESSION_ID_RE = /^[\x21-\x7e]{1,1024}$/;
const GONE_CODES = new Set(['ECONNREFUSED', 'ECONNRESET', 'EPIPE', 'ECONNABORTED', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL']);

export class HttpTransport extends EventEmitter {
  constructor(savedUrl, { clientVersion }) {
    super();
    this.savedUrl = savedUrl;
    this.clientVersion = clientVersion;
    this.sessionId = null;
    this.protocolVersion = null;
    // Agents made here, with no proxyEnv: an environment proxy never applies to them
    this.agents = { http: new http.Agent({ keepAlive: true }), https: new https.Agent({ keepAlive: true }) };
  }

  async open() {
    this.sessionId = null;
    this.protocolVersion = null;
    dialAddress(this.savedUrl);
  }

  setProtocolVersion(version) {
    this.protocolVersion = version;
  }

  headers(bodyLength) {
    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      'Content-Length': String(bodyLength),
      'User-Agent': `olaunch-mcp-relay/${this.clientVersion}`,
    };
    if (this.sessionId) headers['Mcp-Session-Id'] = this.sessionId;
    if (this.protocolVersion) headers['MCP-Protocol-Version'] = this.protocolVersion;
    return headers;
  }

  // One HTTP exchange; resolves with the open response (the caller reads and ends it).
  request(method, body, signal) {
    let address;
    try {
      address = dialAddress(this.savedUrl);
    } catch {
      return Promise.reject(new LocalError('local_down', { kind: 'not_loopback' }));
    }
    const data = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8');
    const headers = this.headers(data.length);
    headers.Host = address.hostHeader;
    const lib = address.secure ? https : http;
    return new Promise((resolve, reject) => {
      const req = lib.request({
        host: address.host,
        port: address.port,
        path: address.path,
        method,
        headers,
        agent: address.secure ? this.agents.https : this.agents.http,
        signal,
      });
      req.on('response', resolve);
      req.on('error', (error) => {
        if (signal?.aborted) {
          reject(signal.reason);
          return;
        }
        const why = { kind: error.code === 'ECONNREFUSED' ? 'refused' : 'error' };
        if (GONE_CODES.has(error.code)) this.emit('gone', why);
        reject(new LocalError('local_down', why));
      });
      req.end(data);
    });
  }

  async readBody(res, limit, signal) {
    const chunks = [];
    let length = 0;
    try {
      for await (const chunk of res) {
        length += chunk.length;
        if (length > limit) {
          res.destroy();
          throw new LocalError('too_large');
        }
        chunks.push(chunk);
      }
    } catch (error) {
      if (error instanceof LocalError) throw error;
      if (signal?.aborted) throw signal.reason;
      throw new LocalError('local_down', { kind: 'error' });
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  async notify(message) {
    const res = await this.request('POST', message);
    res.resume();
    if (res.statusCode >= 300 && res.statusCode < 400) throw new LocalError('bad_answer', { kind: 'redirect' });
    if (res.statusCode === 404 && this.sessionId) {
      this.emit('gone', { kind: 'http', status: 404 });
      throw new LocalError('local_down', { kind: 'http', status: 404 });
    }
    if (res.statusCode >= 400) throw new LocalError('bad_answer', { kind: 'http', status: res.statusCode });
  }

  async send(message, { signal, initialize = false } = {}) {
    let res;
    try {
      res = await this.request('POST', message, signal);
    } catch (error) {
      if (signal?.aborted) this.cancelLater(message.id);
      throw error;
    }
    try {
      return await this.answer(res, message, { signal, initialize });
    } catch (error) {
      res.destroy();
      if (signal?.aborted) this.cancelLater(message.id);
      throw error;
    }
  }

  cancelLater(id) {
    this.notify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: id } }).catch(() => {});
  }

  async answer(res, message, { signal, initialize }) {
    const status = res.statusCode;
    if (status >= 300 && status < 400) throw new LocalError('bad_answer', { kind: 'redirect' });
    if (initialize) {
      const sid = res.headers['mcp-session-id'];
      if (typeof sid === 'string') {
        if (!SESSION_ID_RE.test(sid)) throw new LocalError('bad_answer', { kind: 'bad_answer' });
        this.sessionId = sid;
      }
    }
    if (status === 404 && this.sessionId && !initialize) {
      res.resume();
      this.emit('gone', { kind: 'http', status: 404 });
      throw new LocalError('local_down', { kind: 'http', status: 404 });
    }
    const type = String(res.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (status === 200 && type === 'text/event-stream') return this.readSse(res, message.id, signal);
    if (status !== 200) {
      // a server may answer a JSON-RPC error with a 4xx status; anything else is bad_answer
      const text = await this.readBody(res, MAX_ERROR_BODY_BYTES, signal).catch(() => '');
      const found = findResponse(text, message.id);
      if (found) return found;
      throw new LocalError('bad_answer', { kind: 'http', status });
    }
    if (type !== 'application/json') {
      res.resume();
      throw new LocalError('bad_answer', { kind: 'bad_answer' });
    }
    const found = findResponse(await this.readBody(res, MAX_BODY_BYTES, signal), message.id);
    if (!found) throw new LocalError('bad_answer', { kind: 'bad_answer' });
    return found;
  }

  // Reads an SSE answer until the response to `id`: the server's own requests on the stream are
  // refused (POSTed back), its notifications dropped. Each event is at most MAX_BODY_BYTES.
  readSse(res, id, signal) {
    return new Promise((resolve, reject) => {
      let buffer = '';
      let data = [];
      let dataBytes = 0;
      let settled = false;
      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        res.destroy();
        fn(value);
      };
      const dispatch = () => {
        if (!data.length) return;
        const text = data.join('\n');
        data = [];
        dataBytes = 0;
        let parsed;
        try {
          parsed = JSON.parse(text);
        } catch {
          return;
        }
        for (const msg of Array.isArray(parsed) ? parsed : [parsed]) {
          const kind = classify(msg);
          if (kind === 'response' && msg.id === id) finish(resolve, msg);
          else if (kind === 'request') this.notify(refusal(msg)).catch(() => {});
          else if (kind === 'notification' && msg.method === 'notifications/tools/list_changed') this.emit('list_changed');
        }
      };
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        buffer += chunk;
        if (buffer.length > MAX_BODY_BYTES * 2) {
          finish(reject, new LocalError('too_large'));
          return;
        }
        let nl;
        while (!settled && (nl = buffer.search(/\r\n|\r|\n/)) !== -1) {
          const line = buffer.slice(0, nl);
          buffer = buffer.slice(nl + (buffer.startsWith('\r\n', nl) ? 2 : 1));
          if (line === '') dispatch();
          else if (line.startsWith('data:')) {
            const value = line.slice(line.startsWith('data: ') ? 6 : 5);
            dataBytes += Buffer.byteLength(value) + 1;
            if (dataBytes > MAX_BODY_BYTES) {
              finish(reject, new LocalError('too_large'));
              return;
            }
            data.push(value);
          }
        }
      });
      res.on('end', () => {
        dispatch();
        finish(reject, new LocalError('bad_answer', { kind: 'bad_answer' }));
      });
      res.on('error', () => finish(reject, signal?.aborted ? signal.reason : new LocalError('local_down', { kind: 'error' })));
      signal?.addEventListener('abort', () => finish(reject, signal.reason), { once: true });
    });
  }

  async close() {
    const sid = this.sessionId;
    this.sessionId = null;
    if (sid) {
      try {
        const address = dialAddress(this.savedUrl);
        const lib = address.secure ? https : http;
        await new Promise((resolve) => {
          const req = lib.request({
            host: address.host, port: address.port, path: address.path, method: 'DELETE',
            headers: { Host: address.hostHeader, 'Mcp-Session-Id': sid, 'User-Agent': `olaunch-mcp-relay/${this.clientVersion}` },
            agent: address.secure ? this.agents.https : this.agents.http,
            signal: AbortSignal.timeout(1000),
          });
          req.on('response', (res) => { res.resume(); resolve(); });
          req.on('error', resolve);
          req.end();
        });
      } catch {
        // best effort
      }
    }
    this.agents.http.destroy();
    this.agents.https.destroy();
    this.agents = { http: new http.Agent({ keepAlive: true }), https: new https.Agent({ keepAlive: true }) };
  }
}

function findResponse(text, id) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  for (const msg of Array.isArray(parsed) ? parsed : [parsed]) {
    if (classify(msg) === 'response' && msg.id === id) return msg;
  }
  return null;
}
