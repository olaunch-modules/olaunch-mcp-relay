// A small RFC 6455 WebSocket, so the relay controls every byte it sends: no proxy variable is read
// (its own https.Agent, made without proxyEnv), no extensions, one subprotocol, and frames over the
// limit are refused from their header, before their payload is buffered.
//
// WsConnection speaks frames over a connected socket for either side ('client' masks what it
// sends, 'server' requires masked frames); connectWebSocket opens the client side.

import { EventEmitter } from 'node:events';
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';

export const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const OP = { CONT: 0x0, TEXT: 0x1, BINARY: 0x2, CLOSE: 0x8, PING: 0x9, PONG: 0xa };
const CLOSE_WAIT_MS = 2000;

export class WsError extends Error {
  constructor(message, closeCode) {
    super(message);
    this.closeCode = closeCode;
  }
}

export const acceptKey = (key) => crypto.createHash('sha1').update(key + WS_GUID).digest('base64');

export function encodeFrame(opcode, payload, { mask, fin = true }) {
  const length = payload.length;
  let header;
  if (length < 126) {
    header = Buffer.alloc(2);
    header[1] = length;
  } else if (length < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(length, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(length), 2);
  }
  header[0] = (fin ? 0x80 : 0) | opcode;
  if (!mask) return Buffer.concat([header, payload]);
  header[1] |= 0x80;
  const key = crypto.randomBytes(4);
  const masked = Buffer.alloc(length);
  for (let i = 0; i < length; i += 1) masked[i] = payload[i] ^ key[i & 3];
  return Buffer.concat([header, key, masked]);
}

const utf8 = new TextDecoder('utf-8', { fatal: true });

// Events: 'message' (text: string | null, binary: boolean), 'close' (code, reason). Nothing is
// read until start().
export class WsConnection extends EventEmitter {
  constructor(socket, { role, maxPayload, head = Buffer.alloc(0) }) {
    super();
    this.socket = socket;
    this.role = role;
    this.maxPayload = maxPayload;
    this.buffer = head;
    this.fragments = null;
    this.fragmentsLength = 0;
    this.closed = false;
    this.closeSent = false;
    this.closeCode = null;
    socket.setNoDelay?.(true);
    // errors and the end of the socket are handled from the start, even before start()
    socket.on('error', () => this.finish(1006, ''));
    socket.on('close', () => this.finish(this.closeCode ?? 1006, ''));
  }

  // Starts reading, once the caller's listeners are on (the first frame may already be in `head`).
  start() {
    const { socket } = this;
    socket.on('data', (chunk) => {
      this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : chunk;
      this.parse();
    });
    this.parse();
    return this;
  }

  get open() {
    return !this.closed && !this.closeSent;
  }

  sendText(text) {
    if (!this.open) return false;
    this.socket.write(encodeFrame(OP.TEXT, Buffer.from(text, 'utf8'), { mask: this.role === 'client' }));
    return true;
  }

  // Test helper: a frame of any opcode and payload, as is.
  sendRaw(opcode, payload, options = {}) {
    if (!this.open) return false;
    this.socket.write(encodeFrame(opcode, payload, { mask: this.role === 'client', ...options }));
    return true;
  }

  sendPing(payload = Buffer.alloc(0)) {
    if (this.open) this.socket.write(encodeFrame(OP.PING, payload, { mask: this.role === 'client' }));
  }

  close(code = 1000, reason = '') {
    if (this.closed) return;
    if (!this.closeSent) {
      this.closeSent = true;
      this.closeCode = code;
      const reasonBytes = Buffer.from(reason, 'utf8').subarray(0, 120);
      const payload = Buffer.alloc(2 + reasonBytes.length);
      payload.writeUInt16BE(code, 0);
      reasonBytes.copy(payload, 2);
      this.socket.write(encodeFrame(OP.CLOSE, payload, { mask: this.role === 'client' }));
      this.closeTimer = setTimeout(() => this.socket.destroy(), CLOSE_WAIT_MS);
      this.closeTimer.unref?.();
    }
  }

  fail(code, why) {
    this.close(code, why);
    this.buffer = Buffer.alloc(0);
    this.failed = true;
  }

  finish(code, reason) {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.closeTimer);
    this.socket.destroy();
    this.emit('close', code, reason);
  }

  parse() {
    while (!this.closed && !this.failed) {
      const buf = this.buffer;
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const rsv = buf[0] & 0x70;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let length = buf[1] & 0x7f;
      let offset = 2;
      if (rsv) return this.fail(1002, 'rsv');
      if (masked !== (this.role === 'server')) return this.fail(1002, 'mask');
      if (length === 126) {
        if (buf.length < 4) return;
        length = buf.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (buf.length < 10) return;
        const big = buf.readBigUInt64BE(2);
        if (big > BigInt(this.maxPayload)) return this.fail(1009, 'too big');
        length = Number(big);
        offset = 10;
      }
      const control = opcode >= 0x8;
      if (control && (length > 125 || !fin)) return this.fail(1002, 'control');
      if (!control && length + this.fragmentsLength > this.maxPayload) return this.fail(1009, 'too big');
      const keyLength = masked ? 4 : 0;
      if (buf.length < offset + keyLength + length) return;
      let payload = buf.subarray(offset + keyLength, offset + keyLength + length);
      if (masked) {
        const key = buf.subarray(offset, offset + 4);
        const out = Buffer.alloc(length);
        for (let i = 0; i < length; i += 1) out[i] = payload[i] ^ key[i & 3];
        payload = out;
      } else {
        payload = Buffer.from(payload);
      }
      this.buffer = buf.subarray(offset + keyLength + length);
      this.onFrame(fin, opcode, payload);
    }
  }

  onFrame(fin, opcode, payload) {
    switch (opcode) {
      case OP.PING:
        if (this.open) this.socket.write(encodeFrame(OP.PONG, payload, { mask: this.role === 'client' }));
        return;
      case OP.PONG:
        this.emit('pong', payload);
        return;
      case OP.CLOSE: {
        const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
        const reason = payload.length > 2 ? payload.subarray(2).toString('utf8') : '';
        if (!this.closeSent) {
          this.closeSent = true;
          this.closeCode = code;
          const echo = payload.length >= 2 ? payload.subarray(0, 2) : Buffer.alloc(0);
          this.socket.write(encodeFrame(OP.CLOSE, echo, { mask: this.role === 'client' }));
        }
        this.socket.end();
        this.finish(this.closeCode ?? code, reason);
        return;
      }
      case OP.TEXT:
      case OP.BINARY:
        if (this.fragments) return this.fail(1002, 'fragment');
        if (!fin) {
          this.fragments = { opcode, parts: [payload] };
          this.fragmentsLength = payload.length;
          return;
        }
        return this.deliver(opcode, payload);
      case OP.CONT:
        if (!this.fragments) return this.fail(1002, 'continuation');
        this.fragments.parts.push(payload);
        this.fragmentsLength += payload.length;
        if (fin) {
          const { opcode: first, parts } = this.fragments;
          this.fragments = null;
          this.fragmentsLength = 0;
          return this.deliver(first, Buffer.concat(parts));
        }
        return;
      default:
        return this.fail(1002, 'opcode');
    }
  }

  deliver(opcode, payload) {
    if (opcode === OP.BINARY) {
      this.emit('message', null, true);
      return;
    }
    let text;
    try {
      text = utf8.decode(payload);
    } catch {
      this.fail(1007, 'utf8');
      return;
    }
    this.emit('message', text, false);
  }
}

// Opens a client WebSocket to a ws:// or wss:// URL. Resolves with a WsConnection once the server
// accepted the upgrade with exactly `protocol` and no extension; rejects with WsError otherwise.
export function connectWebSocket(url, { protocol, maxPayload, timeoutMs = 30000, userAgent, tls = {} }) {
  const target = new URL(url);
  const secure = target.protocol === 'wss:';
  if (!secure && target.protocol !== 'ws:') return Promise.reject(new WsError('not a ws URL'));
  const key = crypto.randomBytes(16).toString('base64');
  const lib = secure ? https : http;
  // A fresh agent per connection, made without proxyEnv: no proxy variable applies
  const agent = secure ? new https.Agent({ minVersion: 'TLSv1.3', ...tls }) : new http.Agent();
  return new Promise((resolve, reject) => {
    const req = lib.request({
      host: target.hostname.replace(/^\[|\]$/g, ''),
      port: target.port || (secure ? 443 : 80),
      path: `${target.pathname}${target.search}`,
      method: 'GET',
      agent,
      servername: secure ? target.hostname : undefined,
      headers: {
        Host: target.host,
        Upgrade: 'websocket',
        Connection: 'Upgrade',
        'Sec-WebSocket-Key': key,
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Protocol': protocol,
        ...(userAgent ? { 'User-Agent': userAgent } : {}),
      },
      timeout: timeoutMs,
    });
    const timer = setTimeout(() => {
      req.destroy();
      reject(new WsError('timed out'));
    }, timeoutMs);
    req.on('timeout', () => req.destroy(new Error('timed out')));
    req.on('response', (res) => {
      clearTimeout(timer);
      res.resume();
      reject(new WsError(`HTTP ${res.statusCode}`));
    });
    req.on('error', (error) => {
      clearTimeout(timer);
      reject(new WsError(error.code || error.message));
    });
    req.on('upgrade', (res, socket, head) => {
      clearTimeout(timer);
      const fail = (why) => {
        socket.destroy();
        reject(new WsError(why));
      };
      if (res.statusCode !== 101) return fail(`HTTP ${res.statusCode}`);
      if (String(res.headers.upgrade).toLowerCase() !== 'websocket') return fail('not a websocket upgrade');
      if (res.headers['sec-websocket-accept'] !== acceptKey(key)) return fail('bad accept');
      if (res.headers['sec-websocket-protocol'] !== protocol) return fail('subprotocol');
      if (res.headers['sec-websocket-extensions']) return fail('extensions');
      socket.setTimeout(0);
      resolve(new WsConnection(socket, { role: 'client', maxPayload, head }));
    });
    req.end();
  });
}
