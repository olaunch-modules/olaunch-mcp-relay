// Talking to HQ (www.olaunch.com) for enrolment, and the rules for the addresses HQ gives back.
// Requests go through node:https with the relay's own agent: no proxy variable is read, no
// redirect is followed, and answers are capped at 64 KiB.

import http from 'node:http';
import https from 'node:https';
import { CONNECT_PATH } from './protocol.js';
import { isLoopbackLiteral } from './target.js';
import { M, lines } from './messages.js';

export const DEFAULT_BASE = 'https://www.olaunch.com';
const MAX_ANSWER_BYTES = 64 * 1024;

export class HqError extends Error {
  constructor(message, { transient = false, status = null, retryAfterMs = null } = {}) {
    super(lines(message).join('\n'));
    this.lines = lines(message);
    this.transient = transient;
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}

const DEV_SUFFIXES = ['.localhost', '.nbinternal', '.internal', '.test', '.local'];

function privateIpv4(host) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(host);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

// A loopback or development host: the only hosts plain http:// or ws:// may reach, and only with
// --insecure-dev.
export function isDevHost(hostname) {
  const host = hostname.toLowerCase();
  return host === 'localhost' || isLoopbackLiteral(host) || privateIpv4(host) || DEV_SUFFIXES.some((s) => host.endsWith(s));
}

function plainAllowed(url, insecureDev) {
  return insecureDev && isDevHost(url.hostname);
}

// HQ's base address: https://..., or http://... to a dev host with --insecure-dev.
export function checkBase(text, { insecureDev = false } = {}) {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new HqError(M.err.baseInsecure);
  }
  if (url.username || url.password || url.hash || url.search) throw new HqError(M.err.baseInsecure);
  if (url.protocol === 'http:' && !plainAllowed(url, insecureDev)) throw new HqError(M.err.baseInsecure);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new HqError(M.err.baseInsecure);
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
}

// The hub's connect URL from the approve answer's hub_url: wss:// (ws:// to a dev host with
// --insecure-dev); an https:// or http:// address is taken as the same host; a bare host gets
// /v1/relay/connect.
export function hubConnectUrl(text, { insecureDev = false } = {}) {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new HqError(M.err.hubBad);
  }
  if (url.protocol === 'https:') url.protocol = 'wss:';
  else if (url.protocol === 'http:') url.protocol = 'ws:';
  if (url.username || url.password || url.hash || url.search) throw new HqError(M.err.hubBad);
  if (url.protocol === 'ws:' && !plainAllowed(url, insecureDev)) throw new HqError(M.err.hubInsecure);
  if (url.protocol !== 'wss:' && url.protocol !== 'ws:') throw new HqError(M.err.hubInsecure);
  if (url.pathname === '/' || url.pathname === '') url.pathname = CONNECT_PATH;
  if (url.pathname !== CONNECT_PATH) throw new HqError(M.err.hubBad);
  return url.toString();
}

export function checkAccountUrl(text, { insecureDev = false } = {}) {
  if (text === null || text === undefined) return null;
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new HqError(M.err.accountBad);
  }
  if (url.username || url.password) throw new HqError(M.err.accountBad);
  if (url.protocol === 'https:' || (url.protocol === 'http:' && plainAllowed(url, insecureDev))) return url.toString();
  throw new HqError(M.err.accountBad);
}

// The address to print for the approve page: HQ's approve_url when it is on the base's origin and
// doesn't hold the code, else the base's own approve page. The code is never in what's printed.
export function approveAddress(approveUrl, base, code, pagePath) {
  const fallback = `${base}${pagePath}`;
  try {
    const url = new URL(approveUrl);
    const baseUrl = new URL(base);
    const plain = code.toUpperCase();
    const hay = decodeURIComponent(url.toString()).toUpperCase().replace(/-/g, '');
    if (url.origin !== baseUrl.origin || url.username || url.password) return { address: fallback, hadCode: false };
    if (hay.includes(plain)) return { address: fallback, hadCode: true };
    return { address: url.toString(), hadCode: false };
  } catch {
    return { address: fallback, hadCode: false };
  }
}

function retryAfter(headers) {
  const value = Number.parseInt(headers['retry-after'] ?? '', 10);
  return Number.isFinite(value) && value > 0 ? Math.min(value, 60) * 1000 : null;
}

// POSTs JSON; resolves {status, body} with body parsed (or null). Rejects HqError for network
// errors, redirects and unreadable answers.
export function postJson(urlText, body, { userAgent, timeoutMs = 30000, tls = {} } = {}) {
  const url = new URL(urlText);
  const secure = url.protocol === 'https:';
  const lib = secure ? https : http;
  const data = Buffer.from(JSON.stringify(body), 'utf8');
  const agent = secure ? new https.Agent({ minVersion: 'TLSv1.2', ...tls }) : new http.Agent();
  return new Promise((resolve, reject) => {
    const req = lib.request({
      host: url.hostname.replace(/^\[|\]$/g, ''),
      port: url.port || (secure ? 443 : 80),
      path: `${url.pathname}${url.search}`,
      method: 'POST',
      agent,
      servername: secure ? url.hostname : undefined,
      headers: {
        Host: url.host,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'Content-Length': String(data.length),
        'User-Agent': userAgent,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    req.on('error', () => reject(new HqError(M.unreachable(url.host), { transient: true })));
    req.on('response', (res) => {
      const status = res.statusCode;
      if (status >= 300 && status < 400) {
        res.resume();
        reject(new HqError(M.err.hqRedirect, { status }));
        return;
      }
      const chunks = [];
      let length = 0;
      res.on('data', (chunk) => {
        length += chunk.length;
        if (length > MAX_ANSWER_BYTES) {
          res.destroy();
          reject(new HqError(M.err.hqUnreadable, { status }));
          return;
        }
        chunks.push(chunk);
      });
      res.on('error', () => reject(new HqError(M.unreachable(url.host), { transient: true })));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        try {
          parsed = text ? JSON.parse(text) : null;
        } catch {
          parsed = null;
        }
        resolve({ status, body: parsed, retryAfterMs: retryAfter(res.headers) });
      });
    });
    req.end(data);
  });
}
