// The relay's one local target (R5), fixed at enrolment: a command it starts (stdio), or an
// http:// address on this machine. An http target is a loopback IP literal (127.0.0.0/8 or ::1);
// "localhost" is accepted when typed and saved as 127.0.0.1, so the relay never asks DNS
// (am. 152 rider (h)).

import path from 'node:path';
import { M, lines } from './messages.js';

export class TargetError extends Error {
  constructor(message) {
    super(lines(message).join('\n'));
    this.lines = lines(message);
  }
}

const IPV4_LOOPBACK = /^127\.(25[0-5]|2[0-4]\d|1?\d?\d)\.(25[0-5]|2[0-4]\d|1?\d?\d)\.(25[0-5]|2[0-4]\d|1?\d?\d)$/;

export function isLoopbackLiteral(hostname) {
  return IPV4_LOOPBACK.test(hostname) || hostname === '[::1]' || hostname === '::1';
}

// The saved form of an http target's address, or TargetError. WHATWG URL parsing first, so every
// spelling of an address (127.1, 0x7f.1, upper case) is judged by what it really is.
export function normaliseHttpUrl(text) {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new TargetError(M.err.urlBad);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new TargetError(M.err.urlBad);
  if (url.username || url.password) throw new TargetError(M.err.urlUserinfo);
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1';
  if (!isLoopbackLiteral(url.hostname)) throw new TargetError(M.err.urlNotLoopback);
  url.hash = '';
  return url.toString();
}

// The address to dial for a saved http target, checked again at every connect.
export function dialAddress(savedUrl) {
  const url = new URL(savedUrl);
  if (url.username || url.password || !isLoopbackLiteral(url.hostname)) throw new TargetError(M.err.urlNotLoopback);
  const host = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80));
  return { secure: url.protocol === 'https:', host, port, path: `${url.pathname}${url.search}`, hostHeader: url.host };
}

export function makeTarget({ command, url }) {
  if (command?.length && url) throw new TargetError(M.err.bothTargets);
  if (url) return { kind: 'http', url: normaliseHttpUrl(url) };
  if (command?.length) {
    if (command.some((a) => typeof a !== 'string' || a.includes('\0'))) throw new TargetError(M.err.urlBad);
    return { kind: 'stdio', command: [...command] };
  }
  return null;
}

export function sameTarget(a, b) {
  if (!a || !b || a.kind !== b.kind) return false;
  if (a.kind === 'http') return a.url === b.url;
  return a.command.length === b.command.length && a.command.every((x, i) => x === b.command[i]);
}

// Strips what a person can't see or that reorders text: control characters (Cc) and format
// characters (Cf, the bidirectional overrides among them).
export const stripControls = (text) => String(text).replace(/[\p{Cc}\p{Cf}]/gu, '');

const SCOPED_PACKAGE = /^@[^/\\\s]+\/[^/\\\s]+$/;

function labelWord(word) {
  const clean = stripControls(word).trim();
  return SCOPED_PACKAGE.test(clean) ? clean : baseName(clean);
}

// What HQ shows for the target (display only, HQ never acts on it): the command's first word and
// its first argument that isn't a flag, each a base name (never a path; an npm @scope/package is
// kept whole), or the address without its query. Control characters removed, 60 characters at most.
export function targetLabel(target) {
  if (target.kind === 'http') {
    const url = new URL(target.url);
    return stripControls(`${url.protocol}//${url.host}${url.pathname}`).slice(0, 60);
  }
  const [first, ...rest] = target.command;
  const arg = rest.find((a) => !a.startsWith('-'));
  return [labelWord(first), arg === undefined ? null : labelWord(arg)].filter(Boolean).join(' ').slice(0, 60);
}

function baseName(p) {
  return path.win32.basename(path.posix.basename(p));
}

const LAUNCHERS = new Set(['npx', 'npm', 'pnpm', 'pnpx', 'yarn', 'bunx', 'bun', 'uvx', 'uv', 'pipx', 'node', 'deno',
  'python', 'python3', 'py', 'docker', 'podman', 'cmd', 'sh', 'bash']);

// A default relay name from the target: the first word that isn't a launcher or an option
// (npx -y @scope/server-files /tmp -> server-files), or http-<port>.
export function defaultName(target) {
  if (target.kind === 'http') {
    const url = new URL(target.url);
    return `http-${url.port || (url.protocol === 'https:' ? '443' : '80')}`;
  }
  for (const word of target.command) {
    if (word.startsWith('-')) continue;
    let name = baseName(word).replace(/\.(cmd|bat|exe|js|mjs|cjs|py|ts)$/i, '');
    if (LAUNCHERS.has(name.toLowerCase())) continue;
    name = name.replace(/@[^@/]*$/, '').replace(/^@/, '');
    name = name.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^[-_]+|[-_]+$/g, '').toLowerCase().slice(0, 40);
    if (name) return name;
  }
  return 'default';
}

export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$/;
