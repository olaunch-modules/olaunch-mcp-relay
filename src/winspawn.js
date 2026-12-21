// How the relay starts a stdio server's command on each platform, with no shell string built from
// the command or its arguments anywhere but here.
//
// POSIX: spawn(argv[0], argv.slice(1)) directly.
// Windows: the command is looked up on PATH with PATHEXT (never the current directory). A .exe or
// .com runs directly (Node quotes its arguments by the C runtime's rules). A .cmd or .bat shim
// (npx.cmd, uvx.cmd, ...) can only run through cmd.exe, so the relay builds the one command line
// cmd.exe gets: each word quoted by the C runtime's rules, then every cmd.exe metacharacter
// escaped with ^ (the scheme of https://qntm.org/cmd and cross-spawn). A batch file expands its
// arguments a second time (%*), where a " inside an argument would end the quoting, so such an
// argument, and any line break, is refused rather than passed on.

import fs from 'node:fs';
import path from 'node:path';
import { M } from './messages.js';

export class SpawnError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

const CMD_META = /([()\][%!^"`<>&|;, *?])/g;

// One word quoted for a C runtime's argv parser (CommandLineToArgvW rules).
export function quoteMsvcrt(arg) {
  let out = '"';
  let backslashes = 0;
  for (const ch of arg) {
    if (ch === '\\') {
      backslashes += 1;
    } else if (ch === '"') {
      out += `${'\\'.repeat(backslashes * 2 + 1)}"`;
      backslashes = 0;
    } else {
      out += '\\'.repeat(backslashes) + ch;
      backslashes = 0;
    }
  }
  return `${out}${'\\'.repeat(backslashes * 2)}"`;
}

export const escapeCmd = (text) => text.replace(CMD_META, '^$1');

// The command line cmd.exe /d /s /c runs for a batch file and its arguments.
export function cmdLine(file, args) {
  for (const arg of args) {
    if (/["\r\n]/.test(arg)) throw new SpawnError(M.err.windowsArg, 'EBADARG');
  }
  return [file, ...args].map((word) => escapeCmd(quoteMsvcrt(word))).join(' ');
}

function isFile(p) {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

// The full path Windows would run for `command`, from PATH and PATHEXT only, or null.
export function resolveWindowsCommand(command, env = process.env, { exists = isFile, cwd = process.cwd() } = {}) {
  const pathext = (env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean).map((e) => e.toLowerCase());
  const ext = path.win32.extname(command).toLowerCase();
  const candidates = (base) => (ext && pathext.includes(ext) ? [base] : pathext.map((e) => base + e));
  if (/[\\/]/.test(command) || path.win32.isAbsolute(command)) {
    const base = path.win32.resolve(cwd, command);
    return candidates(base).find(exists) ?? null;
  }
  const pathVar = env.Path ?? env.PATH ?? env.path ?? '';
  for (const dir of pathVar.split(';')) {
    if (!dir) continue;
    const unquoted = dir.replace(/^"(.*)"$/, '$1');
    if (!path.win32.isAbsolute(unquoted)) continue;
    const found = candidates(path.win32.join(unquoted, command)).find(exists);
    if (found) return found;
  }
  return null;
}

// {file, args, windowsVerbatimArguments} to hand to child_process.spawn for argv.
export function spawnSpec(argv, { platform = process.platform, env = process.env, exists, cwd } = {}) {
  const [command, ...args] = argv;
  if (platform !== 'win32') return { file: command, args, windowsVerbatimArguments: false };
  const resolved = resolveWindowsCommand(command, env, { exists, cwd });
  if (!resolved) throw new SpawnError(M.why.notFound, 'ENOENT');
  if (/\.(cmd|bat)$/i.test(resolved)) {
    const comspec = env.ComSpec || env.COMSPEC || path.win32.join(env.SystemRoot || env.SYSTEMROOT || 'C:\\Windows', 'System32', 'cmd.exe');
    return { file: comspec, args: ['/d', '/s', '/c', `"${cmdLine(resolved, args)}"`], windowsVerbatimArguments: true };
  }
  return { file: resolved, args, windowsVerbatimArguments: false };
}
