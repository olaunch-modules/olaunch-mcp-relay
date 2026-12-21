// A stdio MCP server: the relay starts the command as a child process and speaks newline-delimited
// JSON-RPC on its stdin and stdout. Its stderr is kept as its last few lines, which the person sees
// when it stops (design 4.4); with --verbose it is also passed through as it comes. Its stdout is
// never printed: anything on it that isn't JSON-RPC is dropped.

import { EventEmitter } from 'node:events';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { spawnSpec, SpawnError } from '../winspawn.js';
import { LocalError, classify, refusal } from './session.js';
import { MAX_FRAME_BYTES } from '../protocol.js';

// A line longer than this can't fit in a frame: it's answered too_large and thrown away.
export const MAX_LINE_BYTES = MAX_FRAME_BYTES + 1024;
const PEEK_BYTES = 4096;
const TAIL_LINES = 5;
const TAIL_LINE_CHARS = 200;

function taskkill(pid) {
  const root = process.env.SystemRoot || process.env.SYSTEMROOT || 'C:\\Windows';
  spawnSync(path.win32.join(root, 'System32', 'taskkill.exe'), ['/pid', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
}

export class StdioTransport extends EventEmitter {
  // stderr: 'tail' keeps the last lines only; 'pass' also writes it to the relay's stderr
  constructor(argv, { platform = process.platform, env = process.env, stderr = 'tail', passTo = process.stderr } = {}) {
    super();
    this.argv = argv;
    this.platform = platform;
    this.env = env;
    this.stderr = stderr;
    this.passTo = passTo;
    this.tail = [];
    this.partial = '';
    this.child = null;
    this.pending = new Map();
    this.chunks = [];
    this.length = 0;
    this.discarding = false;
    this.onExit = () => this.killNow();
  }

  async open() {
    let spec;
    try {
      spec = spawnSpec(this.argv, { platform: this.platform, env: this.env });
    } catch (error) {
      if (error instanceof SpawnError) throw new LocalError('local_down', { kind: error.code === 'EBADARG' ? 'bad_arg' : 'not_found' });
      throw error;
    }
    this.tail = [];
    this.partial = '';
    const child = spawn(spec.file, spec.args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: this.env,
      windowsVerbatimArguments: spec.windowsVerbatimArguments,
      windowsHide: true,
      detached: this.platform !== 'win32',
    });
    this.child = child;
    this.chunks = [];
    this.length = 0;
    this.discarding = false;
    process.on('exit', this.onExit);
    await new Promise((resolve, reject) => {
      child.once('spawn', resolve);
      child.once('error', (error) => {
        this.child = null;
        process.off('exit', this.onExit);
        reject(new LocalError('local_down', { kind: error.code === 'ENOENT' ? 'not_found' : 'error' }));
      });
    });
    child.stdout.on('data', (chunk) => this.onData(child, chunk));
    const stderrDone = new Promise((resolve) => child.stderr.once('end', resolve));
    child.stderr.on('data', (chunk) => this.onStderr(chunk));
    child.stdin.on('error', () => {});
    child.on('exit', async (code) => {
      if (this.child !== child) return;
      this.child = null;
      process.off('exit', this.onExit);
      // its last words may still be on the way
      await Promise.race([stderrDone, new Promise((r) => setTimeout(r, 300))]);
      if (this.partial) this.pushTail(this.partial);
      this.partial = '';
      const why = { kind: 'exited', exitCode: code };
      this.failAll(new LocalError('local_down', why));
      this.emit('gone', why);
    });
  }

  onStderr(chunk) {
    if (this.stderr === 'pass') this.passTo.write(chunk);
    const text = this.partial + chunk.toString('utf8');
    const parts = text.split(/\r?\n/);
    this.partial = parts.pop().slice(-TAIL_LINE_CHARS * 4);
    for (const line of parts) this.pushTail(line);
  }

  pushTail(line) {
    const clean = line.replace(/[^\x20-\x7e\t]+/g, ' ').trimEnd().slice(0, TAIL_LINE_CHARS);
    if (!clean.trim()) return;
    this.tail.push(clean);
    if (this.tail.length > TAIL_LINES) this.tail.shift();
  }

  lastLines() {
    return [...this.tail];
  }

  setProtocolVersion() {}

  failAll(error) {
    for (const entry of this.pending.values()) entry.reject(error);
    this.pending.clear();
  }

  write(message) {
    const child = this.child;
    if (!child || !child.stdin.writable) throw new LocalError('local_down', { kind: 'error' });
    child.stdin.write(`${JSON.stringify(message)}\n`);
  }

  async notify(message) {
    this.write(message);
  }

  send(message, { signal } = {}) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason);
        return;
      }
      const onAbort = () => {
        if (!this.pending.delete(message.id)) return;
        try {
          this.write({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: message.id } });
        } catch {
          // the server is gone; nothing to cancel
        }
        reject(signal.reason);
      };
      const done = (fn) => (value) => {
        signal?.removeEventListener('abort', onAbort);
        fn(value);
      };
      this.pending.set(message.id, { resolve: done(resolve), reject: done(reject) });
      signal?.addEventListener('abort', onAbort, { once: true });
      try {
        this.write(message);
      } catch (error) {
        this.pending.delete(message.id);
        done(reject)(error);
      }
    });
  }

  onData(child, chunk) {
    let start = 0;
    while (start < chunk.length) {
      const nl = chunk.indexOf(0x0a, start);
      const end = nl === -1 ? chunk.length : nl;
      const piece = chunk.subarray(start, end);
      if (!this.discarding) {
        if (this.length + piece.length > MAX_LINE_BYTES) {
          this.tooLarge(Buffer.concat([...this.chunks, piece]).subarray(0, PEEK_BYTES));
          this.discarding = true;
          this.chunks = [];
          this.length = 0;
        } else {
          this.chunks.push(piece);
          this.length += piece.length;
        }
      }
      if (nl === -1) break;
      if (!this.discarding) this.onLine(child, Buffer.concat(this.chunks).toString('utf8'));
      this.discarding = false;
      this.chunks = [];
      this.length = 0;
      start = nl + 1;
    }
  }

  // An answer too long for a frame: the call it answers (found by its relay id near the start of
  // the line, where JSON-RPC libraries write the id) is answered too_large.
  tooLarge(head) {
    const text = head.toString('utf8');
    for (const match of text.matchAll(/"id"\s*:\s*"(olr-[0-9]+)"/g)) {
      const entry = this.pending.get(match[1]);
      if (entry) {
        this.pending.delete(match[1]);
        entry.reject(new LocalError('too_large'));
        return;
      }
    }
  }

  onLine(child, line) {
    const text = line.trim();
    if (!text) return;
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      return; // a server's stray stdout (a log line) is not MCP, and is never printed
    }
    for (const message of Array.isArray(parsed) ? parsed : [parsed]) {
      const kind = classify(message);
      if (kind === 'response') {
        const entry = this.pending.get(message.id);
        if (entry) {
          this.pending.delete(message.id);
          entry.resolve(message);
        }
      } else if (kind === 'request') {
        try {
          this.write(refusal(message));
        } catch {
          // gone
        }
      } else if (kind === 'notification' && message.method === 'notifications/tools/list_changed') {
        this.emit('list_changed');
      }
    }
  }

  killNow() {
    const child = this.child;
    if (!child || child.exitCode !== null) return;
    if (this.platform === 'win32') {
      taskkill(child.pid);
    } else {
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    }
  }

  async close() {
    const child = this.child;
    if (!child) return;
    this.child = null;
    process.off('exit', this.onExit);
    this.failAll(new LocalError('local_down', { kind: 'error' }));
    const exited = new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) resolve();
      else child.once('exit', resolve);
    });
    try {
      child.stdin.end();
    } catch {
      // already closed
    }
    if (this.platform === 'win32') {
      taskkill(child.pid);
    } else {
      try {
        process.kill(-child.pid, 'SIGTERM');
      } catch {
        child.kill('SIGTERM');
      }
    }
    const timer = setTimeout(() => {
      try {
        if (this.platform !== 'win32') process.kill(-child.pid, 'SIGKILL');
        else child.kill('SIGKILL');
      } catch {
        // gone
      }
    }, 3000);
    await exited;
    clearTimeout(timer);
  }
}
