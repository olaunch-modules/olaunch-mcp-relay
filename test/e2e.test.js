// End to end: the real `mcp-relay` command, run as a child process, against a fake HQ and a fake
// hub, serving a real stdio MCP server and a real HTTP one (JSON and SSE answers). Proxy
// variables are set on every run and a counting proxy checks none of them is used.

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { startFakeHq, APPROVER } from './helpers/fake-hq.js';
import { startFakeHub } from './helpers/fake-hub.js';
import { startCountingProxy } from './helpers/proxy.js';
import { startHttpMcp } from './fixtures/http-server.js';
import { fingerprint } from '../src/keys.js';

const BIN = fileURLToPath(new URL('../bin/mcp-relay.js', import.meta.url));
const STDIO = fileURLToPath(new URL('./fixtures/stdio-server.js', import.meta.url));
const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const WINDOWS = process.platform === 'win32';
const SECRET = 'SECRET-MARKER-7f3a';

let proxy;
const children = new Set();
const homes = [];
test.before(async () => {
  proxy = await startCountingProxy();
});
test.after(async () => {
  for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  for (const dir of homes) fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(proxy.hits(), 0, 'no request ever went through the proxy variables');
  await proxy.close();
});

function home() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-relay-e2e-'));
  homes.push(dir);
  return dir;
}

// Runs the command. out/err collect its output; waitFor resolves when a pattern shows up. Its
// stdin is no terminal, so a first run needs --approver; every run gets it unless `approver` is
// null (test/confirm.test.js asks the question on a terminal).
function run(args, { relayHome, env = {}, approver = APPROVER }) {
  const child = spawn(process.execPath, [BIN, ...(approver ? ['--approver', approver] : []), ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      APPDATA: process.env.APPDATA,
      USERPROFILE: process.env.USERPROFILE,
      HOME: process.env.HOME,
      OLAUNCH_MCP_RELAY_HOME: relayHome,
      OLAUNCH_MCP_RELAY_TEST_TIMING: '1',
      HTTP_PROXY: proxy.url,
      HTTPS_PROXY: proxy.url,
      ALL_PROXY: proxy.url,
      http_proxy: proxy.url,
      https_proxy: proxy.url,
      NO_PROXY: '',
      NODE_USE_ENV_PROXY: '1',
      ...env,
    },
  });
  children.add(child);
  const r = { child, out: '', err: '', code: null };
  const watchers = new Set();
  const check = () => {
    for (const w of watchers) {
      const m = w.re.exec(w.where === 'out' ? r.out : r.err);
      if (m) {
        watchers.delete(w);
        clearTimeout(w.timer);
        w.resolve(m);
      }
    }
  };
  child.stdout.setEncoding('utf8').on('data', (s) => { r.out += s; check(); });
  child.stderr.setEncoding('utf8').on('data', (s) => { r.err += s; check(); });
  r.exit = new Promise((resolve) => child.on('exit', (code) => { r.code = code; resolve(code); }));
  r.waitFor = (re, where = 'err', ms = 15000) => new Promise((resolve, reject) => {
    const w = { re, where, resolve };
    w.timer = setTimeout(() => {
      watchers.delete(w);
      reject(new Error(`no ${re} within ${ms} ms\n--- stdout\n${r.out}\n--- stderr\n${r.err}`));
    }, ms);
    watchers.add(w);
    check();
  });
  // Ctrl+C: a signal on POSIX. Windows has no SIGINT for a child, so it can only be killed.
  r.stop = async () => {
    if (r.code === null) child.kill('SIGINT');
    return r.exit;
  };
  return r;
}

async function world({ region = 'au', hubOptions = {} } = {}) {
  const hq = await startFakeHq();
  const hub = await startFakeHub({ region, ...hubOptions });
  return { hq, hub, close: async () => { await hub.close(); await hq.close(); } };
}

// The person reads the code off the terminal and approves it; HQ tells the hub about the key.
async function approveFromTerminal(w, r, extra = {}) {
  const [, code] = await r.waitFor(/^ {2}([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})$/m);
  const relayUid = `rl_${crypto.randomBytes(16).toString('base64url').slice(0, 22)}`;
  const entry = w.hq.approveByCode(code, {
    state: 'approved', relay_uid: relayUid, region: 'au', hub_url: w.hub.url,
    name: 'files', destination: 'gateway', team: 'Acme', roles: ['support'], approved_by: 'Sam Lee', ...extra,
  });
  assert.ok(entry, 'the code on the terminal is the one HQ issued');
  w.hub.relays.set(relayUid, { jwk: entry.body.jwk });
  return { code, relayUid, entry };
}

const toolCall = (name, args, id = 1) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });
const textOf = (answer) => answer.message.result.content[0].text;
// stderr without Node's own warnings (Node 22 warns that NODE_USE_ENV_PROXY's agent is
// experimental, before the relay's code runs)
const ownErr = (r) => r.err.replace(/^\(node:\d+\) .*\n|^\(Use `node --trace-warnings .*\n/gm, '');
const savedConfig = (relayHome, name) => JSON.parse(fs.readFileSync(path.join(relayHome, name, 'relay.json'), 'utf8'));

test('stdio: first run with a code, served calls, Ctrl+C; the next run connects with no code', async () => {
  const w = await world();
  const relayHome = home();
  const args = ['--base', w.hq.base, '--insecure-dev', '--name', 'files', '--', process.execPath, STDIO];
  try {
    const r = run(args, { relayHome });
    const { entry } = await approveFromTerminal(w, r);
    // rider (k): the version and the key's fingerprint at the start, and the same fingerprint as HQ's
    const fp = fingerprint(entry.body.jwk);
    assert.match(ownErr(r), new RegExp(`^OLaunch MCP relay ${VERSION.replace(/\./g, '\\.')}\\n`));
    assert.match(r.err, new RegExp(`Fingerprint +${fp}`));
    assert.ok(r.err.split('\n').includes(`  ${fp}`), 'the fingerprint stands alone with the code');
    assert.equal(entry.body.machine_name, os.hostname().replace(/[^\x20-\x7e]/g, '').slice(0, 64));
    assert.equal(entry.body.target_label, `${path.basename(process.execPath)} stdio-server.js`);
    assert.deepEqual(Object.keys(entry.body).sort(), ['approver_login', 'client_version', 'confirms', 'jwk', 'machine_name', 'name', 'target_kind', 'target_label']);
    assert.equal(entry.body.confirms, 1);
    assert.equal(entry.body.approver_login, APPROVER);
    // the page address never holds the code
    assert.ok(!r.err.split('\n').some((l) => l.includes('http') && l.includes(entry.code.slice(0, 4))));

    await r.waitFor(/^Connected\./m);
    assert.match(r.err, /Approved by Sam Lee\./);
    assert.doesNotMatch(r.err, /Type y/, '--approver named the account, so nothing is asked');
    assert.match(r.err, /Goes to +MCP Gateway > MCP servers, Acme/);
    const [c] = w.hub.live();
    const answer = await w.hub.call(c, toolCall('echo', { text: SECRET }), { caller: 'Sam Lee' });
    assert.equal(textOf(answer), SECRET);
    await r.waitFor(/^\d\d:\d\d {2}echo +Sam Lee +ok/m);
    const config = savedConfig(relayHome, 'files');
    assert.deepEqual(config.target, { kind: 'stdio', command: [process.execPath, STDIO] });
    assert.equal(config.destination, 'gateway');
    assert.equal(await r.stop(), WINDOWS ? null : 0);
    if (!WINDOWS) assert.match(r.err, /Stopped\. OLaunch shows files as "Offline"/);
    assert.ok(!r.err.includes(SECRET) && !r.out.includes(SECRET), 'no call data in the output');
    assert.ok(!r.err.includes('PRIVATE KEY'));

    // the next run: no code, the same fingerprint, straight to connected
    const requestsBefore = w.hq.requests.size;
    const again = run(args, { relayHome });
    await again.waitFor(/^Connected\./m);
    assert.equal(w.hq.requests.size, requestsBefore, 'no new code');
    assert.match(again.err, new RegExp(`Fingerprint +${fp}`));
    assert.match(again.err, /Goes to +MCP Gateway > MCP servers, Acme/);
    assert.doesNotMatch(again.err, /reconnect automatically/);
    await again.stop();

    // a different command under the same name is refused, and nothing is sent anywhere
    const other = run(['--base', w.hq.base, '--insecure-dev', '--name', 'files', '--', process.execPath, STDIO, '--print-args'], { relayHome });
    assert.equal(await other.exit, 1);
    assert.match(other.err, /set up for a different command/);
    assert.equal(w.hq.requests.size, requestsBefore);
  } finally {
    await w.close();
  }
});

test('no call data in any output mode: text, --quiet, --verbose, --json', async () => {
  const w = await world();
  const relayHome = home();
  try {
    const first = run(['--base', w.hq.base, '--insecure-dev', '--name', 'modes', '--json', '--', process.execPath, STDIO], { relayHome });
    await approveFromTerminal(w, { waitFor: async () => {
      const [m] = await first.waitFor(/^.*"event":"code".*$/m, 'out');
      const code = JSON.parse(m).code;
      return [null, code];
    } });
    await first.waitFor(/"event":"connected"/, 'out');
    for (const line of first.out.trim().split('\n')) {
      const event = JSON.parse(line);
      assert.equal(typeof event.event, 'string');
    }
    assert.equal(ownErr(first), '', 'JSON mode writes nothing to stderr');
    await first.stop();

    for (const mode of [[], ['--quiet'], ['--verbose'], ['--json'], ['--json', '--verbose']]) {
      const r = run(['--base', w.hq.base, '--insecure-dev', '--name', 'modes', ...mode, '--', process.execPath, STDIO], { relayHome });
      await r.waitFor(mode.includes('--json') ? /"event":"connected"/ : /^Connected\./m, mode.includes('--json') ? 'out' : 'err');
      const [c] = w.hub.live();
      assert.equal(textOf(await w.hub.call(c, toolCall('echo', { text: SECRET }), { caller: 'Sam' })), SECRET);
      await w.hub.call(c, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: { cursor: SECRET } });
      await w.hub.call(c, { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: SECRET } });
      await w.hub.call(c, toolCall('nope', { text: SECRET }, 3));
      if (mode.includes('--json')) await r.waitFor(/"event":"call".*"tool":"nope"/, 'out');
      else if (!mode.includes('--quiet')) await r.waitFor(/nope/);
      await r.stop();
      assert.ok(!r.out.includes(SECRET), `stdout ${mode.join(' ')}`);
      assert.ok(!r.err.includes(SECRET), `stderr ${mode.join(' ')}`);
      if (mode.includes('--quiet')) assert.doesNotMatch(r.err, /echo/);
      if (mode.includes('--json')) assert.match(r.out, /"tool":"echo"/);
    }
  } finally {
    await w.close();
  }
});

test('http: --url http://localhost is saved as 127.0.0.1; JSON and SSE answers through the hub', async () => {
  const w = await world();
  const mcp = await startHttpMcp();
  const relayHome = home();
  try {
    const url = mcp.url.replace('127.0.0.1', 'localhost');
    const r = run(['--base', w.hq.base, '--insecure-dev', '--url', url], { relayHome });
    const { entry } = await approveFromTerminal(w, r);
    await r.waitFor(/^Connected\./m);
    assert.equal(entry.body.target_kind, 'http');
    assert.equal(entry.body.target_label, mcp.url);
    const name = `http-${mcp.port}`;
    assert.deepEqual(savedConfig(relayHome, name).target, { kind: 'http', url: mcp.url });
    const [c] = w.hub.live();
    assert.equal(textOf(await w.hub.call(c, toolCall('echo', { text: 'a' }))), 'echo:a');
    assert.equal(textOf(await w.hub.call(c, toolCall('sse_echo', { text: 'b' }, 2))), 'sse:b');
    // the server's request inside the SSE stream was refused, not passed up
    assert.ok(mcp.clientReplies.some((m) => m.id === 'elicit-1' && m.error?.code === -32601));
    // only the relay's own headers reached the local server
    for (const req of mcp.requests) {
      for (const header of Object.keys(req.headers)) {
        assert.ok(['host', 'content-type', 'accept', 'content-length', 'user-agent', 'mcp-session-id', 'mcp-protocol-version', 'connection'].includes(header), header);
      }
    }
    await r.stop();
  } finally {
    await mcp.close();
    await w.close();
  }
});

test('attack: a --url off this computer is refused before anything is sent', async () => {
  const w = await world();
  const relayHome = home();
  try {
    for (const url of ['http://10.0.0.1:8080/mcp', 'http://example.com/mcp', 'http://127.0.0.1.nip.io:80/mcp', 'http://user:pw@127.0.0.1:1/mcp', 'file:///etc/passwd']) {
      const r = run(['--base', w.hq.base, '--insecure-dev', '--url', url], { relayHome });
      assert.equal(await r.exit, 1, url);
      assert.match(r.err, /--url/, url);
    }
    assert.equal(w.hq.log.length, 0);
  } finally {
    await w.close();
  }
});

test('a server that never starts: exit 2 with the reason, and no code is asked for', async () => {
  const w = await world();
  const relayHome = home();
  try {
    const exits = run(['--base', w.hq.base, '--insecure-dev', '--name', 'broken', '--', process.execPath, '-e', 'console.error("boom: bad config"); process.exit(3)'], { relayHome });
    assert.equal(await exits.exit, 2);
    assert.match(exits.err, /Can't start the MCP server: it exited \(exit code 3\) before answering\./);
    assert.match(exits.err, /boom: bad config/);
    assert.match(exits.err, /Nothing was connected\./);
    const missing = run(['--base', w.hq.base, '--insecure-dev', '--name', 'missing', '--', 'olaunch-relay-no-such-command-xyz'], { relayHome });
    assert.equal(await missing.exit, 2);
    assert.match(missing.err, /"olaunch-relay-no-such-command-xyz" was not\s+found/);
    const http_ = run(['--base', w.hq.base, '--insecure-dev', '--url', 'http://127.0.0.1:9/mcp'], { relayHome });
    assert.equal(await http_.exit, 2);
    assert.match(http_.err, /Can't reach the MCP server at http:\/\/127\.0\.0\.1:9\/mcp/);
    assert.equal(w.hq.log.length, 0, 'HQ never heard of them');
  } finally {
    await w.close();
  }
});

test('removed while running: exit 3; the next start gets a new key and a new code', async () => {
  const w = await world();
  const relayHome = home();
  const args = ['--base', w.hq.base, '--insecure-dev', '--name', 'gone', '--', process.execPath, STDIO];
  try {
    const r = run(args, { relayHome });
    const first = await approveFromTerminal(w, r);
    await r.waitFor(/^Connected\./m);
    const [c] = w.hub.live();
    c.conn.sendText(JSON.stringify({ type: 'bye', reason: 'revoked' }));
    assert.equal(await r.exit, 3);
    assert.match(r.err, /This server was disconnected in OLaunch, so the relay stopped\./);
    assert.ok(savedConfig(relayHome, 'gone').revoked_at);

    const again = run(args, { relayHome });
    await again.waitFor(/This server was disconnected in OLaunch on /);
    const second = await approveFromTerminal(w, again);
    assert.notEqual(second.entry.body.jwk.x, first.entry.body.jwk.x, 'a new key');
    await again.waitFor(/^Connected\./m);
    await again.stop();
  } finally {
    await w.close();
  }
});

test('a hub dropping the relay without a revoke (switch off, then on): it comes back with no new code', async () => {
  const w = await world();
  const relayHome = home();
  const args = ['--base', w.hq.base, '--insecure-dev', '--name', 'switch', '--', process.execPath, STDIO];
  try {
    const r = run(args, { relayHome });
    const { relayUid } = await approveFromTerminal(w, r);
    await r.waitFor(/^Connected\./m);
    const codes = w.hq.requests.size;
    const entry = w.hub.unlist(relayUid);
    await w.hub.next('close', (c) => c.closedWith === 4004 && c.relayUid === null);
    w.hub.relays.set(relayUid, entry);
    await r.waitFor(/Reconnected\. Serving\./);
    assert.equal(r.code, null, 'still running');
    assert.equal(w.hq.requests.size, codes, 'no new code');
    assert.equal(savedConfig(relayHome, 'switch').revoked_at, null);
    await r.stop();
  } finally {
    await w.close();
  }
});

test('revoked while off: the next start is closed 4003, says so, and asks for a new code', async () => {
  const w = await world();
  const relayHome = home();
  const args = ['--base', w.hq.base, '--insecure-dev', '--name', 'offline', '--', process.execPath, STDIO];
  try {
    const r = run(args, { relayHome });
    const first = await approveFromTerminal(w, r);
    await r.waitFor(/^Connected\./m);
    await r.stop();
    w.hub.revoke(first.relayUid);

    const again = run(args, { relayHome });
    await again.waitFor(/This server was disconnected in OLaunch\.\n/);
    assert.equal(w.hub.connections.at(-1).closedWith, 4003);
    const second = await approveFromTerminal(w, again);
    assert.notEqual(second.entry.body.jwk.x, first.entry.body.jwk.x, 'a new key');
    await again.waitFor(/^Connected\./m);
    await again.stop();
  } finally {
    await w.close();
  }
});

test('revoked before its first connection: a new code, not a crash', async () => {
  const w = await world();
  const relayHome = home();
  const args = ['--base', w.hq.base, '--insecure-dev', '--name', 'early', '--', process.execPath, STDIO];
  try {
    const r = run(args, { relayHome });
    const [, code] = await r.waitFor(/^ {2}([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})$/m);
    const relayUid = `rl_${crypto.randomBytes(16).toString('base64url').slice(0, 22)}`;
    const entry = w.hq.approveByCode(code, {
      state: 'approved', relay_uid: relayUid, region: 'au', hub_url: w.hub.url, name: 'files', destination: 'gateway',
      team: 'Acme',
    });
    w.hub.relays.set(relayUid, { jwk: entry.body.jwk });
    w.hub.revoke(relayUid);
    // the second code, after the removed message (the first is still above it)
    const second = await approveFromTerminal(w, {
      waitFor: () => r.waitFor(/This server was disconnected in OLaunch\.\n[\s\S]*?^ {2}([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})$/m),
    });
    assert.notEqual(second.code, code);
    assert.notEqual(second.entry.body.jwk.x, entry.body.jwk.x, 'a new key');
    await r.waitFor(/^Connected\./m);
    assert.equal(r.code, null);
    await r.stop();
  } finally {
    await w.close();
  }
});

test('denied, and an unknown ending, are "not connected" with exit 1', async () => {
  const w = await world();
  const relayHome = home();
  try {
    const r = run(['--base', w.hq.base, '--insecure-dev', '--name', 'denied', '--', process.execPath, STDIO], { relayHome });
    const [, code] = await r.waitFor(/^ {2}([0-9A-Z]{4}-[0-9A-Z]{4})$/m);
    w.hq.deny(code);
    assert.equal(await r.exit, 1);
    assert.match(r.err, /Not connected\. The request was denied in OLaunch\./);

    const odd = run(['--base', w.hq.base, '--insecure-dev', '--name', 'odd', '--', process.execPath, STDIO], { relayHome });
    const [, code2] = await odd.waitFor(/^ {2}([0-9A-Z]{4}-[0-9A-Z]{4})$/m);
    w.hq.deny(code2).state = 'closed';
    assert.equal(await odd.exit, 1);
    assert.match(odd.err, /Not connected\. OLaunch closed the request\./);
  } finally {
    await w.close();
  }
});

test('attack: a hub challenge for another region gets no hello', async () => {
  const w = await world({ region: 'eu' });
  const relayHome = home();
  try {
    const r = run(['--base', w.hq.base, '--insecure-dev', '--json', '--name', 'region', '--', process.execPath, STDIO], { relayHome });
    await approveFromTerminal(w, { waitFor: async () => {
      const [m] = await r.waitFor(/^.*"event":"code".*$/m, 'out');
      return [null, JSON.parse(m).code];
    } });
    await r.waitFor(/"event":"disconnected".*region/, 'out');
    assert.equal(w.hub.helloLog.length, 0);
    await r.stop();
  } finally {
    await w.close();
  }
});

test('attack: an unknown frame type closes the connection, and the relay connects again', async () => {
  const w = await world();
  const relayHome = home();
  try {
    const r = run(['--base', w.hq.base, '--insecure-dev', '--name', 'frames', '--', process.execPath, STDIO], { relayHome });
    await approveFromTerminal(w, r);
    await r.waitFor(/^Connected\./m);
    const [c] = w.hub.live();
    const closed = new Promise((resolve) => c.once('close', resolve));
    c.conn.sendText(JSON.stringify({ type: 'exec', command: 'touch /tmp/pwned' }));
    assert.equal(await closed, 4009);
    await w.hub.next('ready');
    await r.stop();
  } finally {
    await w.close();
  }
});

test('attack: OLaunch answering with a redirect is never followed', async () => {
  let followed = 0;
  const target = http.createServer((req, res) => { followed += 1; res.end('{}'); });
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  const redirecting = http.createServer((req, res) => {
    req.resume();
    res.writeHead(307, { Location: `http://127.0.0.1:${target.address().port}${req.url}` }).end();
  });
  await new Promise((resolve) => redirecting.listen(0, '127.0.0.1', resolve));
  try {
    const r = run(['--base', `http://127.0.0.1:${redirecting.address().port}`, '--insecure-dev', '--name', 'redir', '--', process.execPath, STDIO], { relayHome: home() });
    assert.equal(await r.exit, 1);
    assert.match(r.err, /redirect, which the relay refuses to follow/);
    assert.equal(followed, 0);
  } finally {
    redirecting.close();
    target.close();
  }
});

test('http:// to OLaunch needs --insecure-dev, and only for a loopback or dev host', async () => {
  for (const [args, re] of [
    [['--base', 'http://127.0.0.1:9'], /https:\/\//],
    [['--base', 'http://www.olaunch.com', '--insecure-dev'], /https:\/\//],
  ]) {
    const r = run([...args, '--name', 'base', '--', process.execPath, STDIO], { relayHome: home() });
    assert.equal(await r.exit, 1);
    assert.match(r.err, re);
  }
});
