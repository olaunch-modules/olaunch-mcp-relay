// The question after approval (G27 10.2): someone who saw the code could approve it as their own
// account and then call this computer's server. So before anything is saved or connected, the
// person here is shown the approving account and answers y, or the command names that account up
// front with --approver; anything else declines, and OLaunch revokes the relay.
//
// main() runs in this process, so a test can give it a stdin that is a terminal.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { main, EXIT } from '../src/cli.js';
import { startFakeHq, APPROVER } from './helpers/fake-hq.js';
import { startFakeHub } from './helpers/fake-hub.js';

const STDIO = fileURLToPath(new URL('./fixtures/stdio-server.js', import.meta.url));
const CODE_RE = /^ {2}([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})$/m;

const homes = [];
test.after(() => {
  for (const dir of homes) fs.rmSync(dir, { recursive: true, force: true });
});

function terminal(isTTY) {
  const stdin = new PassThrough();
  stdin.isTTY = isTTY;
  return stdin;
}

// Starts the command. err collects the text output; waitFor resolves when a pattern shows up.
function start(args, { tty = true, hqOptions = {} } = {}) {
  const relayHome = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-relay-confirm-'));
  homes.push(relayHome);
  const r = { relayHome, err: '', stdin: terminal(tty), signals: new EventEmitter(), hqOptions };
  const watchers = new Set();
  const check = () => {
    for (const w of watchers) {
      const m = w.re.exec(r.err);
      if (m) {
        watchers.delete(w);
        clearTimeout(w.timer);
        w.resolve(m);
      }
    }
  };
  r.waitFor = (re, ms = 15000) => new Promise((resolve, reject) => {
    const w = { re, resolve };
    w.timer = setTimeout(() => {
      watchers.delete(w);
      reject(new Error(`no ${re} within ${ms} ms\n--- stderr\n${r.err}`));
    }, ms);
    watchers.add(w);
    check();
  });
  r.run = (fullArgs) => {
    r.exit = main(fullArgs, {
      env: {
        PATH: process.env.PATH, HOME: process.env.HOME, SystemRoot: process.env.SystemRoot, OLAUNCH_MCP_RELAY_HOME: relayHome,
        OLAUNCH_MCP_RELAY_TEST_TIMING: '1',
      },
      stdin: r.stdin,
      stdout: { write: () => true },
      stderr: { write: (s) => { r.err += s; check(); return true; } },
      signals: r.signals,
    });
    return r;
  };
  r.args = args;
  return r;
}

async function world(hqOptions = {}) {
  const hq = await startFakeHq(hqOptions);
  const hub = await startFakeHub({ region: 'au' });
  return { hq, hub, close: async () => { await hub.close(); await hq.close(); } };
}

const argsFor = (w, name) => ['--base', w.hq.base, '--insecure-dev', '--name', name, '--', process.execPath, STDIO];

// Approves the code on the terminal as `login`, the way the approve page does.
async function approve(w, r, { login = APPROVER, unchecked = false } = {}) {
  const [, code] = await r.waitFor(CODE_RE);
  const relayUid = `rl_${crypto.randomBytes(16).toString('base64url').slice(0, 22)}`;
  const entry = w.hq.approveByCode(code, {
    state: 'approved', relay_uid: relayUid, region: 'au', hub_url: w.hub.url, name: 'files', destination: 'gateway',
    team: 'Acme', roles: ['support'], approved_by: 'Sam Lee', approver_login: login,
  }, { unchecked });
  if (entry) w.hub.relays.set(relayUid, { jwk: entry.body.jwk });
  return { code, relayUid, entry };
}

const exists = (r, name, file) => fs.existsSync(path.join(r.relayHome, name, file));

test('a terminal: y connects, and nothing is saved before the answer', async () => {
  const w = await world();
  try {
    const r = start().run(argsFor(w, 'yes'));
    const { entry } = await approve(w, r);
    assert.equal(entry.body.approver_login, undefined, 'no --approver, so the request names no account');
    await r.waitFor(/Type y and press Enter to connect: $/);
    assert.match(r.err, /Account +sam@acme\.com/);
    assert.match(r.err, /Goes to +MCP Gateway > MCP servers, Acme/);
    assert.ok(!exists(r, 'yes', 'relay.json') && !exists(r, 'yes', 'key.pem'), 'nothing saved while it asks');
    assert.equal(w.hub.live().length, 0, 'nothing connected while it asks');
    r.stdin.write('y\n');
    await r.waitFor(/^Connected\./m);
    assert.ok(exists(r, 'yes', 'relay.json') && exists(r, 'yes', 'key.pem'));
    assert.ok(!exists(r, 'yes', 'pending-key.pem'));
    assert.equal(w.hub.live().length, 1);
    assert.deepEqual(w.hq.declines, []);
    r.signals.emit('SIGINT');
    assert.equal(await r.exit, EXIT.STOPPED);
  } finally {
    await w.close();
  }
});

for (const [how, answer] of [['n', (r) => r.stdin.write('n\n')], ['Enter alone', (r) => r.stdin.write('\n')],
  ['Ctrl+C', (r) => r.signals.emit('SIGINT')], ['the end of input', (r) => r.stdin.end()]]) {
  test(`a terminal: ${how} declines, OLaunch is told, and nothing connects or stays behind`, async () => {
    const w = await world();
    try {
      const r = start().run(argsFor(w, 'no'));
      const { entry } = await approve(w, r);
      await r.waitFor(/Type y and press Enter to connect: $/);
      answer(r);
      assert.equal(await r.exit, EXIT.NOT_CONNECTED);
      assert.deepEqual(w.hq.declines, [entry.id], 'a signed decline reached OLaunch');
      assert.equal(entry.state, 'declined');
      assert.match(r.err, /Not connected\. OLaunch disconnected this server\./);
      assert.equal(w.hub.live().length, 0);
      assert.equal(w.hub.connections.length, 0, 'the hub was never dialled');
      assert.deepEqual(fs.readdirSync(path.join(r.relayHome, 'no')).filter((f) => f !== 'lock'), [], 'no key, no config');
    } finally {
      await w.close();
    }
  });
}

test('a decline OLaunch could not be told about says where to remove the server', async () => {
  const w = await world({ declineStatus: 503 });
  try {
    const r = start().run(argsFor(w, 'untold'));
    await approve(w, r);
    await r.waitFor(/Type y and press Enter to connect: $/);
    r.stdin.write('no\n');
    assert.equal(await r.exit, EXIT.NOT_CONNECTED);
    assert.match(r.err, /Not connected\. Couldn't reach OLaunch to cancel the approval\./);
    assert.match(r.err, /Disconnect the server in OLaunch under MCP Gateway > MCP servers, Acme\./);
    assert.ok(!exists(r, 'untold', 'pending-key.pem') && !exists(r, 'untold', 'key.pem'));
  } finally {
    await w.close();
  }
});

test('no terminal and no --approver: refused before a code is asked for', async () => {
  const w = await world();
  try {
    const r = start(null, { tty: false }).run(argsFor(w, 'service'));
    assert.equal(await r.exit, EXIT.NOT_CONNECTED);
    assert.match(r.err, /When running without a terminal, pass the OLaunch/);
    assert.match(r.err, /^--approver <login>$/m);
    assert.equal(w.hq.requests.size, 0, 'nothing sent to OLaunch');
  } finally {
    await w.close();
  }
});

test('no terminal with --approver: the request names the account, and it connects with no question', async () => {
  const w = await world();
  try {
    const r = start(null, { tty: false }).run(['--approver', 'SAM@acme.com', ...argsFor(w, 'service')]);
    // another account's approval is refused at OLaunch (the fake HQ refuses it as HQ does)
    const [, code] = await r.waitFor(CODE_RE);
    assert.equal(w.hq.approveByCode(code, {
      state: 'approved', relay_uid: `rl_${'A'.repeat(22)}`, region: 'au', hub_url: w.hub.url, approver_login: 'mallory@evil.test',
    }), false);
    const entry = [...w.hq.requests.values()][0];
    assert.equal(entry.body.approver_login, 'SAM@acme.com');
    const relayUid = `rl_${crypto.randomBytes(16).toString('base64url').slice(0, 22)}`;
    assert.ok(w.hq.approveByCode(code, {
      state: 'approved', relay_uid: relayUid, region: 'au', hub_url: w.hub.url, destination: 'account', approver_login: APPROVER,
    }));
    w.hub.relays.set(relayUid, { jwk: entry.body.jwk });
    await r.waitFor(/^Connected\./m);
    assert.doesNotMatch(r.err, /Type y/);
    r.signals.emit('SIGINT');
    assert.equal(await r.exit, EXIT.STOPPED);
  } finally {
    await w.close();
  }
});

test('--approver, and OLaunch answers that another account approved: declined, nothing connects', async () => {
  const w = await world();
  try {
    const r = start(null, { tty: true }).run(['--approver', APPROVER, ...argsFor(w, 'mismatch')]);
    const { entry } = await approve(w, r, { login: 'mallory@evil.test', unchecked: true });
    assert.equal(await r.exit, EXIT.NOT_CONNECTED);
    assert.match(r.err, /Approved in OLaunch by mallory@evil\.test, which doesn't match\s+--approver\./);
    assert.deepEqual(w.hq.declines, [entry.id]);
    assert.equal(w.hub.live().length, 0);
    assert.ok(!exists(r, 'mismatch', 'relay.json'));
  } finally {
    await w.close();
  }
});

test('--approver is checked before anything starts', async () => {
  const r = start(null, { tty: false }).run(['--approver', ' padded', '--', process.execPath, STDIO]);
  assert.equal(await r.exit, EXIT.NOT_CONNECTED);
  assert.match(r.err, /Pass an OLaunch login or email with --approver/);
});

test('a login that can\'t be shown unambiguously is declined without asking', async () => {
  const w = await world();
  try {
    const r = start().run(argsFor(w, 'hidden'));
    const { entry } = await approve(w, r, { login: 'sam\u0085@acme.com' });
    assert.equal(await r.exit, EXIT.NOT_CONNECTED);
    assert.doesNotMatch(r.err, /Type y/);
    assert.match(r.err, /OLaunch returned an approving account name with unreadable characters,/);
    assert.deepEqual(w.hq.declines, [entry.id]);
    assert.equal(w.hub.connections.length, 0);
    assert.ok(!exists(r, 'hidden', 'relay.json') && !exists(r, 'hidden', 'pending-key.pem'));
  } finally {
    await w.close();
  }
});

test('a hidden character in the login is shown, not dropped, and y still connects', async () => {
  const w = await world();
  try {
    const r = start().run(argsFor(w, 'twin'));
    await approve(w, r, { login: 'sam​@acme.com' });
    await r.waitFor(/Type y and press Enter to connect: $/);
    assert.match(r.err, /^ {2}Account {2}sam\\u\{200B\}@acme\.com$/m);
    r.stdin.write('y\n');
    await r.waitFor(/^Connected\./m);
    r.signals.emit('SIGINT');
    assert.equal(await r.exit, EXIT.STOPPED);
  } finally {
    await w.close();
  }
});

test('an HQ that wants a newer command answers 426, and the command says to update', async () => {
  const w = await world({ confirms: 2 });
  try {
    const r = start().run(argsFor(w, 'old'));
    assert.equal(await r.exit, EXIT.NOT_CONNECTED);
    assert.match(r.err, /This version of the relay is out of date\. Run the command again with the\s+version shown in OLaunch\./);
    assert.equal(w.hq.requests.size, 0);
    assert.ok(w.hq.log.some((l) => l.url === '/mcp-relay/v1/requests' && JSON.parse(l.body).confirms === 1));
  } finally {
    await w.close();
  }
});
