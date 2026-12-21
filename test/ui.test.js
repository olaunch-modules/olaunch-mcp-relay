// What a person sees: ASCII only, no line over 72 columns, values from OLaunch cleaned before
// they're printed, call lines on by default and off with --quiet, and never a call's data.

import test from 'node:test';
import assert from 'node:assert/strict';
import { Ui } from '../src/ui.js';
import { M, ascii, wrap, exact } from '../src/messages.js';

const LONG = `${'W'.repeat(90)}\u001b[31m‮\u0000 end`;
const NASTY = 'Acme\u001b]0;pwned\u0007 ‮evil\r\nnext';

function textUi(options = {}) {
  const out = [];
  const ui = new Ui({ mode: 'text', out: { write: (s) => out.push(['out', s]) }, err: { write: (s) => out.push(['err', s]) }, now: () => new Date(2026, 11, 21, 9, 5), ...options });
  return { ui, text: () => out.filter(([w]) => w === 'err').map(([, s]) => s).join(''), stdout: () => out.filter(([w]) => w === 'out').map(([, s]) => s).join('') };
}

const httpTarget = { kind: 'http', url: `http://127.0.0.1:65535/${'p'.repeat(80)}` };
const stdioTarget = { kind: 'stdio', command: [LONG, 'x'] };
const whys = [
  { kind: 'refused' }, { kind: 'no_answer' }, { kind: 'bad_answer' }, { kind: 'redirect' }, { kind: 'http', status: 503 },
  { kind: 'exited', exitCode: 255 }, { kind: 'exited', exitCode: null }, { kind: 'not_found' }, { kind: 'bad_arg' },
  { kind: 'not_loopback' }, { kind: 'mystery' }, null,
];

// Every state the terminal can show, with the longest and nastiest values it can be given.
function everyState(ui) {
  ui.start('10.20.30', 'ABCD EF01 2345', 'k'.repeat(43));
  ui.firstFacts({ server: LONG, computer: LONG, fingerprint: 'ABCD EF01 2345' });
  ui.laterFacts({ name: LONG, computer: LONG, fingerprint: 'ABCD EF01 2345', destination: 'gateway', team: LONG, tools: 999 });
  ui.laterFacts({ name: 'x', computer: 'y', fingerprint: 'ABCD EF01 2345', destination: 'account', team: null, tools: null });
  ui.removedBefore('21 Dec');
  ui.removedBefore(null);
  ui.code({ url: `https://www.olaunch.com/${'m'.repeat(60)}`, code: 'ABCD-EFGH', fingerprint: 'ABCD EF01 2345', minutes: 10, machine: LONG, expiresIn: 600 });
  ui.approveUrlHadCode();
  ui.teamFullWaiting(LONG, 999);
  ui.teamFullWaiting(null, null);
  ui.approved({ relayUid: 'rl_x', region: 'au', approvedBy: LONG, name: LONG, destination: 'gateway', team: LONG, roles: [LONG, LONG], tools: 12 });
  // the question ends its line with the answer typed; each ending after it starts a new line
  ui.confirm({ approverLogin: LONG, destination: 'gateway', team: LONG });
  ui.declined(true);
  ui.confirm({ approverLogin: `${'\u6f22'.repeat(100)}@${'x'.repeat(27)}`, destination: 'gateway', team: `${LONG} ${LONG}` });
  ui.declined(true);
  ui.unshowableApprover();
  ui.declined(true);
  ui.confirm({ approverLogin: 'sam@acme.com', destination: 'account', team: null });
  ui.declined(false, { destination: 'gateway', team: LONG });
  ui.wrongApprover(LONG);
  ui.declined(false, {});
  ui.connected(true);
  ui.connected(false);
  for (const outcome of ['ok', 'rpc_error', 'tool_error', 'deadline', 'local_down', 'too_large', 'busy', 'bad_answer', 'cancelled']) {
    ui.call({ id: 'a', method: 'tools/call', tool: LONG, caller: LONG, outcome, ms: 123456, bytesIn: 1, bytesOut: 2 });
  }
  ui.lost(true);
  ui.lost(false);
  ui.connectedAgain();
  ui.notKnownYet();
  ui.replaced();
  for (const target of [httpTarget, stdioTarget]) {
    for (const why of whys) {
      ui.neverStarted(target, why, [LONG, LONG]);
      ui.local = { down: false, restarts: 0, steady: false };
      ui.localDown(target, why, [LONG, LONG], 300000);
      ui.localRestart(target, 30000, false);
      ui.localRestart(target, 30000, false);
      ui.localRestart(target, 300000, true);
      ui.localUp(target, 3);
    }
  }
  for (const reason of ['denied', 'expired', 'claimed', 'team_full', 'other', 'wrong_fingerprint']) ui.ended(reason, { team: LONG, limit: 999 });
  ui.unreachable(`${'h'.repeat(80)}.example`);
  ui.removedRunning();
  ui.stopped(LONG);
  for (const key of Object.keys(M.err)) {
    const value = M.err[key];
    // errors quote what's on this computer (a path, a name); realistic long values
    ui.error(typeof value === 'function' ? value('server-filesystem-0123456789', 'icacls "C:\\x" /inheritance:r') : value);
  }
}

test('every line of every state is ASCII and at most 72 columns', () => {
  const { ui, text } = textUi({ verbose: true });
  everyState(ui);
  const out = text();
  assert.ok(out.length > 3000, 'the states were printed');
  const bad = [];
  for (const line of out.split('\n')) {
    assert.match(line, /^[\x20-\x7e]*$/, `not ASCII: ${JSON.stringify(line)}`);
    // a line that is only one thing to copy (a page address) is never cut
    if (line.length > 72 && !/^ *\S+$/.test(line)) bad.push(`${line.length}: ${line}`);
  }
  assert.deepEqual([...new Set(bad)], []);
  for (const line of M.usage('mcp-relay')) assert.ok(line.length <= 72, line);
});

test('wrap: at spaces, under the HH:MM, and a lone address is never cut', () => {
  assert.deepEqual(wrap(`09:05  ${'word '.repeat(20).trim()}`), [
    `09:05  ${'word '.repeat(13).trim()}`,
    `       ${'word '.repeat(7).trim()}`,
  ]);
  assert.deepEqual(wrap(`  ${'x'.repeat(100)}`), [`  ${'x'.repeat(100)}`]);
  assert.deepEqual(wrap('short'), ['short']);
});

test('values from OLaunch lose control, escape and bidi characters before they are printed', () => {
  const { ui, text } = textUi();
  ui.approved({ approvedBy: NASTY, name: NASTY, destination: 'gateway', team: NASTY, roles: [NASTY] });
  ui.teamFullWaiting(NASTY, 3);
  ui.ended('team_full', { team: NASTY, limit: 3 });
  const out = text();
  assert.doesNotMatch(out, /[\u0000-\u0009\u000b-\u001f\u007f-￿]/u);
  assert.match(out, /Acme ]0;pwned evil next/);
  assert.equal(ascii('a‮b\u0000c'), 'a b c');
});

test('the code, the page and the fingerprint each stand alone on a line, and the page never holds the code', () => {
  const { ui, text } = textUi();
  ui.code({ url: 'https://www.olaunch.com/my/mcp-relay', code: 'ABCD-EFGH', fingerprint: '1A2B 3C4D 5E6F', minutes: 10, machine: 'pc', expiresIn: 600 });
  const lines = text().split('\n');
  assert.ok(lines.includes('  ABCD-EFGH'));
  assert.ok(lines.includes('  1A2B 3C4D 5E6F'));
  assert.ok(lines.includes('  https://www.olaunch.com/my/mcp-relay'));
  assert.equal(lines.filter((l) => l.includes('ABCD')).length, 1);
});

test('the question after approval names the approving account and where the server goes', () => {
  const { ui, text } = textUi();
  ui.confirm({ approverLogin: NASTY, destination: 'gateway', team: 'Acme' });
  const out = text();
  assert.doesNotMatch(out, /[\u0000-\u0009\u000b-\u001f\u007f-\uffff]/u);
  // nothing dropped: every character outside printable ASCII is shown escaped
  assert.match(out, /Account\s+Acme\\u\{1B\}\]0;pwned\\u\{7\}\\u\{20\}\\u\{202E\}evil\\u\{D\}\\u\{A\}next/);
  assert.match(out, /Goes to +MCP Gateway > MCP servers, Acme/);
  assert.ok(out.endsWith(M.confirmAsk), 'the answer is typed on the question line');

  const json = textUi({ mode: 'json' });
  json.ui.confirm({ approverLogin: 'sam@acme.com', destination: 'account', team: null });
  assert.deepEqual(JSON.parse(json.stdout()).approver_login, 'sam@acme.com');
  assert.equal(json.text(), '', 'JSON mode asks nothing on stderr');
});

// What the question shows of the account, read back: its lines joined, the escapes undone.
function confirmedLogin(out) {
  const lines = out.split('\n');
  const start = lines.findIndex((l) => /^ {2}Account( |$)/.test(l));
  const parts = [lines[start].replace(/^ {2}Account {0,2}/, '')];
  for (const line of lines.slice(start + 1)) {
    if (!/^ {11}\S/.test(line)) break;
    parts.push(line.slice(11));
  }
  // every line but the last ends in a bare backslash (a split inside a word), or is the empty first line;
  // the login's spaces are escaped, so it has no other break
  const shown = parts.map((p, i) => (i < parts.length - 1 && p !== '' ? p.replace(/\\$/, '') : p)).join('');
  assert.doesNotMatch(shown, /\n/);
  return shown.replace(/\\u\{([0-9A-F]+)\}/g, (_m, hex) => String.fromCodePoint(parseInt(hex, 16)));
}

test('the question shows the whole account, losslessly, in lines of 72 ASCII columns', () => {
  const cases = [
    { login: '\u7530\u4e2d@\u4f8b\u3048.jp', team: null },
    { login: `${'a'.repeat(60)}@${'b'.repeat(63)}.com`, team: null },
    { login: 'sam\u200b@acme.com', team: null },
    { login: 'sam @acme.com\\u{20}', team: null },
    { login: `${'\u00e9'.repeat(127)}`, team: `${'Holdings '.repeat(12)}${'X'.repeat(100)} \u5927\u962a` },
  ];
  assert.equal(cases[1].login.length, 128);
  for (const { login, team } of cases) {
    const { ui, text } = textUi();
    ui.confirm({ approverLogin: login, destination: team ? 'gateway' : 'account', team });
    const out = text();
    for (const line of out.split('\n')) {
      assert.match(line, /^[\x20-\x7e]*$/);
      assert.ok(line.length <= 72, `${line.length}: ${line}`);
    }
    assert.equal(confirmedLogin(out), login, 'the login reads back exactly');
    assert.ok(!out.includes('...'), 'nothing is cut');
    if (team) {
      const lines = out.split('\n');
      const from = lines.findIndex((l) => l.startsWith('  Goes to'));
      const block = [lines[from]];
      for (const l of lines.slice(from + 1)) {
        if (!/^ {11}\S/.test(l)) break;
        block.push(l);
      }
      const goes = block.join('\n')
        .replace(/\\\n {11}/g, '').replace(/\n {11}/g, ' ');
      assert.equal(goes, `  Goes to  MCP Gateway > MCP servers, ${exact(team)}`);
    }
  }
  // a look-alike: one hidden character makes another account, and it shows
  const twin = textUi();
  twin.ui.confirm({ approverLogin: 'sam\u200b@acme.com', destination: 'account' });
  assert.match(twin.text(), /^ {2}Account {2}sam\\u\{200B\}@acme\.com$/m);
});

test('an unknown ending is a plain "not connected"', () => {
  const { ui, text } = textUi();
  ui.ended('wrong_fingerprint');
  ui.ended('something new');
  assert.equal(text(), `${M.otherEnd.join('\n')}\n${M.otherEnd.join('\n')}\n`);
});

test('call lines: tools/call by default, every method with --verbose, none with --quiet; JSON has them all', () => {
  const calls = [
    { id: 'olr-1', method: 'tools/call', tool: 'read_file', caller: 'Sam Lee', outcome: 'ok', ms: 400, bytesIn: 10, bytesOut: 20 },
    { id: 'olr-2', method: 'tools/list', tool: null, caller: null, outcome: 'ok', ms: 5, bytesIn: 10, bytesOut: 20 },
  ];
  const plain = textUi();
  for (const c of calls) plain.ui.call(c);
  assert.deepEqual(plain.text().trimEnd().split('\n'), ['09:05  read_file        Sam Lee         ok        0.4 s']);

  const verbose = textUi({ verbose: true });
  for (const c of calls) verbose.ui.call(c);
  assert.equal(verbose.text().trimEnd().split('\n').length, 2);

  const quiet = textUi({ quiet: true });
  for (const c of calls) quiet.ui.call(c);
  assert.equal(quiet.text(), '');

  const json = textUi({ mode: 'json', quiet: true });
  for (const c of calls) json.ui.call(c);
  const events = json.stdout().trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(events.map((e) => e.id), ['olr-1', 'olr-2']);
  assert.equal(json.text(), '', 'JSON mode writes nothing to stderr');
});

test('JSON mode: one object a line on stdout, with ts and event', () => {
  const { ui, stdout, text } = textUi({ mode: 'json' });
  everyState(ui);
  assert.equal(text(), '');
  for (const line of stdout().trim().split('\n')) {
    const event = JSON.parse(line);
    assert.equal(typeof event.ts, 'string');
    assert.equal(typeof event.event, 'string');
  }
});
