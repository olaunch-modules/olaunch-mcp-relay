// The relay's folder: private to the user on every platform, refused otherwise.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store, StoreError, relayPaths, relayRoot } from '../src/store.js';
import { parseAclReport, aclProblems, lockdownArgs, lockdownCommand, SYSTEM_SID, ADMINS_SID, windowsPowerShellEnv } from '../src/winacl.js';

const posix = process.platform !== 'win32';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'relay-store-'));
const USER = 'S-1-5-21-1111111111-2222222222-3333333333-1001';

test('the folder is under ~/.olaunch on POSIX and %APPDATA% on Windows', () => {
  assert.equal(relayRoot({}, 'linux'), path.join(os.homedir(), '.olaunch', 'mcp-relay'));
  assert.equal(relayRoot({ APPDATA: 'C:\\Users\\a\\AppData\\Roaming' }, 'win32'), path.join('C:\\Users\\a\\AppData\\Roaming', 'OLaunch', 'mcp-relay'));
  assert.equal(relayPaths('x', { OLAUNCH_MCP_RELAY_HOME: '/h' }, 'linux').key, path.join(path.resolve('/h'), 'x', 'key.pem'));
});

test('POSIX: dir 0700, files 0600, written atomically', { skip: !posix }, () => {
  const root = tmp();
  try {
    const old = process.umask(0o022);
    const store = new Store(relayPaths('r1', { OLAUNCH_MCP_RELAY_HOME: root }, 'linux'), { platform: 'linux' });
    store.prepare();
    store.writePrivate(store.paths.key, 'secret');
    store.saveConfig({ relay_uid: 'rl_x', target: { kind: 'stdio', command: ['a'] } });
    process.umask(old);
    assert.equal(fs.statSync(store.paths.dir).mode & 0o777, 0o700);
    assert.equal(fs.statSync(store.paths.key).mode & 0o777, 0o600);
    assert.equal(fs.statSync(store.paths.config).mode & 0o777, 0o600);
    assert.deepEqual(fs.readdirSync(store.paths.dir).sort(), ['key.pem', 'relay.json']);
    assert.equal(store.loadConfig().relay_uid, 'rl_x');
    store.prepare();
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('POSIX: a folder or file others can read is refused, with the fix', { skip: !posix }, () => {
  const root = tmp();
  try {
    const store = new Store(relayPaths('r2', { OLAUNCH_MCP_RELAY_HOME: root }, 'linux'), { platform: 'linux' });
    store.prepare();
    store.writePrivate(store.paths.key, 'secret');
    fs.chmodSync(store.paths.key, 0o644);
    assert.throws(() => store.prepare(), (e) => e instanceof StoreError && /chmod 600/.test(e.message));
    fs.chmodSync(store.paths.key, 0o600);
    fs.chmodSync(store.paths.dir, 0o755);
    assert.throws(() => store.prepare(), (e) => e instanceof StoreError && /chmod 700/.test(e.message));
    fs.chmodSync(store.paths.dir, 0o700);
    fs.chmodSync(store.paths.key, 0o620);
    assert.throws(() => store.prepare(), StoreError, 'group write is refused too');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('POSIX: a symlinked key is refused', { skip: !posix }, () => {
  const root = tmp();
  try {
    const store = new Store(relayPaths('r3', { OLAUNCH_MCP_RELAY_HOME: root }, 'linux'), { platform: 'linux' });
    store.prepare();
    const elsewhere = path.join(root, 'elsewhere.pem');
    fs.writeFileSync(elsewhere, 'x', { mode: 0o600 });
    fs.symlinkSync(elsewhere, store.paths.key);
    assert.throws(() => store.prepare(), /symbolic link/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('a damaged config is refused', () => {
  const root = tmp();
  try {
    const store = new Store(relayPaths('r4', { OLAUNCH_MCP_RELAY_HOME: root }));
    fs.mkdirSync(store.paths.dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(store.paths.config, '{not json', { mode: 0o600 });
    assert.throws(() => store.loadConfig(), /damaged/);
    fs.writeFileSync(store.paths.config, '{"format":1}', { mode: 0o600 });
    assert.throws(() => store.loadConfig(), /damaged/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('one relay per name: the lock refuses a second, and takes over a stale one', () => {
  const root = tmp();
  try {
    const store = new Store(relayPaths('r5', { OLAUNCH_MCP_RELAY_HOME: root }));
    fs.mkdirSync(store.paths.dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(store.paths.lock, String(process.ppid));
    assert.throws(() => store.lock('r5'), /already running/);
    fs.writeFileSync(store.paths.lock, '999999999');
    const release = store.lock('r5');
    assert.equal(fs.readFileSync(store.paths.lock, 'utf8'), String(process.pid));
    release();
    assert.ok(!fs.existsSync(store.paths.lock));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

const report = (aces, owner = USER) => [
  `USER ${USER}`,
  'PATH C:\\x',
  `OWNER ${owner}`,
  ...aces.map(([sid, type, rights, prop = 0]) => `ACE ${sid}|${type}|${rights}|${prop}`),
].join('\r\n');

test('Windows ACL: the profile default (user, SYSTEM, Administrators) passes', () => {
  const r = parseAclReport(report([[USER, 'Allow', 2032127], [SYSTEM_SID, 'Allow', 2032127], [ADMINS_SID, 'Allow', 2032127]]));
  assert.equal(r.userSid, USER);
  assert.deepEqual(aclProblems(r.paths['C:\\x'], r.userSid), []);
});

test('Windows ACL: Users, Everyone or Authenticated Users with read or write are refused', () => {
  for (const sid of ['S-1-5-32-545', 'S-1-1-0', 'S-1-5-11', 'S-1-5-21-1-2-3-1002']) {
    for (const rights of [1179817 /* ReadAndExecute */, 1 /* ReadData */, 2 /* WriteData */, 0x40000 /* WRITE_DAC */, -2147483648 /* GENERIC_READ */, 268435456 /* GENERIC_ALL */]) {
      const r = parseAclReport(report([[USER, 'Allow', 2032127], [sid, 'Allow', rights]]));
      assert.deepEqual(aclProblems(r.paths['C:\\x'], r.userSid), [sid], `${sid} ${rights}`);
    }
  }
});

test('Windows ACL: deny entries, inherit-only entries and harmless rights pass; a foreign owner fails', () => {
  const r = parseAclReport(report([
    [USER, 'Allow', 2032127],
    ['S-1-1-0', 'Deny', 2032127],
    ['S-1-3-0', 'Allow', 2032127, 2],
    ['S-1-5-32-545', 'Allow', 0x100000 | 0x20000 | 0x80],
  ]));
  assert.deepEqual(aclProblems(r.paths['C:\\x'], r.userSid), []);
  const foreign = parseAclReport(report([[USER, 'Allow', 2032127]], 'S-1-5-21-9-9-9-500'));
  assert.equal(aclProblems(foreign.paths['C:\\x'], foreign.userSid).length, 1);
  assert.deepEqual(aclProblems(undefined, USER), ['unknown']);
});

test('Windows ACL fix uses SIDs, so it works on any language of Windows', () => {
  assert.deepEqual(lockdownArgs('C:\\d', USER), ['C:\\d', '/inheritance:r', '/grant:r', `*${USER}:(OI)(CI)F`, '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F']);
  assert.match(lockdownCommand('C:\\d', USER), /^icacls "C:\\d" \/inheritance:r/);
});

test('Windows: a new folder is made private and an open one refused (fake ACL reader)', () => {
  const root = tmp();
  try {
    let open = true;
    let lockdowns = 0;
    const acl = {
      readAcls: (paths) => parseAclReport([`USER ${USER}`, ...paths.flatMap((p) => [`PATH ${p}`, `OWNER ${USER}`, `ACE ${USER}|Allow|2032127|0`,
        ...(open ? ['ACE S-1-5-32-545|Allow|1179817|0'] : [])])].join('\n')),
      aclProblems,
      lockdown: () => { lockdowns += 1; open = false; return true; },
      lockdownCommand,
    };
    const store = new Store(relayPaths('w1', { OLAUNCH_MCP_RELAY_HOME: root }), { platform: 'win32', acl });
    store.prepare();
    assert.equal(lockdowns, 1);
    open = true;
    assert.throws(() => store.prepare(), (e) => /icacls/.test(e.message));
    assert.equal(lockdowns, 1, 'an existing folder is never changed behind the person\'s back');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Windows: the real ACL of a new relay folder is private', { skip: process.platform !== 'win32' }, () => {
  const root = tmp();
  try {
    const store = new Store(relayPaths('w2', { OLAUNCH_MCP_RELAY_HOME: root }), { platform: 'win32' });
    store.prepare();
    store.writePrivate(store.paths.key, 'secret');
    store.prepare();
    const { readAcls } = store.acl;
    const r = readAcls([store.paths.dir, store.paths.key]);
    assert.deepEqual(aclProblems(r.paths[store.paths.key], r.userSid), []);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Windows ACL check: a PowerShell 7 module path is not passed to Windows PowerShell', () => {
  const env = windowsPowerShellEnv({ OLAUNCH_RELAY_ACL_PATHS: 'a|b' }, { PSModulePath: 'C:\\Program Files\\PowerShell\\7\\Modules', Path: 'C:\\Windows', psmodulepath: 'x' });
  assert.deepEqual(env, { Path: 'C:\\Windows', OLAUNCH_RELAY_ACL_PATHS: 'a|b' });
});
