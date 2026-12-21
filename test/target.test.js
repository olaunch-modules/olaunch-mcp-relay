// The local target and the addresses HQ hands back (am. 152 rider (h)).

import test from 'node:test';
import assert from 'node:assert/strict';
import { normaliseHttpUrl, makeTarget, sameTarget, defaultName, targetLabel, dialAddress, TargetError } from '../src/target.js';
import { checkBase, hubConnectUrl, approveAddress, isDevHost, checkAccountUrl, HqError } from '../src/hq.js';

test('localhost is saved as 127.0.0.1; every loopback spelling is judged by its address', () => {
  assert.equal(normaliseHttpUrl('http://localhost:8931/mcp'), 'http://127.0.0.1:8931/mcp');
  assert.equal(normaliseHttpUrl('http://LOCALHOST:8931/mcp'), 'http://127.0.0.1:8931/mcp');
  assert.equal(normaliseHttpUrl('http://127.1:8931/mcp'), 'http://127.0.0.1:8931/mcp');
  assert.equal(normaliseHttpUrl('http://0x7f000001:80/'), 'http://127.0.0.1/');
  assert.equal(normaliseHttpUrl('http://127.255.0.9:1/x'), 'http://127.255.0.9:1/x');
  assert.equal(normaliseHttpUrl('http://[::1]:9/mcp'), 'http://[::1]:9/mcp');
  assert.equal(normaliseHttpUrl('http://[0:0:0:0:0:0:0:1]:9/mcp'), 'http://[::1]:9/mcp');
  assert.equal(normaliseHttpUrl('http://127.0.0.1:9/mcp#frag'), 'http://127.0.0.1:9/mcp');
  assert.equal(makeTarget({ url: 'http://localhost:1/mcp' }).url, 'http://127.0.0.1:1/mcp');
});

test('a non-loopback --url is refused', () => {
  for (const url of ['http://10.0.0.1/mcp', 'http://0.0.0.0:80/', 'http://192.168.1.2/', 'http://example.com/',
    'http://localhost.example.com/', 'http://localtest.me/', 'http://localhost./', 'http://[::ffff:127.0.0.1]/',
    'http://[::2]/', 'http://128.0.0.1/', 'http://169.254.169.254/latest', 'http://user:pw@127.0.0.1/',
    'ftp://127.0.0.1/', 'file:///etc/passwd', 'ws://127.0.0.1/', 'not a url', 'http://127.0.0.1.nip.io/']) {
    assert.throws(() => normaliseHttpUrl(url), TargetError, url);
  }
});

test('the saved address is checked again at every connect', () => {
  assert.deepEqual(dialAddress('http://127.0.0.1:8931/mcp?x=1'), { secure: false, host: '127.0.0.1', port: 8931, path: '/mcp?x=1', hostHeader: '127.0.0.1:8931' });
  assert.equal(dialAddress('http://[::1]:5/').host, '::1');
  assert.throws(() => dialAddress('http://10.1.1.1/'), TargetError);
  assert.throws(() => dialAddress('http://localhost:1/'), TargetError, 'a hand-edited config with a host name is refused too');
});

test('targets compare exactly', () => {
  const a = makeTarget({ command: ['npx', '-y', 'server'] });
  assert.ok(sameTarget(a, makeTarget({ command: ['npx', '-y', 'server'] })));
  assert.ok(!sameTarget(a, makeTarget({ command: ['npx', '-y', 'server', 'x'] })));
  assert.ok(!sameTarget(a, makeTarget({ url: 'http://127.0.0.1/' })));
  assert.ok(sameTarget(makeTarget({ url: 'http://localhost:2/' }), makeTarget({ url: 'http://127.0.0.1:2/' })));
  assert.throws(() => makeTarget({ command: ['a'], url: 'http://127.0.0.1/' }), TargetError);
  assert.equal(makeTarget({}), null);
});

test('names and labels', () => {
  assert.equal(defaultName(makeTarget({ command: ['npx', '-y', '@modelcontextprotocol/server-filesystem', '/tmp'] })), 'server-filesystem');
  assert.equal(defaultName(makeTarget({ command: ['uvx', 'mcp-server-fetch'] })), 'mcp-server-fetch');
  assert.equal(defaultName(makeTarget({ command: ['C:\\Tools\\my server.exe'] })), 'my-server');
  assert.equal(defaultName(makeTarget({ command: ['npx', '-y', 'pkg@1.2.3'] })), 'pkg');
  assert.equal(defaultName(makeTarget({ command: ['node'] })), 'default');
  assert.equal(defaultName(makeTarget({ url: 'http://127.0.0.1:8931/mcp' })), 'http-8931');
  // the design's label: the command's first word and its first non-flag argument, basenames only
  assert.equal(targetLabel(makeTarget({ command: ['/usr/bin/npx', '-y', 'some-pkg'] })), 'npx some-pkg');
  assert.equal(targetLabel(makeTarget({ command: ['npx', '-y', '@playwright/mcp@latest'] })), 'npx @playwright/mcp@latest');
  assert.equal(targetLabel(makeTarget({ command: ['python', '/home/a/secret/server.py', '--token', 'x'] })), 'python server.py');
  assert.equal(targetLabel(makeTarget({ command: ['C:\\Tools\\srv.exe', '--stdio'] })), 'srv.exe');
  assert.equal(targetLabel(makeTarget({ command: ['node', 'a\u202eb.js'] })), 'node ab.js');
  assert.ok(targetLabel(makeTarget({ command: ['node', `${'x'.repeat(100)}.js`] })).length <= 60);
  assert.equal(targetLabel(makeTarget({ url: 'http://127.0.0.1:8931/mcp?token=abc' })), 'http://127.0.0.1:8931/mcp');
});

test('HQ base: https, or http to a dev host with --insecure-dev only', () => {
  assert.equal(checkBase('https://www.olaunch.com/'), 'https://www.olaunch.com');
  assert.throws(() => checkBase('http://www.olaunch.com'), HqError);
  assert.throws(() => checkBase('http://127.0.0.1:8069'), HqError);
  assert.equal(checkBase('http://127.0.0.1:8069', { insecureDev: true }), 'http://127.0.0.1:8069');
  assert.equal(checkBase('http://www.lane1.lanes.qa.nbinternal', { insecureDev: true }), 'http://www.lane1.lanes.qa.nbinternal');
  assert.throws(() => checkBase('http://www.olaunch.com', { insecureDev: true }), HqError);
  assert.throws(() => checkBase('https://u:p@www.olaunch.com'), HqError);
  assert.ok(isDevHost('100.70.1.4') && isDevHost('10.0.0.1') && !isDevHost('8.8.8.8') && !isDevHost('olaunch.com'));
});

test('hub address: wss only (ws to a dev host with --insecure-dev), fixed path', () => {
  assert.equal(hubConnectUrl('wss://server-tools-au.olaunch.io/v1/relay/connect'), 'wss://server-tools-au.olaunch.io/v1/relay/connect');
  assert.equal(hubConnectUrl('https://server-tools-au.olaunch.io'), 'wss://server-tools-au.olaunch.io/v1/relay/connect');
  assert.throws(() => hubConnectUrl('ws://server-tools-au.olaunch.io/v1/relay/connect'), HqError);
  assert.throws(() => hubConnectUrl('ws://127.0.0.1:1/v1/relay/connect'), HqError);
  assert.equal(hubConnectUrl('ws://127.0.0.1:1/v1/relay/connect', { insecureDev: true }), 'ws://127.0.0.1:1/v1/relay/connect');
  assert.throws(() => hubConnectUrl('wss://h/other'), HqError);
  assert.throws(() => hubConnectUrl('wss://h/v1/relay/connect?x=1'), HqError);
  assert.equal(checkAccountUrl(null), null);
  assert.throws(() => checkAccountUrl('http://mcprelay-au.olaunch.io/r/x/mcp'), HqError);
});

test('the printed approve address never holds the code', () => {
  const base = 'https://www.olaunch.com';
  assert.deepEqual(approveAddress('https://www.olaunch.com/my/mcp-relay', base, 'ABCDEFGH', '/my/mcp-relay'),
    { address: 'https://www.olaunch.com/my/mcp-relay', hadCode: false });
  for (const url of ['https://www.olaunch.com/my/mcp-relay?code=ABCD-EFGH', 'https://www.olaunch.com/my/mcp-relay#abcdefgh',
    'https://www.olaunch.com/my/mcp-relay/ABCDEFGH']) {
    assert.deepEqual(approveAddress(url, base, 'ABCDEFGH', '/my/mcp-relay'), { address: `${base}/my/mcp-relay`, hadCode: true }, url);
  }
  assert.equal(approveAddress('https://evil.example/my/mcp-relay', base, 'ABCDEFGH', '/my/mcp-relay').address, `${base}/my/mcp-relay`);
});
