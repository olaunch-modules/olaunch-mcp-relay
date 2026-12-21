// Starting a stdio server's command on Windows: lookup on PATH with PATHEXT, and the one command
// line cmd.exe gets for a .cmd or .bat shim.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { quoteMsvcrt, escapeCmd, cmdLine, resolveWindowsCommand, spawnSpec, SpawnError } from '../src/winspawn.js';

test('C runtime quoting (CommandLineToArgvW rules)', () => {
  assert.equal(quoteMsvcrt('plain'), '"plain"');
  assert.equal(quoteMsvcrt('a b'), '"a b"');
  assert.equal(quoteMsvcrt(''), '""');
  assert.equal(quoteMsvcrt('a"b'), '"a\\"b"');
  assert.equal(quoteMsvcrt('a\\"b'), '"a\\\\\\"b"');
  assert.equal(quoteMsvcrt('a\\\\"b'), '"a\\\\\\\\\\"b"');
  assert.equal(quoteMsvcrt('C:\\dir\\'), '"C:\\dir\\\\"');
  assert.equal(quoteMsvcrt('C:\\a\\b'), '"C:\\a\\b"');
});

test('cmd.exe metacharacters are escaped with ^, quotes included', () => {
  assert.equal(escapeCmd('"a&b|c<d>e^f%PATH%!x!"'), '^"a^&b^|c^<d^>e^^f^%PATH^%^!x^!^"');
  assert.equal(cmdLine('C:\\Program Files\\nodejs\\npx.cmd', ['-y', '@scope/pkg', 'a b&c']),
    '^"C:\\Program^ Files\\nodejs\\npx.cmd^" ^"-y^" ^"@scope/pkg^" ^"a^ b^&c^"');
});

test('a " or line break in an argument to a batch file is refused', () => {
  assert.throws(() => cmdLine('x.cmd', ['a"b']), SpawnError);
  assert.throws(() => cmdLine('x.cmd', ['a\nb']), SpawnError);
  assert.throws(() => cmdLine('x.cmd', ['a\rb']), SpawnError);
});

test('Windows lookup: PATH and PATHEXT only, never the current directory', () => {
  const files = new Set(['C:\\node\\npx.cmd', 'C:\\node\\npx', 'C:\\py\\python.exe', 'C:\\work\\npx.cmd', 'C:\\work\\tool.bat']);
  const exists = (p) => files.has(p);
  const env = { PATH: 'C:\\py;"C:\\node";relative\\dir', PATHEXT: '.COM;.EXE;.BAT;.CMD' };
  assert.equal(resolveWindowsCommand('npx', env, { exists, cwd: 'C:\\work' }), 'C:\\node\\npx.cmd');
  assert.equal(resolveWindowsCommand('python', env, { exists, cwd: 'C:\\work' }), 'C:\\py\\python.exe');
  assert.equal(resolveWindowsCommand('tool', env, { exists, cwd: 'C:\\work' }), null);
  assert.equal(resolveWindowsCommand('.\\tool', env, { exists, cwd: 'C:\\work' }), 'C:\\work\\tool.bat');
  assert.equal(resolveWindowsCommand('npx.cmd', env, { exists, cwd: 'C:\\work' }), 'C:\\node\\npx.cmd');
});

test('spawnSpec: direct for .exe, cmd.exe /d /s /c for a shim, plain on POSIX', () => {
  const exists = (p) => ['C:\\node\\npx.cmd', 'C:\\py\\python.exe'].includes(p);
  const env = { PATH: 'C:\\node;C:\\py', PATHEXT: '.EXE;.CMD', ComSpec: 'C:\\Windows\\System32\\cmd.exe' };
  assert.deepEqual(spawnSpec(['python', '-m', 'srv'], { platform: 'win32', env, exists }),
    { file: 'C:\\py\\python.exe', args: ['-m', 'srv'], windowsVerbatimArguments: false });
  const shim = spawnSpec(['npx', '-y', 'srv'], { platform: 'win32', env, exists });
  assert.equal(shim.file, 'C:\\Windows\\System32\\cmd.exe');
  assert.deepEqual(shim.args.slice(0, 3), ['/d', '/s', '/c']);
  assert.equal(shim.args[3], '"^"C:\\node\\npx.cmd^" ^"-y^" ^"srv^""');
  assert.equal(shim.windowsVerbatimArguments, true);
  assert.throws(() => spawnSpec(['missing'], { platform: 'win32', env, exists }), SpawnError);
  assert.deepEqual(spawnSpec(['npx', '-y', 'a b'], { platform: 'linux' }), { file: 'npx', args: ['-y', 'a b'], windowsVerbatimArguments: false });
});

test('a real .cmd shim in a folder with a space receives every argument as is', { skip: process.platform !== 'win32' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay shim '));
  try {
    const script = path.join(dir, 'show.js');
    fs.writeFileSync(script, 'process.stdout.write(JSON.stringify(process.argv.slice(2)))');
    fs.writeFileSync(path.join(dir, 'show.cmd'), `@ECHO OFF\r\n"${process.execPath}" "${script}" %*\r\n`);
    const args = ['plain', 'a b', 'a&b', 'a|b', '<x>', '^caret', '%PATH%', '!x!', 'semi;colon', 'comma,x', '(paren)', 'C:\\trail\\', 'q?*', ''];
    const spec = spawnSpec([path.join(dir, 'show'), ...args], { platform: 'win32' });
    const r = spawnSync(spec.file, spec.args, { windowsVerbatimArguments: spec.windowsVerbatimArguments, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), args);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
