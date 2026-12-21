// The relay's folder: ~/.olaunch/mcp-relay/<name>/ (mode 0700, files 0600), on Windows
// %APPDATA%\OLaunch\mcp-relay\<name>\ (made private to the user with icacls, and checked on every
// run). It holds:
//
//   key.pem          the private key (PKCS#8), never sent anywhere
//   pending-key.pem  the key of an enrolment not approved yet
//   relay.json       what HQ's approval gave, with the target fixed at enrolment
//   lock             the pid of the relay running under this name

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { M, lines } from './messages.js';
import * as winacl from './winacl.js';

export class StoreError extends Error {
  constructor(message) {
    super(lines(message).join('\n'));
    this.lines = lines(message);
  }
}

export const CONFIG_FORMAT = 1;

export function relayRoot(env = process.env, platform = process.platform) {
  if (env.OLAUNCH_MCP_RELAY_HOME) return path.resolve(env.OLAUNCH_MCP_RELAY_HOME);
  if (platform === 'win32') {
    const appData = env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
    return path.join(appData, 'OLaunch', 'mcp-relay');
  }
  return path.join(os.homedir(), '.olaunch', 'mcp-relay');
}

export function relayPaths(name, env = process.env, platform = process.platform) {
  const dir = path.join(relayRoot(env, platform), name);
  return {
    dir,
    key: path.join(dir, 'key.pem'),
    pendingKey: path.join(dir, 'pending-key.pem'),
    config: path.join(dir, 'relay.json'),
    lock: path.join(dir, 'lock'),
  };
}

function exists(p) {
  try {
    fs.lstatSync(p);
    return true;
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
}

// ---- POSIX ----

function posixCheck(p, isDir) {
  const st = fs.lstatSync(p);
  if (st.isSymbolicLink()) throw new StoreError(M.err.symlink(p));
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) throw new StoreError(M.err.notOwner(p));
  if ((st.mode & 0o077) !== 0) {
    throw new StoreError(M.err.insecurePerms(p, isDir ? `chmod 700 "${p}"` : `chmod 600 "${p}"`));
  }
}

// ---- both ----

export class Store {
  constructor(paths, { platform = process.platform, acl = winacl } = {}) {
    this.paths = paths;
    this.platform = platform;
    this.acl = acl;
    this.userSid = null;
  }

  // Makes the folder (private to the user) when it's missing, then checks it and every file in it.
  prepare() {
    const { dir } = this.paths;
    const made = !exists(dir);
    if (made) {
      fs.mkdirSync(path.dirname(dir), { recursive: true });
      fs.mkdirSync(dir, { mode: 0o700 });
      if (this.platform !== 'win32') fs.chmodSync(dir, 0o700);
    }
    if (this.platform === 'win32') this.checkWindows(made);
    else this.checkPosix();
  }

  files() {
    return [this.paths.key, this.paths.pendingKey, this.paths.config].filter(exists);
  }

  checkPosix() {
    posixCheck(this.paths.dir, true);
    for (const file of this.files()) posixCheck(file, false);
  }

  checkWindows(madeNow) {
    const { dir } = this.paths;
    const all = [dir, ...this.files()];
    let report = this.acl.readAcls(all);
    if (!report?.userSid) throw new StoreError(M.err.aclCheckFailed(dir));
    this.userSid = report.userSid;
    const bad = () => all.filter((p) => this.acl.aclProblems(report.paths[p], report.userSid).length > 0);
    let problems = bad();
    if (problems.length && madeNow) {
      if (!this.acl.lockdown(dir, report.userSid)) throw new StoreError(M.err.aclFixFailed(dir));
      report = this.acl.readAcls(all);
      if (!report?.userSid) throw new StoreError(M.err.aclCheckFailed(dir));
      problems = bad();
    }
    if (problems.length) {
      throw new StoreError(M.err.insecurePerms(problems[0], this.acl.lockdownCommand(dir, report.userSid)));
    }
  }

  // Writes a file only the user can read, atomically (a temporary file in the same folder, then
  // renamed over the old one).
  writePrivate(file, data) {
    const tmp = path.join(this.paths.dir, `.tmp-${crypto.randomBytes(6).toString('hex')}`);
    const fd = fs.openSync(tmp, 'wx', 0o600);
    try {
      if (this.platform !== 'win32') fs.fchmodSync(fd, 0o600);
      fs.writeSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.renameSync(tmp, file);
    } catch (error) {
      fs.rmSync(tmp, { force: true });
      throw error;
    }
  }

  readText(file) {
    try {
      return fs.readFileSync(file, 'utf8');
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
  }

  loadConfig() {
    const text = this.readText(this.paths.config);
    if (text === null) return null;
    let config;
    try {
      config = JSON.parse(text);
    } catch {
      throw new StoreError(M.err.corrupt(this.paths.config));
    }
    if (config?.format !== CONFIG_FORMAT || typeof config.relay_uid !== 'string' || !config.target) {
      throw new StoreError(M.err.corrupt(this.paths.config));
    }
    return config;
  }

  saveConfig(config) {
    this.writePrivate(this.paths.config, `${JSON.stringify({ format: CONFIG_FORMAT, ...config }, null, 1)}\n`);
  }

  remove(file) {
    fs.rmSync(file, { force: true });
  }

  // Takes the folder's lock: one relay per name per machine. Returns a release function.
  lock(name) {
    const { lock } = this.paths;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const fd = fs.openSync(lock, 'wx', 0o600);
        fs.writeSync(fd, String(process.pid));
        fs.closeSync(fd);
        let released = false;
        return () => {
          if (released) return;
          released = true;
          try {
            if (fs.readFileSync(lock, 'utf8') === String(process.pid)) fs.rmSync(lock, { force: true });
          } catch {
            // already gone
          }
        };
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
        const pid = Number.parseInt(this.readText(lock) ?? '', 10);
        if (Number.isSafeInteger(pid) && pid > 0 && pid !== process.pid && alive(pid)) {
          throw new StoreError(M.err.locked(name, pid));
        }
        fs.rmSync(lock, { force: true });
      }
    }
    throw new StoreError(M.err.locked(name, '?'));
  }
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === 'EPERM';
  }
}
