// mcp-relay: connect one local MCP server to OLaunch.
//
//   mcp-relay [options] -- <command> [args...]
//   mcp-relay [options] --url http://127.0.0.1:PORT/mcp
//
// Exit codes (design 4.8): 0 stopped with Ctrl+C, 1 not connected, 2 the local MCP server can't
// start, 3 removed in OLaunch while running.

import fs from 'node:fs';
import os from 'node:os';
import { once } from 'node:events';
import readline from 'node:readline';
import { Ui } from './ui.js';
import { M, lines, showable } from './messages.js';
import { makeTarget, defaultName, sameTarget, targetLabel, dialAddress, stripControls, NAME_RE, TargetError } from './target.js';
import { Store, StoreError, relayPaths } from './store.js';
import { generateKey, toPem, fromPem, publicJwk, thumbprint, fingerprint } from './keys.js';
import { DEFAULT_BASE, checkBase, hubConnectUrl, checkAccountUrl, HqError } from './hq.js';
import { enrol, decline, EnrolEnd } from './enrol.js';
import { APPROVER_RE, ENROL_EXPIRES_MAX_S, sameLogin } from './protocol.js';
import { LocalSession, RESTARTS } from './local/session.js';
import { StdioTransport } from './local/stdio.js';
import { HttpTransport } from './local/http.js';
import { HubConnection, Revoked } from './hub.js';

export const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export const EXIT = Object.freeze({ STOPPED: 0, NOT_CONNECTED: 1, CANT_START: 2, REMOVED: 3 });

class UsageError extends Error {}

export function parseArgs(argv) {
  const opts = { command: null, url: null, name: null, approver: null, base: null, reenrol: false, insecureDev: false, verbose: false, quiet: false, json: false, help: false, version: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') {
      opts.command = argv.slice(i + 1);
      break;
    }
    const eq = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const flag = eq > 0 ? arg.slice(0, eq) : arg;
    const inline = eq > 0 ? arg.slice(eq + 1) : undefined;
    const take = () => {
      if (inline !== undefined) return inline;
      if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) throw new UsageError(`${flag} needs a value.`);
      i += 1;
      return argv[i];
    };
    switch (flag) {
      case '--url': opts.url = take(); break;
      case '--name': opts.name = take(); break;
      case '--approver': opts.approver = take(); break;
      case '--base': opts.base = take(); break;
      case '--reenrol': case '--reenroll': opts.reenrol = true; break;
      case '--insecure-dev': opts.insecureDev = true; break;
      case '--verbose': opts.verbose = true; break;
      case '--quiet': opts.quiet = true; break;
      case '--json': opts.json = true; break;
      case '--help': case '-h': opts.help = true; break;
      case '--version': opts.version = true; break;
      default:
        throw new UsageError(`Unknown option ${stripControls(flag).slice(0, 40)}.`);
    }
  }
  if (opts.command && opts.command.length === 0) opts.command = null;
  if (opts.approver !== null && !APPROVER_RE.test(opts.approver)) throw new UsageError(M.err.badApprover);
  return opts;
}

function timing(env) {
  // Short timings for the package's own tests only; they make nothing less safe, only faster.
  if (env.OLAUNCH_MCP_RELAY_TEST_TIMING !== '1') return {};
  return {
    pollIntervalMs: 50, backoffStartMs: 50, backoffMaxMs: 400, restarts: { stdio: [50, 100, 200], http: [100] }, healthyMs: 2000,
    noPingMs: Number(env.OLAUNCH_MCP_RELAY_TEST_NO_PING_MS) || undefined,
  };
}

const shortDate = (iso) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
};

function makeSession(target, { platform, env, verbose, t }) {
  const transport = target.kind === 'http'
    ? new HttpTransport(target.url, { clientVersion: VERSION })
    : new StdioTransport(target.command, { platform, env, stderr: verbose ? 'pass' : 'tail' });
  return new LocalSession(transport, {
    clientVersion: VERSION,
    restarts: t.restarts?.[target.kind] ?? RESTARTS[target.kind],
    healthyMs: t.healthyMs,
  });
}

// How long the question after approval waits for an answer before it counts as no
const CONFIRM_TIMEOUT_MS = ENROL_EXPIRES_MAX_S * 1000;

export async function main(argv, {
  env = process.env, stdin = process.stdin, stdout = process.stdout, stderr = process.stderr, platform = process.platform, signals = process,
} = {}) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (error) {
    new Ui({ out: stdout, err: stderr }).error(M.err.badArgs(error.message), 'usage');
    return EXIT.NOT_CONNECTED;
  }
  if (opts.help) {
    stdout.write(`${M.usage('mcp-relay').join('\n')}\n`);
    return EXIT.STOPPED;
  }
  if (opts.version) {
    stdout.write(`${VERSION}\n`);
    return EXIT.STOPPED;
  }
  const ui = new Ui({ mode: opts.json ? 'json' : 'text', quiet: opts.quiet, verbose: opts.verbose, out: stdout, err: stderr });
  if (Number(process.versions.node.split('.')[0]) < 22) {
    ui.error(M.err.nodeTooOld(process.versions.node), 'node');
    return EXIT.NOT_CONNECTED;
  }
  const t = timing(env);

  let target;
  let name;
  try {
    target = makeTarget({ command: opts.command, url: opts.url });
    name = opts.name ?? (target ? defaultName(target) : null);
    if (!name) throw new TargetError(M.err.noTarget);
    if (!NAME_RE.test(name)) throw new TargetError(M.err.badName);
  } catch (error) {
    if (error instanceof TargetError) {
      ui.error(error.lines, 'usage');
      return EXIT.NOT_CONNECTED;
    }
    throw error;
  }

  const store = new Store(relayPaths(name, env, platform), { platform });
  let release = () => {};
  try {
    store.prepare();
    release = store.lock(name);
  } catch (error) {
    if (error instanceof StoreError) {
      ui.error(error.lines, 'store');
      return EXIT.NOT_CONNECTED;
    }
    throw error;
  }

  const computer = stripControls(os.hostname()).slice(0, 64) || 'unknown';
  const stopper = { stop: null, stopped: false };
  const onSignal = () => {
    stopper.stopped = true;
    stopper.stop?.();
  };
  signals.on?.('SIGINT', onSignal);
  signals.on?.('SIGTERM', onSignal);
  try {
    let config = opts.reenrol ? null : store.loadConfig();
    let removed = null;
    const baseGiven = opts.base ?? env.OLAUNCH_MCP_RELAY_BASE ?? null;
    for (;;) {
      if (config?.revoked_at) {
        // removed in OLaunch: straight to a new code with a new key (design 4.5)
        removed = { date: shortDate(config.revoked_at) };
        target = target ?? config.target;
        config = null;
        store.remove(store.paths.pendingKey);
      }
      if (config) {
        const code = await laterRun();
        if (code !== 'removed_while_off') return code;
        config = { ...store.loadConfig(), revoked_at: null };
        removed = { date: null };
        target = target ?? config.target;
        config = null;
        store.remove(store.paths.pendingKey);
        continue;
      }
      // approved, then revoked or removed before it ever connected: a new code, as for a later run
      const code = await firstRun();
      if (code !== 'removed_while_off') return code;
      removed = { date: null };
      store.remove(store.paths.pendingKey);
    }

    async function laterRun() {
      if (target && !sameTarget(target, config.target)) {
        ui.error(M.err.targetChanged(name), 'target_changed');
        return EXIT.NOT_CONNECTED;
      }
      checkBase(config.base, { insecureDev: opts.insecureDev });
      if (baseGiven && checkBase(baseGiven, { insecureDev: opts.insecureDev }) !== config.base) {
        ui.error(M.err.baseChanged(name), 'base_changed');
        return EXIT.NOT_CONNECTED;
      }
      config.hub_url = hubConnectUrl(config.hub_url, { insecureDev: opts.insecureDev });
      checkAccountUrl(config.account_url, { insecureDev: opts.insecureDev });
      if (config.target.kind === 'http') dialAddress(config.target.url);
      let privateKey;
      try {
        privateKey = fromPem(store.readText(store.paths.key));
      } catch {
        throw new StoreError(M.err.corrupt(store.paths.key));
      }
      const jwk = publicJwk(privateKey);
      const kid = thumbprint(jwk);
      if (kid !== config.kid) throw new StoreError(M.err.corrupt(store.paths.key));
      const fp = fingerprint(jwk);
      ui.start(VERSION, fp, kid);
      const session = makeSession(config.target, { platform, env, verbose: opts.verbose, t });
      const first = once(session, 'status').catch(() => null);
      const localRun = session.run();
      await Promise.race([first, new Promise((r) => setTimeout(r, 5000))]);
      ui.laterFacts({
        name: config.display_name ?? name, computer, fingerprint: fp, destination: config.destination, team: config.team,
        tools: session.state === 'up' ? session.toolsCount : null,
      });
      if (session.state !== 'up' && session.state !== 'starting') {
        ui.localDown(config.target, session.lastWhy, session.transport.lastLines?.() ?? [], session.restarts[0]);
      }
      return serve({ config, privateKey, kid, session, localRun, firstTime: false });
    }

    // The answer to the question after approval: true only for y or yes. Ctrl+C, the end of
    // input or no answer in time is a no.
    function askToConnect() {
      return new Promise((resolve) => {
        const rl = readline.createInterface({ input: stdin, terminal: false });
        let done = false;
        const finish = (yes) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          rl.close();
          resolve(yes);
        };
        const timer = setTimeout(() => finish(false), CONFIRM_TIMEOUT_MS);
        rl.once('line', (line) => finish(/^\s*y(es)?\s*$/i.test(line)));
        rl.once('close', () => finish(false));
        stopper.stop = () => finish(false);
        if (stopper.stopped) finish(false);
      });
    }

    async function firstRun() {
      if (!target) {
        ui.error(M.err.noConfig(name), 'no_config');
        return EXIT.NOT_CONNECTED;
      }
      // Someone who saw the code could approve it as their own account; only the person here can
      // tell, so the command either asks them or names the account up front (G27 10.2).
      if (!opts.approver && stdin?.isTTY !== true) {
        ui.error(M.err.approverNeeded, 'approver_needed');
        return EXIT.NOT_CONNECTED;
      }
      const base = checkBase(baseGiven ?? DEFAULT_BASE, { insecureDev: opts.insecureDev });
      // an enrolment that didn't finish keeps its key, so the fingerprint stays the same
      let privateKey = null;
      try {
        const pending = store.readText(store.paths.pendingKey);
        if (pending) privateKey = fromPem(pending);
      } catch {
        privateKey = null;
      }
      if (!privateKey) {
        privateKey = generateKey();
        store.writePrivate(store.paths.pendingKey, toPem(privateKey));
      }
      const jwk = publicJwk(privateKey);
      const kid = thumbprint(jwk);
      const fp = fingerprint(jwk);
      const label = targetLabel(target);
      ui.start(VERSION, fp, kid);
      if (removed) ui.removedBefore(removed.date);
      ui.firstFacts({ server: label, computer, fingerprint: fp });

      // the local server must start before a code is asked for (design 4.4)
      const session = makeSession(target, { platform, env, verbose: opts.verbose, t });
      stopper.stop = () => session.stop();
      const check = await session.preflight();
      if (!check.ok) {
        ui.neverStarted(target, check.why, check.lastLines);
        return EXIT.CANT_START;
      }
      if (stopper.stopped) {
        await session.stop();
        return EXIT.STOPPED;
      }

      let approved;
      const aborted = new Promise((resolve) => {
        stopper.stop = () => {
          session.stop();
          resolve('stopped');
        };
      });
      try {
        approved = await Promise.race([
          enrol({
            base, insecureDev: opts.insecureDev, privateKey, jwk, kid, shownFingerprint: fp, name, target, targetLabel: label,
            clientVersion: VERSION, machineName: computer, ui, approverLogin: opts.approver, pollIntervalMs: t.pollIntervalMs,
          }),
          aborted,
        ]);
      } catch (error) {
        await session.stop();
        if (error instanceof EnrolEnd) {
          ui.ended(error.reason, { team: error.team, limit: error.limit });
          return EXIT.NOT_CONNECTED;
        }
        if (error instanceof HqError && error.transient) {
          ui.unreachable(new URL(base).host);
          return EXIT.NOT_CONNECTED;
        }
        throw error;
      }
      if (approved === 'stopped') {
        await session.stop();
        return EXIT.STOPPED;
      }
      let confirmed;
      if (opts.approver) {
        confirmed = sameLogin(approved.approverLogin, opts.approver);
        if (!confirmed) ui.wrongApprover(approved.approverLogin);
      } else if (!showable(approved.approverLogin)) {
        // a login no one could tell apart from another is never asked about
        ui.unshowableApprover();
        confirmed = false;
      } else {
        ui.confirm(approved);
        confirmed = await askToConnect();
      }
      if (!confirmed) {
        await session.stop();
        const told = await decline({
          base, privateKey, kid, requestId: approved.requestId, pollSecret: approved.pollSecret, clientVersion: VERSION,
        });
        store.remove(store.paths.pendingKey);
        ui.declined(told, approved);
        return EXIT.NOT_CONNECTED;
      }
      store.writePrivate(store.paths.key, toPem(privateKey));
      store.remove(store.paths.pendingKey);
      const config = {
        name,
        display_name: approved.name,
        destination: approved.destination,
        team: approved.team,
        roles: approved.roles,
        base,
        relay_uid: approved.relayUid,
        region: approved.region,
        hub_url: approved.hubUrl,
        hub: null,
        account_url: approved.accountUrl,
        kid,
        target,
        enrolled_at: new Date().toISOString(),
        revoked_at: null,
      };
      store.saveConfig(config);
      ui.approved({ ...approved, tools: session.state === 'up' ? session.toolsCount : null });
      return serve({ config, privateKey, kid, session, localRun: session.run(), firstTime: true });
    }

    async function serve({ config, privateKey, kid, session, localRun, firstTime }) {
      const target_ = config.target;
      session.on('status', (s) => {
        if (s.local === 'up') ui.localUp(target_, s.toolsCount);
        else ui.localDown(target_, s.why, s.lastLines ?? [], session.restarts[0]);
      });
      session.on('restart', ({ delayMs, steady }) => ui.localRestart(target_, delayMs, steady));
      const hub = new HubConnection({
        config, privateKey, kid, session, ui, clientVersion: VERSION,
        backoffStartMs: t.backoffStartMs, backoffMaxMs: t.backoffMaxMs, noPingMs: t.noPingMs,
      });
      hub.onFirstServe = () => ui.connected(firstTime);
      stopper.stop = () => {
        hub.stop();
        session.stop();
      };
      if (stopper.stopped) stopper.stop();
      try {
        await hub.run();
        ui.stopped(config.display_name ?? name);
        return EXIT.STOPPED;
      } catch (error) {
        if (!(error instanceof Revoked)) throw error;
        store.saveConfig({ ...config, revoked_at: new Date().toISOString() });
        if (!hub.everServed) return 'removed_while_off';
        ui.removedRunning();
        return EXIT.REMOVED;
      } finally {
        await session.stop();
        await localRun.catch(() => {});
      }
    }
  } catch (error) {
    if (error instanceof StoreError) {
      ui.error(error.lines, 'store');
      return EXIT.NOT_CONNECTED;
    }
    if (error instanceof HqError || error instanceof TargetError) {
      ui.error(error.lines, error instanceof HqError ? 'hq' : 'target');
      return EXIT.NOT_CONNECTED;
    }
    ui.error(M.err.internal, 'internal');
    // where it went wrong, never the message: a parse error quotes its input (rider (i))
    if (env.OLAUNCH_MCP_RELAY_DEBUG === '1') {
      const frames = String(error?.stack ?? '').split('\n').filter((line) => /^\s+at /.test(line));
      stderr.write(`${error?.name ?? 'Error'}\n${frames.join('\n')}\n`);
    }
    return EXIT.NOT_CONNECTED;
  } finally {
    signals.off?.('SIGINT', onSignal);
    signals.off?.('SIGTERM', onSignal);
    release();
  }
}

export { lines };
