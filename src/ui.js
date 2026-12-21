// What the relay prints. Text (the design's states 4.1 to 4.8) goes to stderr. --json writes one
// JSON object per line to stdout instead ({ts, event, ...}), and nothing else. --quiet leaves out
// the call lines. --verbose adds a line for every call, not only tools/call.
//
// Every event carries metadata only: never a JSON-RPC body, a tool's arguments or its result
// (am. 152 rider (i)). Values from OLaunch or the local server pass through ascii() before text
// output.

import { M, lines, ascii, wrap } from './messages.js';

export class Ui {
  constructor({ mode = 'text', quiet = false, verbose = false, out = process.stdout, err = process.stderr, now = () => new Date() } = {}) {
    this.mode = mode;
    this.quiet = quiet;
    this.verbose = verbose;
    this.out = out;
    this.err = err;
    this.now = now;
    this.local = { down: false, restarts: 0, steady: false };
  }

  get json() {
    return this.mode === 'json';
  }

  time() {
    const d = this.now();
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }

  // One event: JSON fields in --json mode, else the text lines.
  emit(event, fields, text) {
    if (this.json) {
      this.out.write(`${JSON.stringify({ ts: this.now().toISOString(), event, ...fields })}\n`);
    } else if (text) {
      this.err.write(`${lines(text).flatMap((line) => wrap(line)).join('\n')}\n`);
    }
  }

  start(version, fingerprint, kid) { this.emit('start', { version, fingerprint, kid }, M.title(version)); }
  firstFacts(f) { this.emit('facts', { server: f.server, computer: f.computer, fingerprint: f.fingerprint }, M.firstFacts(f)); }
  laterFacts(f) {
    this.emit('facts', { name: f.name, computer: f.computer, fingerprint: f.fingerprint, destination: f.destination ?? null, team: f.team ?? null, tools: f.tools ?? null }, M.laterFacts(f));
  }
  removedBefore(date) { this.emit('removed_before', { date: date ?? null }, M.removedBefore(date)); }
  code({ url, code, fingerprint, minutes, machine, expiresIn }) {
    this.emit('code', { code, url, fingerprint, machine_name: machine, expires_in: expiresIn }, M.howTo({ url, code, fingerprint, minutes }));
  }
  approveUrlHadCode() { this.emit('warning', { message: 'approve_url_had_code' }, M.approveUrlHadCode); }
  teamFullWaiting(team, limit) { this.emit('team_full', { team: team ?? null, limit: limit ?? null }, M.teamFullWaiting(team, limit)); }
  approved(a) {
    this.emit('approved', {
      relay_uid: a.relayUid, region: a.region, name: a.name ?? null, destination: a.destination ?? null, team: a.team ?? null,
      roles: a.roles ?? [], approved_by: a.approvedBy ?? null, approver_login: a.approverLogin ?? null, account_url: a.accountUrl ?? null, tools: a.tools ?? null,
    }, M.approved(a));
  }
  // The question before anything is saved. In text mode the answer is typed on the same line.
  confirm(a) {
    this.emit('confirm', { approver_login: a.approverLogin, destination: a.destination ?? null, team: a.team ?? null }, M.confirm(a));
    if (!this.json) this.err.write(M.confirmAsk);
  }
  unshowableApprover() { this.emit('unshowable_approver', {}, M.unshowableApprover); }
  wrongApprover(approverLogin) { this.emit('wrong_approver', { approver_login: approverLogin }, M.wrongApprover(approverLogin)); }
  declined(told, { destination, team } = {}) {
    this.emit('declined', { told }, told ? M.declined : M.declineNotTold(destination, team));
  }
  connected(first) { this.emit('connected', { first }, M.connected(first)); }
  lost(served) { this.emit('lost', { served }, served ? M.lost(this.time()) : M.cantReachHub(this.time())); }
  disconnected(code, why, retryMs) {
    if (this.json) this.emit('disconnected', { code: code ?? null, reason: why, retry_in_ms: Math.round(retryMs) });
  }
  connectedAgain() { this.emit('connected', { again: true }, M.connectedAgain(this.time())); }
  notKnownYet() { this.emit('unknown_relay', {}, M.notKnownYet(this.time())); }
  replaced() { this.emit('replaced', {}, M.replaced(this.time())); }
  removedRunning() { this.emit('removed', {}, M.removedRunning(this.time())); }
  stopped(name) { this.emit('stopped', {}, M.stopped(name)); }
  unreachable(host) { this.emit('error', { code: 'unreachable', host }, M.unreachable(host)); }
  // Errors can quote a path or an option as typed; printable ASCII only, never cut (a fix to copy)
  error(message, code = 'error') {
    const text = lines(message).map((line) => ascii(line, Infinity));
    this.emit('error', { code, message: text.join(' ') }, text);
  }

  ended(reason, { team, limit } = {}) {
    const text = {
      denied: M.denied, expired: M.expired, claimed: M.claimed, team_full: M.teamFullEnd(team, limit),
    }[reason] ?? M.otherEnd;
    this.emit('ended', { reason, team: team ?? null, limit: limit ?? null }, text);
  }

  // 4.4, before a code is asked for
  neverStarted(target, why, lastLines) {
    let text;
    if (target.kind === 'http') text = M.neverStartedHttp(target.url, M.reason(why));
    else if (why?.kind === 'not_found') text = M.neverStartedNotFound(target.command[0]);
    else if (why?.kind === 'exited') text = M.neverStartedExited(why.exitCode, this.json ? [] : lastLines);
    else text = M.neverStartedOther(M.reason(why));
    this.emit('never_started', { reason: why?.kind ?? 'error', exit_code: why?.exitCode ?? null }, [...text, ...M.neverStartedNext(target.kind === 'http')]);
  }

  // 4.4, while running: the local server's ups and downs, and the restarts in between
  localDown(target, why, lastLines, retryMs) {
    const time = this.time();
    const first = !this.local.down;
    this.local.down = true;
    if (!first) return;
    let text;
    if (target.kind === 'http') text = M.httpNoAnswer(time, target.url, M.reason(why), retryMs ?? 5000);
    else if (why?.kind === 'not_found') text = M.stdioNotFound(time, target.command[0]);
    else if (why?.kind === 'exited') text = M.stdioStopped(time, why.exitCode, this.json ? [] : lastLines);
    else text = M.stdioOther(time, M.reason(why));
    this.emit('local', { local: 'down', reason: why?.kind ?? 'error', exit_code: why?.exitCode ?? null }, text);
  }

  localRestart(target, delayMs, steady) {
    if (target.kind === 'http' || this.local.steady) {
      if (this.json) this.emit('local_retry', { retry_in_ms: delayMs });
      return;
    }
    const time = this.time();
    let text;
    if (steady) {
      this.local.steady = true;
      text = M.restartSteady(time, delayMs);
    } else {
      text = this.local.restarts === 0 ? M.restartFirst(time, delayMs) : M.restartAgain(time, delayMs);
    }
    this.local.restarts += 1;
    this.emit('local_retry', { retry_in_ms: delayMs }, text);
  }

  localUp(target, tools) {
    const wasDown = this.local.down;
    this.local = { down: false, restarts: 0, steady: false };
    if (!wasDown) {
      if (this.json) this.emit('local', { local: 'up', tools });
      return;
    }
    const time = this.time();
    this.emit('local', { local: 'up', tools }, target.kind === 'http' ? M.httpBack(time, target.url) : M.stdioBack(time));
  }

  // 4.3: one line per tools/call (every call with --verbose); none with --quiet
  call(c) {
    if (this.json) {
      this.emit('call', {
        id: c.id, method: c.method, tool: c.tool ?? null, caller: c.caller ?? null, outcome: c.outcome, ms: c.ms,
        bytes_in: c.bytesIn, bytes_out: c.bytesOut,
      });
      return;
    }
    if (this.quiet) return;
    if (c.method !== 'tools/call' && !this.verbose) return;
    this.emit('call', null, M.callLine({
      time: this.time(), tool: c.tool ?? c.method, caller: c.caller ? ascii(c.caller, 18) : null, outcome: M.callOutcome(c.outcome), ms: c.ms,
    }));
  }
}
