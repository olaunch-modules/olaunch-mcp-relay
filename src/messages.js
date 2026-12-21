// Every string a person reads, laid out as the design pack's terminal states 4.1 to 4.8
// (plans/mcp-relay/design/04-terminal.html).
//
// The rules the design sets: ASCII only, no line over 72 columns, no colour, no spinner. Facts
// sit in two columns indented two spaces. Things to copy sit alone with a blank line each side.
// After Connected, each line starts with HH:MM. Every ending says whether anything was connected
// and the one thing to do next. No string here ever carries a JSON-RPC body, a tool's arguments
// or its result (am. 152 rider (i)), and every value from OLaunch or the local server passes
// through ascii() before it is printed.

// Printable ASCII only, whitespace runs folded, at most `max` characters.
export function ascii(text, max = 72) {
  const clean = String(text ?? '').replace(/[^\x20-\x7e]+/g, ' ').replace(/ {2,}/g, ' ').trim();
  return clean.length > max ? `${clean.slice(0, max - 3)}...` : clean;
}

export const WIDTH = 72;

// Lossless ASCII, for the account a person confirms: printable ASCII as it is, every other
// character as \u{HEX}, a backslash too, so nothing is dropped and no two values print the same.
// A space at either end is escaped as well, or with `spaces` every space (a login), so a line break
// inside the value is never mistaken for one.
export function exact(text, { spaces = false } = {}) {
  const chars = Array.from(String(text ?? ''));
  return chars.map((ch, i) => {
    const c = ch.codePointAt(0);
    const edge = ch === ' ' && (spaces || i === 0 || i === chars.length - 1);
    return c >= 0x20 && c < 0x7f && ch !== '\\' && !edge ? ch : `\\u{${c.toString(16).toUpperCase()}}`;
  }).join('');
}

// Whether a login can be shown so a person can tell it apart: something to show, and no control
// character (C0, DEL or C1), which no real login has.
export const showable = (text) => typeof text === 'string' && text.length > 0 && !/[\u0000-\u001f\u007f-\u009f]/.test(text);

const UNIT = /\\u\{[0-9A-F]+\}|[\s\S]/g;

// `head`, then `value` and `tail`, in lines of at most `width`: broken at spaces, continuation lines
// at `indent`, and a word too long for a line split between characters, never inside an escape,
// its line ending in a bare backslash (exact() never leaves one) for "goes on with no space".
// Nothing of the value is cut.
export function lay(head, value, tail = '', indent = '  ', width = WIDTH) {
  const out = [];
  let line = head;
  for (const word of `${value}${tail}`.split(' ')) {
    const sep = line === head || line === indent ? '' : ' ';
    if (line.length + sep.length + word.length <= width) {
      line += sep + word;
      continue;
    }
    if (line !== indent) {
      out.push(line.trimEnd());
      line = indent;
    }
    let rest = word;
    while (line.length + rest.length > width) {
      const units = rest.match(UNIT);
      let take = '';
      let n = 0;
      while (n < units.length && line.length + take.length + units[n].length < width) take += units[n++];
      if (n === 0) take = units[n++];
      out.push(`${line}${take}\\`);
      line = indent;
      rest = units.slice(n).join('');
    }
    line += rest;
  }
  out.push(line);
  return out;
}

// A line over WIDTH columns, wrapped at spaces. Continuation lines keep the line's indent, or sit
// under the text after an HH:MM. A line that is only one thing to copy (an address, a command
// word) is never cut.
export function wrap(line, width = WIDTH) {
  if (line.length <= width || /^ *\S+$/.test(line)) return [line];
  const indent = /^\d\d:\d\d {2}/.test(line) ? ' '.repeat(7) : /^ */.exec(line)[0];
  const out = [];
  let rest = line;
  while (rest.length > width) {
    let cut = rest.lastIndexOf(' ', width);
    if (cut <= indent.length) cut = rest.indexOf(' ', width);
    if (cut < 0) break;
    out.push(rest.slice(0, cut).trimEnd());
    rest = indent + rest.slice(cut + 1).trimStart();
  }
  out.push(rest);
  return out;
}

const facts = (rows) => {
  const shown = rows.filter(([, value]) => value !== null && value !== undefined && value !== '');
  const width = Math.max(...shown.map(([label]) => label.length));
  return shown.map(([label, value]) => `  ${label.padEnd(width)}  ${value}`);
};

// Continuation lines under an HH:MM event line
const under = (text) => `       ${text}`;

const goesTo = (destination, team) => {
  if (destination === 'account') return 'My Account > AI tools';
  if (destination === 'gateway') return `MCP Gateway > MCP servers${team ? `, ${ascii(team, 30)}` : ''}`;
  return null;
};
// The same, with the team's name in full and lossless (exact), for what a person confirms
const goesToExact = (destination, team) => (destination === 'gateway' && team
  ? `MCP Gateway > MCP servers, ${exact(team)}` : goesTo(destination, null));

const seconds = (ms) => {
  const s = Math.max(1, Math.round(ms / 1000));
  return `${s} second${s === 1 ? '' : 's'}`;
};

export const M = {
  usage: (bin) => [
    'Usage:',
    `  ${bin} [options] -- <command> [args...]`,
    `  ${bin} [options] --url http://127.0.0.1:PORT/mcp`,
    '',
    'Options:',
    '  --name <name>       Name for this relay on this computer',
    '  --approver <login>  OLaunch login or email allowed to approve',
    '                      (required for a service or script)',
    '  --base <url>        OLaunch URL (or OLAUNCH_MCP_RELAY_BASE)',
    '  --reenrol           Set up again with a new key and code',
    '  --insecure-dev      Allow http:// and ws:// to a local or dev host',
    '  --quiet             Hide per-call lines',
    '  --verbose           Show every call and the MCP server stderr',
    '  --json              Write events as JSON lines to stdout',
    '  --version           Print the version',
    '  --help              Print this help',
  ],

  // 4.1 to 4.3: the start, every run (rider (k): the version and the fingerprint)
  title: (version) => [`OLaunch MCP relay ${version}`, ''],
  firstFacts: ({ server, computer, fingerprint }) => [
    ...facts([['Server', ascii(server, 56)], ['Computer', ascii(computer, 56)], ['Fingerprint', fingerprint]]), '',
  ],
  laterFacts: ({ name, computer, fingerprint, destination, team, tools }) => [
    ...facts([
      ['Name', ascii(name, 56)], ['Computer', ascii(computer, 56)], ['Fingerprint', fingerprint],
      ['Goes to', goesTo(destination, team)], ['Tools', tools ?? null],
    ]), '',
  ],
  removedBefore: (date) => [
    date ? `This server was disconnected in OLaunch on ${date}.` : 'This server was disconnected in OLaunch.',
    'Starting fresh setup with a new code.',
    '',
  ],
  howTo: ({ url, code, fingerprint, minutes }) => [
    'Open this page in your browser and sign in:',
    '',
    `  ${url}`,
    '',
    'Enter this code:',
    '',
    `  ${code}`,
    '',
    'Approve only if the page shows this exact fingerprint:',
    '',
    `  ${fingerprint}`,
    '',
    `Waiting for approval (expires in ${minutes} minutes). Ctrl+C to cancel.`,
  ],
  approveUrlHadCode: ['(Ignored a code in the approval URL; showing the plain page address.)'],

  // 4.6, while waiting
  teamFullWaiting: (team, limit) => [
    '',
    `${ascii(team ?? 'This team', 40)} already has ${limit ?? 'the maximum'} local servers connected,`,
    'the limit for a team.',
    '',
    'Remove one on the approval page to continue. Still waiting...',
  ],

  // 4.2
  approved: ({ approvedBy, name, destination, team, roles, tools }) => [
    '',
    approvedBy ? `Approved by ${ascii(approvedBy, 50)}.` : 'Approved.',
    '',
    ...facts([
      ['Name', name ? ascii(name, 56) : null],
      ['Goes to', goesTo(destination, team)],
      ['For', roles?.length ? ascii(roles.join(', '), 60) : null],
      ['Tools', tools ?? null],
    ]),
    '',
  ],
  // 4.2, before anything is saved: the person at the computer confirms who approved it
  confirm: ({ approverLogin, destination, team }) => [
    '',
    'Approved in OLaunch:',
    '',
    ...lay('  Account  ', exact(approverLogin, { spaces: true }), '', ' '.repeat(11)),
    ...(goesToExact(destination, team) ? lay('  Goes to  ', goesToExact(destination, team), '', ' '.repeat(11)) : []),
    '',
    "This account can call your local server. Connect only if it's yours",
    'or someone you trust. Any other answer disconnects it in OLaunch.',
    '',
  ],
  confirmAsk: 'Type y and press Enter to connect: ',
  wrongApprover: (approverLogin) => [
    '',
    ...lay('Approved in OLaunch by ', exact(approverLogin, { spaces: true }), ", which doesn't match --approver."), // voice-ok: one sentence split into lay()'s parts
  ],
  unshowableApprover: [
    '',
    'OLaunch returned an approving account name with unreadable characters,',
    'so the relay refused it and nothing connected. Check who approved.',
  ],
  declined: [
    '',
    'Not connected. OLaunch disconnected this server.', // voice-ok: terminal ending status
    'Run the command again for a new code.',
  ],
  declineNotTold: (destination, team) => [
    '',
    "Not connected. Couldn't reach OLaunch to cancel the approval.", // voice-ok: terminal ending status
    ...lay('Disconnect the server in OLaunch under ', goesToExact(destination, team) ?? 'My Account > AI tools', '.'),
  ],
  connected: (first) => [
    'Connected. Serving while this window stays open. Ctrl+C to stop.',
    ...(first ? ['Run the same command next time to reconnect automatically.'] : []),
    '',
  ],

  // 4.3: one line a call
  callLine: ({ time, tool, caller, outcome, ms }) => {
    const took = `${(ms / 1000).toFixed(1)} s`.padStart(6);
    const cols = [time, ascii(tool, 22).padEnd(Math.max(15, Math.min(22, ascii(tool, 22).length)))];
    if (caller) cols.push(ascii(caller, 18).padEnd(14));
    cols.push(outcome.padEnd(7), took);
    return [cols.join('  ').trimEnd()];
  },
  callOutcome: (outcome) => ({ ok: 'ok', rpc_error: 'failed', tool_error: 'failed', notification: 'ok' }[outcome] ?? outcome.replace(/_/g, ' ')),

  // 4.4: the local server
  stdioStopped: (time, exitCode, lastLines) => [
    `${time}  The local MCP server stopped${exitCode === null || exitCode === undefined ? '' : ` (exit code ${exitCode})`}.${lastLines.length ? ' Last output:' : ''}`,
    ...(lastLines.length ? ['', ...lastLines.map((l) => `         ${ascii(l, 63)}`), ''] : []),
  ],
  stdioNotFound: (time, word) => [`${time}  Can't start the MCP server: "${ascii(word, 60)}" was not found.`],
  stdioOther: (time, why) => [`${time}  The local MCP server failed to start (${why}).`],
  restartFirst: (time, ms) => [`${time}  Restarting in ${seconds(ms)}...`],
  restartAgain: (time, ms) => [`${time}  Stopped again. Restarting in ${seconds(ms)}...`],
  restartSteady: (time, ms) => [
    `${time}  Still stopping. Retrying every ${seconds(ms)}.`,
    under('OLaunch shows this server as "Local server down".'),
    under('Fix the server, or press Ctrl+C and run the command again.'),
    '',
  ],
  stdioBack: (time) => [`${time}  The local MCP server is back. Serving.`],
  httpNoAnswer: (time, url, why, ms) => [
    `${time}  No answer from ${ascii(url, 50)} (${why}).`,
    under(`Check it is running. Retrying every ${seconds(ms)}.`),
    under('OLaunch shows this server as "Local server down".'),
    '',
  ],
  httpBack: (time, url) => [`${time}  ${ascii(url, 50)} is answering again. Serving.`],

  // 4.4, it never started (exit 2)
  neverStartedNotFound: (word) => [`Can't start the MCP server: "${ascii(word, 60)}" was not found on this computer.`],
  neverStartedExited: (exitCode, lastLines) => [
    `Can't start the MCP server: it exited${exitCode === null || exitCode === undefined ? '' : ` (exit code ${exitCode})`} before answering.`,
    ...(lastLines.length ? ['Last output:', '', ...lastLines.map((l) => `  ${ascii(l, 68)}`)] : []),
  ],
  neverStartedOther: (why) => [`Can't start the MCP server: ${why}.`],
  neverStartedHttp: (url, why) => [`Can't reach the MCP server at ${ascii(url, 40)} (${why}).`],
  neverStartedNext: (http) => [
    '',
    http ? 'Check the server is running, then run this command again.' : 'Check the command after --, then run it again.',
    'Nothing was connected.', // voice-ok: terminal safety confirmation
  ],

  // 4.5
  removedRunning: (time) => [
    `${time}  This server was disconnected in OLaunch, so the relay stopped.`,
    '',
    'Run the same command again to reconnect with a new code.',
  ],

  // 4.6 and 4.7: endings
  denied: ['', 'Not connected. The request was denied in OLaunch.'], // voice-ok: terminal ending status
  expired: ['', 'Not connected. The code expired before approval.', 'Run the command again for a new code.'], // voice-ok: terminal ending status
  claimed: ['', 'Not connected. That code was already used.', 'Run the command again for a new code.'], // voice-ok: terminal ending status
  otherEnd: ['', 'Not connected. OLaunch closed the request.', 'Run the command again for a new code.'], // voice-ok: terminal ending status
  teamFullEnd: (team, limit) => [
    '',
    `Not connected. ${ascii(team ?? 'This team', 40)} already has ${limit ?? 'the maximum'} local`,
    'servers connected, the limit for a team.',
    '',
    'Remove one under MCP Gateway > MCP servers, then run this command',
    'again. Nothing was changed.', // voice-ok: terminal safety confirmation
  ],
  unreachable: (host) => [
    `Can't reach OLaunch (${ascii(host, 40)}). Check your internet`,
    'connection, then run the command again.',
  ],
  lost: (time) => [`${time}  Lost connection to OLaunch. Reconnecting...`],
  cantReachHub: (time) => [`${time}  Can't reach OLaunch yet. Retrying...`],
  connectedAgain: (time) => [`${time}  Reconnected. Serving.`],
  notKnownYet: (time) => [`${time}  Waiting for OLaunch to register this server. Retrying...`],
  replaced: (time) => [
    `${time}  Connected from another window with the same key, so this`,
    under('session was disconnected. Retrying...'),
  ],
  stopped: (name) => [
    '',
    `Stopped. OLaunch shows ${ascii(name, 30)} as "Offline" until you run`,
    'the command again to reconnect automatically.',
  ],

  // A local failure's words, from its {kind, exitCode?, status?}
  reason: (why) => {
    switch (why?.kind) {
      case 'refused': return 'connection refused';
      case 'no_answer': return 'timed out waiting for initialize';
      case 'bad_answer': return 'unexpected non-MCP response';
      case 'redirect': return 'server returned a redirect, which the relay refuses';
      case 'http': return `HTTP ${why.status}`;
      case 'exited': return why.exitCode === null || why.exitCode === undefined ? 'process exited' : `process exited with code ${why.exitCode}`;
      case 'not_found': return 'command not found'; // voice-ok: standard OS error phrase
      case 'bad_arg': return 'invalid argument for a Windows .cmd or .bat command';
      case 'not_loopback': return 'address must be on this computer';
      default: return 'unreachable';
    }
  },

  why: {
    refused: 'connection refused',
    noAnswer: 'timed out waiting for initialize',
    badAnswer: 'unexpected non-MCP response',
    redirect: 'server returned a redirect, which the relay refuses',
    http: (status) => `HTTP ${status}`,
    error: 'unreachable',
    exited: (code) => (code === null || code === undefined ? 'process exited' : `process exited with code ${code}`),
    notFound: 'command not found', // voice-ok: standard OS error phrase
    network: 'network error',
    handshake: 'handshake failed',
    heartbeat: 'missed heartbeat from OLaunch',
    protocol: 'unrecognised message from OLaunch',
    shutdown: 'OLaunch is restarting',
    wrongRegion: 'hub serves a different region',
    wrongHub: 'hub differs from the approved hub',
    closeCode: (code) => `code ${code}`,
  },

  err: {
    badArgs: (detail) => [detail, 'Run with --help for usage.'],
    approverNeeded: [
      'Not connected. When running without a terminal, pass the OLaunch', // voice-ok: terminal ending status
      'login or email allowed to approve this server:',
      '',
      '  --approver <login>',
    ],
    badApprover: 'Pass an OLaunch login or email with --approver (up to 128 characters).',
    noTarget: 'Specify an MCP server: a command after --, or --url http://127.0.0.1:PORT/mcp.',
    bothTargets: 'Use either --url or a command after --.',
    badName: 'Name must be 1 to 40 letters, digits, - or _, starting with a letter or digit.',
    urlNotLoopback: 'The --url must be on this computer: http://127.0.0.1:PORT/... or http://[::1]:PORT/...',
    urlBad: 'The --url must be a valid http:// address.',
    urlUserinfo: 'Remove the username and password from --url.',
    targetChanged: (name) => [
      `Not connected. "${name}" is already set up for a different command`,
      'or address. Run with --reenrol to approve a new target in OLaunch,',
      'or choose another --name.',
    ],
    baseChanged: (name) => [
      `Not connected. "${name}" is set up for another OLaunch address.`,
      'Run with --reenrol to set it up again.',
    ],
    baseInsecure: 'OLaunch address must use https://. Use --insecure-dev to allow http:// on a loopback or dev host.',
    hubInsecure: 'OLaunch returned a non-wss:// hub address, so setup stopped without saving.',
    hubBad: 'OLaunch returned an unusable hub address, so setup stopped without saving.',
    accountBad: 'OLaunch returned an unusable account address, so setup stopped without saving.',
    hqRefused: (status) => `OLaunch refused the request (HTTP ${status}), so setup stopped.`,
    hqBusy: 'OLaunch is busy. Try again in a minute.',
    hqUnreadable: 'OLaunch returned an unreadable response. Try again shortly.',
    updateRequired: 'This version of the relay is out of date. Run the command again with the version shown in OLaunch.',
    hqRedirect: 'OLaunch returned a redirect, which the relay refuses to follow. Check --base.',
    insecurePerms: (p, fix) => [`${p} is readable or writable by other users, so the relay stopped.`, 'Fix the permissions with:', '', `  ${fix}`],
    notOwner: (p) => `${p} is owned by another user, so the relay stopped.`,
    symlink: (p) => `${p} is a symbolic link, so the relay stopped.`,
    aclCheckFailed: (p) => `Could not verify permissions on ${p}, so the relay stopped.`,
    aclFixFailed: (p) => `Could not lock down permissions on ${p}, so the relay stopped.`,
    corrupt: (p) => `${p} is damaged. Run with --reenrol to set the relay up again.`,
    locked: (name, pid) => `"${name}" is already running on this computer (process ${pid}).`,
    noConfig: (name) => `Relay "${name}" is not set up on this computer yet. Pass a command after --, or --url.`,
    windowsArg: 'Arguments to a Windows .cmd or .bat command must exclude " and line breaks.',
    nodeTooOld: (v) => `Node.js 22 or later is required; found ${v}.`,
    internal: 'Something went wrong inside the relay.',
  },
};

// A message is a string or a list of lines; this makes it lines.
export const lines = (message) => (Array.isArray(message) ? message : [message]);
