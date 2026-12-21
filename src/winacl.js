// Windows: who may read or change the relay's folder and files. The check reads the ACL with
// SIDs (never account names, which Windows translates per language) through Windows PowerShell,
// and refuses any allow entry for another account. The fix is icacls with SIDs (*S-1-...), so
// it works on any language of Windows.

import { spawnSync } from 'node:child_process';
import path from 'node:path';

export const SYSTEM_SID = 'S-1-5-18';
export const ADMINS_SID = 'S-1-5-32-544';

// Rights another account may hold without being able to read or change anything: SYNCHRONIZE,
// READ_CONTROL (read the ACL itself), ReadAttributes, ReadExtendedAttributes.
const HARMLESS = 0x100000 | 0x20000 | 0x80 | 0x8;
const INHERIT_ONLY = 2;

const SCRIPT = `
$ErrorActionPreference = 'Stop'
$sidType = [System.Security.Principal.SecurityIdentifier]
'USER ' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($p in ($env:OLAUNCH_RELAY_ACL_PATHS -split '\\|')) {
  if ($p -eq '') { continue }
  if ([System.IO.Directory]::Exists($p)) { $acl = [System.IO.Directory]::GetAccessControl($p) }
  else { $acl = [System.IO.File]::GetAccessControl($p) }
  'PATH ' + $p
  'OWNER ' + $acl.GetOwner($sidType).Value
  foreach ($r in $acl.GetAccessRules($true, $true, $sidType)) {
    'ACE ' + $r.IdentityReference.Value + '|' + $r.AccessControlType + '|' + $r.FileSystemRights.value__ + '|' + $r.PropagationFlags.value__
  }
}
`;

function system32(file) {
  const root = process.env.SystemRoot || process.env.SYSTEMROOT || 'C:\\Windows';
  return path.win32.join(root, 'System32', file);
}

// The environment for Windows PowerShell 5.1. A PSModulePath inherited from PowerShell 7 points
// 5.1 at modules it can't load, so it is left out and 5.1 uses its own default.
export function windowsPowerShellEnv(extra = {}, env = process.env) {
  const out = {};
  for (const [key, value] of Object.entries(env)) {
    if (key.toUpperCase() !== 'PSMODULEPATH') out[key] = value;
  }
  return { ...out, ...extra };
}

// Parses the script's output into {userSid, paths: {path: {owner, aces: [{sid, allow, rights, inheritOnly}]}}}.
export function parseAclReport(text) {
  const report = { userSid: null, paths: {} };
  let current = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith('USER ')) report.userSid = line.slice(5).trim();
    else if (line.startsWith('PATH ')) {
      current = { owner: null, aces: [] };
      report.paths[line.slice(5)] = current;
    } else if (line.startsWith('OWNER ') && current) current.owner = line.slice(6).trim();
    else if (line.startsWith('ACE ') && current) {
      const [sid, type, rights, propagation] = line.slice(4).split('|');
      current.aces.push({
        sid,
        allow: type === 'Allow',
        rights: Number(rights) >>> 0,
        inheritOnly: (Number(propagation) & INHERIT_ONLY) !== 0,
      });
    }
  }
  return report;
}

// The SIDs, other than the user, SYSTEM and Administrators, that may read or change `entry`.
export function aclProblems(entry, userSid) {
  const trusted = new Set([userSid, SYSTEM_SID, ADMINS_SID]);
  const problems = [];
  if (!entry || !userSid) return ['unknown'];
  if (!trusted.has(entry.owner)) problems.push(entry.owner ?? 'unknown owner');
  for (const ace of entry.aces) {
    if (!ace.allow || ace.inheritOnly || trusted.has(ace.sid)) continue;
    if ((ace.rights & ~HARMLESS) !== 0) problems.push(ace.sid);
  }
  return problems;
}

export function readAcls(paths, run = spawnSync) {
  const result = run(system32('WindowsPowerShell\\v1.0\\powershell.exe'), [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-EncodedCommand', Buffer.from(SCRIPT, 'utf16le').toString('base64'),
  ], {
    env: windowsPowerShellEnv({ OLAUNCH_RELAY_ACL_PATHS: paths.join('|') }),
    encoding: 'utf8',
    windowsHide: true,
    timeout: 30000,
  });
  if (result.status !== 0 || typeof result.stdout !== 'string') return null;
  return parseAclReport(result.stdout);
}

export function lockdownArgs(dir, userSid) {
  return [dir, '/inheritance:r', '/grant:r', `*${userSid}:(OI)(CI)F`, `*${SYSTEM_SID}:(OI)(CI)F`, `*${ADMINS_SID}:(OI)(CI)F`];
}

// The command a person runs to make `dir` private to them (shown when the check fails).
export function lockdownCommand(dir, userSid = '<your SID>') {
  return `icacls "${dir}" /inheritance:r /grant:r *${userSid}:(OI)(CI)F *${SYSTEM_SID}:(OI)(CI)F *${ADMINS_SID}:(OI)(CI)F /T`;
}

export function lockdown(dir, userSid, run = spawnSync) {
  const result = run(system32('icacls.exe'), lockdownArgs(dir, userSid), { windowsHide: true, encoding: 'utf8', timeout: 30000 });
  return result.status === 0;
}
