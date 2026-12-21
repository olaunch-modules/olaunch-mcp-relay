// The wire shapes of G27 (MCP relay), as S0 am. 152 ruled them: the enrolment requests to HQ
// (section 5), the hub handshake (6.1) and the hub <-> relay frames (7). Every name, path, pattern
// and limit the relay shares with OLaunch's servers is in this file, so a later ruling is an edit
// here. Each frame's key set is closed: a frame with a key or type not listed is a protocol error.

import { canonicalBytes } from './canonical.js';

export const PROTOCOL = 1;
export const SUBPROTOCOL = 'olaunch-mcp-relay.1';
export const CONNECT_PATH = '/v1/relay/connect';

export const ENROL_REQUESTS_PATH = '/mcp-relay/v1/requests';
export const enrolPollPath = (requestId) => `${ENROL_REQUESTS_PATH}/${encodeURIComponent(requestId)}/poll`;
export const enrolDeclinePath = (requestId) => `${ENROL_REQUESTS_PATH}/${encodeURIComponent(requestId)}/decline`;
export const APPROVE_PAGE_PATH = '/my/mcp-relay';
export const POLL_INTERVAL_MS = 3000;
export const POLL_JWS_TYP = 'olaunch-mcp-relay-poll';
export const DECLINE_JWS_TYP = 'olaunch-mcp-relay-decline';
export const ENROL_EXPIRES_MAX_S = 600;
// enrol_request's confirms (G27 10.1): this command confirms the approving account before it
// connects. HQ refuses an enrolment without it (426 update_required).
export const CONFIRMS = 1;

export const MAX_FRAME_BYTES = 1024 * 1024;
export const MAX_IN_FLIGHT = 8;
export const MAX_DEADLINE_MS = 90000;
export const HEARTBEAT_SECONDS = 25;
export const NO_PING_MS = 90000;
export const CHALLENGE_TIMEOUT_MS = 10000;
export const WELCOME_TIMEOUT_MS = 30000;
// time kept back from a call's deadline to answer in (G24's agent keeps 0.5 s)
export const ANSWER_MARGIN_MS = 500;

export const BACKOFF_START_MS = 1000;
export const BACKOFF_MAX_MS = 300000;

export const CLOSE = Object.freeze({
  NORMAL: 1000,
  GOING_AWAY: 1001,
  SHUTDOWN: 4000,
  HANDSHAKE: 4001,
  REVOKED: 4003,
  UNKNOWN: 4004,
  REPLACED: 4008,
  PROTOCOL: 4009,
  HEARTBEAT: 4011,
});

export const ERROR_CODES = Object.freeze(['local_down', 'deadline', 'too_large', 'bad_answer', 'busy']);
export const TARGET_KINDS = Object.freeze(['stdio', 'http']);

export const RE = Object.freeze({
  uuid4: /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  // 32 bytes as unpadded base64url (a nonce, or a sha256 such as an RFC 7638 thumbprint)
  b64url32: /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/,
  // 64 bytes as unpadded base64url (an Ed25519 signature)
  b64url64: /^[A-Za-z0-9_-]{85}[AQgw]$/,
  hub: /^[A-Za-z0-9_.:-]{1,128}$/,
  region: /^[a-z][a-z0-9]{1,7}$/,
  relayUid: /^rl_[A-Za-z0-9_-]{22}$/,
  // Crockford base32: no I, L, O or U
  code: /^[0-9A-HJKMNP-TV-Z]{8}$/,
  requestId: /^[A-Za-z0-9_-]{1,128}$/,
  pollSecret: /^[A-Za-z0-9_.~-]{16,256}$/,
  version: /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]{1,32})?$/,
  sha256hex: /^[0-9a-f]{64}$/,
});

export class ProtocolError extends Error {
  // The message names the rule a frame broke, never the frame's content.
  constructor(rule) {
    super(rule);
    this.name = 'ProtocolError';
  }
}

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isInt = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;

function closedKeys(frame, required, optional = []) {
  for (const key of required) {
    if (!Object.hasOwn(frame, key)) throw new ProtocolError(`missing ${key}`);
  }
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(frame)) {
    if (!allowed.has(key)) throw new ProtocolError('unknown key');
  }
}

// One JSON-RPC 2.0 request or notification, as a call frame carries it. No batches.
export function isJsonRpcRequest(message) {
  if (!isObject(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string') return false;
  if (message.method.length === 0 || message.method.length > 256) return false;
  for (const key of Object.keys(message)) {
    if (!['jsonrpc', 'id', 'method', 'params'].includes(key)) return false;
  }
  if (Object.hasOwn(message, 'id') && !isJsonRpcId(message.id)) return false;
  if (Object.hasOwn(message, 'params') && !(isObject(message.params) || Array.isArray(message.params))) return false;
  return true;
}

export function isJsonRpcId(id) {
  return (typeof id === 'string' && id.length <= 256) || Number.isSafeInteger(id);
}

// A JSON-RPC 2.0 response: exactly one of result or error.
export function isJsonRpcResponse(message) {
  if (!isObject(message) || message.jsonrpc !== '2.0' || !Object.hasOwn(message, 'id')) return false;
  const hasResult = Object.hasOwn(message, 'result');
  const hasError = Object.hasOwn(message, 'error');
  if (hasResult === hasError) return false;
  for (const key of Object.keys(message)) {
    if (!['jsonrpc', 'id', 'result', 'error'].includes(key)) return false;
  }
  if (hasError) {
    const e = message.error;
    if (!isObject(e) || !Number.isSafeInteger(e.code) || typeof e.message !== 'string') return false;
  }
  return message.id === null || isJsonRpcId(message.id);
}

const HUB_FRAMES = {
  challenge(f) {
    closedKeys(f, ['type', 'nonce', 'hub', 'region', 'protocol']);
    if (typeof f.nonce !== 'string' || !RE.b64url32.test(f.nonce)) throw new ProtocolError('bad nonce');
    if (typeof f.hub !== 'string' || !RE.hub.test(f.hub)) throw new ProtocolError('bad hub');
    if (typeof f.region !== 'string' || !RE.region.test(f.region)) throw new ProtocolError('bad region');
    if (f.protocol !== PROTOCOL) throw new ProtocolError('bad protocol');
  },
  // G24 4.2 step 4's welcome, carried over by 6.1 ("G24's scheme"): optional, see hub.js
  welcome(f) {
    closedKeys(f, ['type', 'relay_uid', 'heartbeat_seconds']);
    if (typeof f.relay_uid !== 'string' || !RE.relayUid.test(f.relay_uid)) throw new ProtocolError('bad relay_uid');
    if (f.heartbeat_seconds !== HEARTBEAT_SECONDS) throw new ProtocolError('bad heartbeat_seconds');
  },
  ping(f) {
    closedKeys(f, ['type', 'seq']);
    if (!isInt(f.seq, 0, 2147483647)) throw new ProtocolError('bad seq');
  },
  // caller: who called, for the person's call lines only; it never reaches the local server
  call(f) {
    closedKeys(f, ['type', 'id', 'message', 'deadline_ms'], ['caller']);
    if (Object.hasOwn(f, 'caller') && (typeof f.caller !== 'string' || f.caller.length > 128)) throw new ProtocolError('bad caller');
    if (typeof f.id !== 'string' || !RE.uuid4.test(f.id)) throw new ProtocolError('bad id');
    if (!isJsonRpcRequest(f.message)) throw new ProtocolError('bad message');
    if (!isInt(f.deadline_ms, 1, MAX_DEADLINE_MS)) throw new ProtocolError('bad deadline_ms');
  },
  cancel(f) {
    closedKeys(f, ['type', 'id']);
    if (typeof f.id !== 'string' || !RE.uuid4.test(f.id)) throw new ProtocolError('bad id');
  },
  // G24 4.5's bye before close 4003
  bye(f) {
    closedKeys(f, ['type', 'reason']);
    if (f.reason !== 'revoked') throw new ProtocolError('bad reason');
  },
};

export const HUB_FRAME_TYPES = Object.freeze(Object.keys(HUB_FRAMES));

function parseJsonObject(text) {
  if (typeof text !== 'string') throw new ProtocolError('not a text frame');
  if (Buffer.byteLength(text, 'utf8') > MAX_FRAME_BYTES) throw new ProtocolError('over the frame limit');
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new ProtocolError('not JSON');
  }
  if (!isObject(value)) throw new ProtocolError('not an object');
  return value;
}

// A frame from the hub: its object, or ProtocolError. An unknown type is a ProtocolError, which
// closes the connection (am. 152 rider (h)).
export function parseHubFrame(text) {
  const frame = parseJsonObject(text);
  const check = Object.hasOwn(HUB_FRAMES, frame.type) ? HUB_FRAMES[frame.type] : null;
  if (!check) throw new ProtocolError('unknown frame type');
  check(frame);
  return frame;
}

// The bytes a hello signs (6.1): the canonical JSON of the challenge's nonce, hub and region with
// the hello's relay_uid, kid, ts, client_version and target_kind.
export function helloSigningInput(challenge, fields) {
  return canonicalBytes({
    relay_uid: fields.relay_uid,
    kid: fields.kid,
    nonce: challenge.nonce,
    hub: challenge.hub,
    region: challenge.region,
    ts: fields.ts,
    client_version: fields.client_version,
    target_kind: fields.target_kind,
  });
}

export function helloFrame(fields, sig) {
  return {
    type: 'hello',
    protocol: PROTOCOL,
    relay_uid: fields.relay_uid,
    kid: fields.kid,
    ts: fields.ts,
    client_version: fields.client_version,
    target_kind: fields.target_kind,
    sig,
  };
}

export const pongFrame = (seq) => ({ type: 'pong', seq });
export const resultFrame = (id, message) => ({ type: 'result', id, message });
export const errorFrame = (id, code) => ({ type: 'error', id, code });
export const statusFrame = (local, toolsHash) => ({ type: 'status', local, tools_hash: toolsHash });

// Checks a frame the relay is about to send, as G24's agent does, so a relay bug never puts an
// off-contract frame on the wire.
export function checkRelayFrame(f) {
  if (!isObject(f)) throw new ProtocolError('not an object');
  switch (f.type) {
    case 'hello':
      closedKeys(f, ['type', 'protocol', 'relay_uid', 'kid', 'ts', 'client_version', 'target_kind', 'sig']);
      if (f.protocol !== PROTOCOL || !RE.relayUid.test(f.relay_uid) || !RE.b64url32.test(f.kid)) {
        throw new ProtocolError('bad hello');
      }
      if (!isInt(f.ts, 0, 2 ** 40) || !RE.version.test(f.client_version) || !TARGET_KINDS.includes(f.target_kind)) {
        throw new ProtocolError('bad hello');
      }
      if (!RE.b64url64.test(f.sig)) throw new ProtocolError('bad sig');
      return;
    case 'pong':
      closedKeys(f, ['type', 'seq']);
      if (!isInt(f.seq, 0, 2147483647)) throw new ProtocolError('bad seq');
      return;
    case 'result':
      closedKeys(f, ['type', 'id', 'message']);
      if (!RE.uuid4.test(f.id)) throw new ProtocolError('bad id');
      if (f.message !== null && !isJsonRpcResponse(f.message)) throw new ProtocolError('bad message');
      return;
    case 'error':
      closedKeys(f, ['type', 'id', 'code']);
      if (!RE.uuid4.test(f.id) || !ERROR_CODES.includes(f.code)) throw new ProtocolError('bad error');
      return;
    case 'status':
      closedKeys(f, ['type', 'local', 'tools_hash']);
      if (!['up', 'down'].includes(f.local)) throw new ProtocolError('bad local');
      if (f.tools_hash !== null && !RE.sha256hex.test(f.tools_hash)) throw new ProtocolError('bad tools_hash');
      return;
    default:
      throw new ProtocolError('unknown frame type');
  }
}

// ---- Enrolment (section 5) ----

// approver_login only when --approver names the account (G27 10.1): HQ then refuses any other.
export function enrolRequestBody({ jwk, name, machineName, targetKind, targetLabel, clientVersion, approverLogin = null }) {
  return {
    jwk,
    name,
    machine_name: machineName,
    target_kind: targetKind,
    target_label: targetLabel,
    client_version: clientVersion,
    confirms: CONFIRMS,
    ...(approverLogin ? { approver_login: approverLogin } : {}),
  };
}

// --approver: a login or an email as HQ's label pattern allows it (no controls, no space at
// either end), at most 128 characters.
export const APPROVER_RE = /^[^\u0000-\u001f\u007f\s](?:[^\u0000-\u001f\u007f]{0,126}[^\u0000-\u001f\u007f\s])?$/u;
// The same account, as HQ compares it: case-insensitive.
export const sameLogin = (a, b) => typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();

// HQ's answer to the enrolment request; throws ProtocolError when it is off-contract.
export function parseEnrolAnswer(answer) {
  if (!isObject(answer)) throw new ProtocolError('not an object');
  const { request_id: requestId, poll_secret: pollSecret, approve_url: approveUrl, expires_in: expiresIn } = answer;
  if (typeof requestId !== 'string' || !RE.requestId.test(requestId)) throw new ProtocolError('bad request_id');
  if (typeof pollSecret !== 'string' || !RE.pollSecret.test(pollSecret)) throw new ProtocolError('bad poll_secret');
  const code = typeof answer.code === 'string' ? answer.code.replace(/-/g, '').toUpperCase() : '';
  if (!RE.code.test(code)) throw new ProtocolError('bad code');
  if (typeof approveUrl !== 'string' || approveUrl.length > 2048) throw new ProtocolError('bad approve_url');
  if (!isInt(expiresIn, 1, ENROL_EXPIRES_MAX_S)) throw new ProtocolError('bad expires_in');
  return { requestId, pollSecret, code, approveUrl, expiresIn };
}

export const formatCode = (code) => `${code.slice(0, 4)}-${code.slice(4)}`;

// The poll's payload, signed as a compact JWS with the relay's key (alg EdDSA).
export const pollPayload = ({ requestId, pollSecret, ts }) => ({ request_id: requestId, poll_secret: pollSecret, ts });
export const pollJwsHeader = (kid) => ({ alg: 'EdDSA', kid, typ: POLL_JWS_TYP });
export const pollRequestBody = (jws) => ({ jws });
// The decline (G27 10.2a): the poll's payload, signed with its own typ, so neither proof works
// as the other.
export const declineJwsHeader = (kid) => ({ alg: 'EdDSA', kid, typ: DECLINE_JWS_TYP });

// Why a request ended. A reason the relay doesn't know is shown as a plain "not connected".
export const END_REASONS = Object.freeze(['denied', 'expired', 'team_full', 'claimed']);
export const DESTINATIONS = Object.freeze(['account', 'gateway']);

const optString = (v, max) => (typeof v === 'string' && v.length <= max ? v : null);
const optInt = (v) => (isInt(v, 1, 1000000) ? v : null);

// A poll answer, one of:
//   {state: 'approved', relayUid, region, hubUrl, accountUrl, name, destination, team, roles, approvedBy,
//    approverLogin}
//   {state: 'pending', reason: null | 'team_full', team, limit}
//   {state: 'ended', reason: 'denied' | 'expired' | 'team_full' | 'claimed' | 'other', team, limit}
// HQ's words (name, team, roles, approved_by) are for display only, and nothing in them changes
// what the relay runs (rider (h)). approver_login is the account that approved, which the person
// at the computer confirms (or --approver named) before anything is saved or connected.
export function parsePollAnswer(answer) {
  if (!isObject(answer)) throw new ProtocolError('not an object');
  if (Object.hasOwn(answer, 'relay_uid')) {
    const { relay_uid: relayUid, region, hub_url: hubUrl, account_url: accountUrl } = answer;
    if (typeof relayUid !== 'string' || !RE.relayUid.test(relayUid)) throw new ProtocolError('bad relay_uid');
    if (typeof region !== 'string' || !RE.region.test(region)) throw new ProtocolError('bad region');
    if (typeof hubUrl !== 'string' || hubUrl.length > 2048) throw new ProtocolError('bad hub_url');
    if (accountUrl !== undefined && accountUrl !== null && (typeof accountUrl !== 'string' || accountUrl.length > 2048)) {
      throw new ProtocolError('bad account_url');
    }
    const approverLogin = answer.approver_login;
    if (typeof approverLogin !== 'string' || approverLogin.length < 1 || approverLogin.length > 128) {
      throw new ProtocolError('bad approver_login');
    }
    const roles = Array.isArray(answer.roles) ? answer.roles.filter((r) => typeof r === 'string' && r.length <= 128).slice(0, 50) : [];
    return {
      state: 'approved', relayUid, region, hubUrl, accountUrl: accountUrl ?? null,
      name: optString(answer.name, 128),
      destination: DESTINATIONS.includes(answer.destination) ? answer.destination : null,
      team: optString(answer.team, 128),
      roles,
      approvedBy: optString(answer.approved_by, 128),
      approverLogin,
    };
  }
  const { state } = answer;
  let reason = Object.hasOwn(answer, 'reason') && answer.reason !== null ? answer.reason : null;
  if (reason !== null && !END_REASONS.includes(reason)) reason = 'other';
  const extra = { team: optString(answer.team, 128), limit: optInt(answer.limit) };
  if (state === 'pending') return { state: 'pending', reason: reason === 'team_full' ? 'team_full' : null, ...extra };
  if (['denied', 'expired', 'claimed', 'closed'].includes(state)) {
    return { state: 'ended', reason: reason ?? (state === 'closed' ? 'other' : state), ...extra };
  }
  throw new ProtocolError('bad state');
}
