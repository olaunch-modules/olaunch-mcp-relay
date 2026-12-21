// Enrolment (section 5): ask HQ for a code with the relay's public key, show the code and the
// address to type it at, then poll with a signed JWS until the person approves (or declines, or
// the code expires). The approve answer names the relay, its region and its hub, and the account
// that approved it. decline() tells HQ the person at the computer refused that account.

import {
  ENROL_REQUESTS_PATH, enrolPollPath, enrolDeclinePath, APPROVE_PAGE_PATH, POLL_INTERVAL_MS, ProtocolError,
  enrolRequestBody, parseEnrolAnswer, parsePollAnswer, pollPayload, pollJwsHeader, pollRequestBody, declineJwsHeader, formatCode,
} from './protocol.js';
import { compactJws } from './keys.js';
import { postJson, HqError, approveAddress, hubConnectUrl, checkAccountUrl } from './hq.js';
import { M } from './messages.js';

export class EnrolEnd extends Error {
  // reason: denied | expired | team_full | claimed | other; team and limit for team_full
  constructor(reason, { team = null, limit = null } = {}) {
    super(reason);
    this.reason = reason;
    this.team = team;
    this.limit = limit;
  }
}

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function hqFailure(response) {
  // a command HQ no longer takes (G27 10.1's confirms)
  if (response.status === 426) return new HqError(M.err.updateRequired, { status: 426 });
  if (response.status === 429 || response.status === 503) {
    return new HqError(M.err.hqBusy, { transient: true, status: response.status, retryAfterMs: response.retryAfterMs });
  }
  return new HqError(M.err.hqRefused(response.status), { status: response.status });
}

export async function enrol({
  base, insecureDev, privateKey, jwk, kid, shownFingerprint, name, target, targetLabel, clientVersion, machineName, ui,
  approverLogin = null, pollIntervalMs = POLL_INTERVAL_MS, now = () => Date.now(), sleep = defaultSleep, post = postJson, tls,
}) {
  const userAgent = `olaunch-mcp-relay/${clientVersion}`;
  const first = await post(`${base}${ENROL_REQUESTS_PATH}`, enrolRequestBody({
    jwk, name, machineName, targetKind: target.kind, targetLabel, clientVersion, approverLogin,
  }), { userAgent, tls });
  if (first.status !== 200 && first.status !== 201) throw hqFailure(first);
  let request;
  try {
    request = parseEnrolAnswer(first.body);
  } catch (error) {
    if (error instanceof ProtocolError) throw new HqError(M.err.hqUnreadable);
    throw error;
  }
  const { address, hadCode } = approveAddress(request.approveUrl, base, request.code, APPROVE_PAGE_PATH);
  if (hadCode) ui.approveUrlHadCode();
  ui.code({
    code: formatCode(request.code), url: address, machine: machineName, fingerprint: shownFingerprint,
    minutes: Math.max(1, Math.round(request.expiresIn / 60)), expiresIn: request.expiresIn,
  });
  let saidFull = false;

  const deadline = now() + request.expiresIn * 1000 + 5000;
  let lastFull = null;
  let wait = pollIntervalMs;
  while (now() < deadline) {
    await sleep(wait);
    wait = pollIntervalMs;
    const jws = compactJws(privateKey, pollJwsHeader(kid), pollPayload({
      requestId: request.requestId, pollSecret: request.pollSecret, ts: Math.floor(now() / 1000),
    }));
    let response;
    try {
      response = await post(`${base}${enrolPollPath(request.requestId)}`, pollRequestBody(jws), { userAgent, tls });
    } catch (error) {
      if (error instanceof HqError && error.transient) continue;
      throw error;
    }
    if (response.status === 404 || response.status === 410) throw new EnrolEnd('expired', lastFull ?? {});
    if (response.status === 429 || response.status === 503) {
      wait = Math.max(pollIntervalMs, response.retryAfterMs ?? pollIntervalMs * 2);
      continue;
    }
    if (response.status !== 200) throw hqFailure(response);
    let answer;
    try {
      answer = parsePollAnswer(response.body);
    } catch (error) {
      if (error instanceof ProtocolError) throw new HqError(M.err.hqUnreadable);
      throw error;
    }
    if (answer.state === 'pending') {
      if (answer.reason === 'team_full') {
        lastFull = { team: answer.team, limit: answer.limit };
        if (!saidFull) ui.teamFullWaiting(answer.team, answer.limit);
        saidFull = true;
      }
      continue;
    }
    if (answer.state === 'ended') {
      // a code that ran out while the team was full ends as team_full (design 4.6)
      const reason = answer.reason === 'expired' && (lastFull || answer.team) ? 'team_full' : answer.reason;
      throw new EnrolEnd(reason, { team: answer.team ?? lastFull?.team, limit: answer.limit ?? lastFull?.limit });
    }
    return {
      relayUid: answer.relayUid,
      region: answer.region,
      hubUrl: hubConnectUrl(answer.hubUrl, { insecureDev }),
      accountUrl: checkAccountUrl(answer.accountUrl, { insecureDev }),
      name: answer.name,
      destination: answer.destination,
      team: answer.team,
      roles: answer.roles,
      approvedBy: answer.approvedBy,
      approverLogin: answer.approverLogin,
      requestId: request.requestId,
      pollSecret: request.pollSecret,
    };
  }
  throw new EnrolEnd(lastFull ? 'team_full' : 'expired', lastFull ?? {});
}

// Tells HQ the person at the computer refused the approval, which revokes the relay (G27 10.2a).
// True when HQ answered that it is declined; false when it couldn't be told.
export async function decline({
  base, privateKey, kid, requestId, pollSecret, clientVersion, now = () => Date.now(), post = postJson, tls,
}) {
  const jws = compactJws(privateKey, declineJwsHeader(kid), pollPayload({ requestId, pollSecret, ts: Math.floor(now() / 1000) }));
  try {
    const response = await post(`${base}${enrolDeclinePath(requestId)}`, pollRequestBody(jws), {
      userAgent: `olaunch-mcp-relay/${clientVersion}`, tls,
    });
    return response.status === 200 && response.body?.state === 'declined';
  } catch (error) {
    if (error instanceof HqError) return false;
    throw error;
  }
}
