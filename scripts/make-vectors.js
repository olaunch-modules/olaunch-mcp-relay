// Writes test/vectors/relay_vectors.json: the bytes the relay signs and sends, from fixed seeds,
// for OLaunch's Python side to reproduce byte for byte (scripts/check_vectors.py does).
// Run after a change to the wire: node scripts/make-vectors.js

import fs from 'node:fs';
import { canonicalBytes } from '../src/canonical.js';
import { keyFromSeed, publicJwk, thumbprint, fingerprint, sign, b64url, compactJws, sha256hex } from '../src/keys.js';
import { helloSigningInput, helloFrame, pollPayload, pollJwsHeader, declineJwsHeader } from '../src/protocol.js';
import { toolsHash } from '../src/local/session.js';

const seed = (hex) => Buffer.from(hex, 'hex');
const SEED_A = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const SEED_B = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00';

const canonicalValues = [
  ['flat object, keys out of order', { b: 1, a: 'x', c: true, d: null, e: false }],
  ['nested objects and arrays', { z: [3, 2, 1, { y: 'b', x: 'a' }], a: { d: [], c: {} } }],
  ['integers', { zero: 0, neg: -42, big: 9007199254740991, small: -9007199254740991 }],
  ['escapes Python and JSON.stringify share', { s: 'quote " backslash \\ slash / nl \n cr \r tab \t bs \b ff \f nul \u0000 us \u001f del \u007f' }],
  ['non-ASCII written as UTF-8, not \\u escapes', { s: 'café 日本     😀' }],
  // U+FB01 sorts before U+1F600 by code point, after it by UTF-16 unit (0xFB01 > 0xD83D)
  ['keys sorted by code point, not UTF-16 unit', { 'ﬁ': 1, '😀': 2, a: 3, Z: 4, é: 5 }],
  ['empty', {}],
];

const challenge = (nonce, hub = 'server-tools-au-1', region = 'au') => ({ type: 'challenge', nonce, hub, region, protocol: 1 });

const helloCases = [
  {
    name: 'a stdio relay',
    seed: SEED_A,
    challenge: challenge('w9R-XeSgXWX3UU5-Binp7UIsd7O7OLalWen7_W4Yv7w'),
    fields: { relay_uid: 'rl_AAAAAAAAAAAAAAAAAAAAAA', ts: 1766275200, client_version: '0.1.0', target_kind: 'stdio' },
  },
  {
    name: 'an http relay on another hub',
    seed: SEED_B,
    challenge: challenge('AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA', 'server-tools-uk-2', 'uk'),
    fields: { relay_uid: 'rl_Zz9-_0123456789abcdefg', ts: 1766275261, client_version: '1.2.3-qa.1', target_kind: 'http' },
  },
];

const out = {
  description: 'G27 MCP relay test vectors. Canonical JSON is C1 3.2: Python json.dumps(sort_keys=True, '
    + 'separators=(",", ":"), ensure_ascii=False, allow_nan=False) as UTF-8. Keys are Ed25519 from test seeds '
    + '(never use them for anything else). kid is the RFC 7638 thumbprint. sig and JWS signatures are '
    + 'unpadded base64url Ed25519.',
  canonical_cases: canonicalValues.map(([name, value]) => {
    const bytes = canonicalBytes(value);
    return { name, value, canonical_b64: bytes.toString('base64'), sha256: sha256hex(bytes) };
  }),
  hello_cases: helloCases.map((c) => {
    const key = keyFromSeed(seed(c.seed));
    const jwk = publicJwk(key);
    const kid = thumbprint(jwk);
    const fields = { ...c.fields, kid };
    const input = helloSigningInput(c.challenge, fields);
    const sig = b64url(sign(key, input));
    return {
      name: c.name,
      test_seed_hex: c.seed,
      jwk,
      kid,
      // what the terminal and the approve page show: SHA-256 of the raw public key, first 48 bits
      fingerprint: fingerprint(jwk),
      challenge: c.challenge,
      signing_input_object: JSON.parse(input.toString('utf8')),
      canonical_bytes_b64: input.toString('base64'),
      canonical_sha256: sha256hex(input),
      sig,
      hello: helloFrame(fields, sig),
    };
  }),
  poll_jws_cases: [
    {
      name: 'a poll',
      test_seed_hex: SEED_A,
      header: null,
      payload: pollPayload({ requestId: 'rq_0123456789', pollSecret: 'ps_abcdefghijklmnopqrstuvwxyz012345', ts: 1766275203 }),
    },
  ].map((c) => {
    const key = keyFromSeed(seed(c.test_seed_hex));
    const kid = thumbprint(publicJwk(key));
    const header = pollJwsHeader(kid);
    return { ...c, header, jws: compactJws(key, header, c.payload) };
  }),
  // the decline (G27 10.2a): the poll's payload under its own typ
  decline_jws_cases: [
    {
      name: 'a decline',
      test_seed_hex: SEED_A,
      header: null,
      payload: pollPayload({ requestId: 'rq_0123456789', pollSecret: 'ps_abcdefghijklmnopqrstuvwxyz012345', ts: 1766275203 }),
    },
  ].map((c) => {
    const key = keyFromSeed(seed(c.test_seed_hex));
    const kid = thumbprint(publicJwk(key));
    const header = declineJwsHeader(kid);
    return { ...c, header, jws: compactJws(key, header, c.payload) };
  }),
  tools_hash_cases: [
    {
      name: 'two tools (integers only, so Python reproduces it)',
      tools: [
        { name: 'echo', description: 'Echo the text back', inputSchema: { type: 'object', properties: { text: { type: 'string', maxLength: 1000 } }, required: ['text'] } },
        { name: 'add', inputSchema: { type: 'object', properties: { a: { type: 'integer' }, b: { type: 'integer' } } } },
      ],
    },
  ].map((c) => ({ ...c, tools_hash: toolsHash(c.tools) })),
};

fs.writeFileSync(new URL('../test/vectors/relay_vectors.json', import.meta.url), `${JSON.stringify(out, null, 1)}\n`);
console.log('wrote test/vectors/relay_vectors.json');
