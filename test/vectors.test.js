// Canonical JSON, keys and signatures against fixed vectors: relay_vectors.json (which
// scripts/check_vectors.py reproduces in Python), G24's own hello vector from the runner's
// catalogue, and RFC 8037's Ed25519 examples.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { canonicalBytes, canonicalJson, compareCodePoints, CanonicalError } from '../src/canonical.js';
import { keyFromSeed, publicJwk, thumbprint, fingerprint, sign, b64url, compactJws, verifyCompactJws, sha256hex, unb64url } from '../src/keys.js';
import { helloSigningInput, helloFrame, pollJwsHeader, declineJwsHeader, checkRelayFrame } from '../src/protocol.js';
import { toolsHash } from '../src/local/session.js';

const vectors = JSON.parse(fs.readFileSync(new URL('./vectors/relay_vectors.json', import.meta.url), 'utf8'));
const g24 = JSON.parse(fs.readFileSync(new URL('./vectors/g24_hello_case.json', import.meta.url), 'utf8'));
const seed = (hex) => Buffer.from(hex, 'hex');

test('canonical JSON matches every vector byte for byte', () => {
  for (const c of vectors.canonical_cases) {
    const bytes = canonicalBytes(c.value);
    assert.equal(bytes.toString('base64'), c.canonical_b64, c.name);
    assert.equal(sha256hex(bytes), c.sha256, c.name);
  }
});

test('keys sort by code point, as Python sorts str', () => {
  assert.ok(compareCodePoints('ﬁ', '😀') < 0);
  assert.ok(['😀', 'ﬁ'].sort()[0] === '😀', 'JS default sort differs, which is why compareCodePoints exists');
  assert.equal(canonicalJson({ '😀': 1, 'ﬁ': 2 }), '{"ﬁ":2,"😀":1}');
  assert.ok(compareCodePoints('a', 'ab') < 0);
  assert.equal(compareCodePoints('ab', 'ab'), 0);
});

test('canonical JSON refuses what Python would write differently', () => {
  assert.throws(() => canonicalJson({ a: 1.5 }), CanonicalError);
  assert.throws(() => canonicalJson({ a: NaN }), CanonicalError);
  assert.throws(() => canonicalJson({ a: 2 ** 60 }), CanonicalError);
  assert.throws(() => canonicalJson({ a: '\uD800' }), CanonicalError);
  assert.throws(() => canonicalJson({ '\uDC00': 1 }), CanonicalError);
  assert.throws(() => canonicalJson({ a: undefined }), CanonicalError);
  assert.throws(() => canonicalJson({ a: new Date(0) }), CanonicalError);
  assert.equal(canonicalJson({ a: 1.5 }, { numbers: 'js' }), '{"a":1.5}');
});

test('hello vectors: jwk, kid, signing input, signature and frame', () => {
  for (const c of vectors.hello_cases) {
    const key = keyFromSeed(seed(c.test_seed_hex));
    const jwk = publicJwk(key);
    assert.deepEqual(jwk, c.jwk);
    assert.equal(thumbprint(jwk), c.kid);
    assert.equal(fingerprint(jwk), c.fingerprint);
    assert.match(c.fingerprint, /^[0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4}$/);
    const fields = { relay_uid: c.hello.relay_uid, kid: c.kid, ts: c.hello.ts, client_version: c.hello.client_version, target_kind: c.hello.target_kind };
    const input = helloSigningInput(c.challenge, fields);
    assert.equal(input.toString('base64'), c.canonical_bytes_b64, c.name);
    assert.deepEqual(JSON.parse(input.toString('utf8')), c.signing_input_object);
    const sig = b64url(sign(key, input));
    assert.equal(sig, c.sig);
    const frame = helloFrame(fields, sig);
    assert.deepEqual(frame, c.hello);
    checkRelayFrame(frame);
  }
});

test("G24's own hello vector (olaunch-mcp-runner) reproduces with the same code", () => {
  const key = keyFromSeed(seed(g24.test_seed_hex));
  assert.deepEqual(publicJwk(key), g24.jwk);
  assert.equal(thumbprint(g24.jwk), g24.kid);
  const bytes = canonicalBytes(g24.signing_input_object);
  assert.equal(bytes.toString('base64'), g24.canonical_bytes_b64);
  assert.equal(sha256hex(bytes), g24.canonical_sha256);
  assert.equal(b64url(sign(key, bytes)), g24.sig);
});

test('RFC 8037 A.1-A.4: Ed25519 JWK thumbprint and JWS', () => {
  const d = 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A';
  const key = keyFromSeed(unb64url(d));
  const jwk = publicJwk(key);
  assert.equal(jwk.x, '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo');
  assert.equal(thumbprint(jwk), 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k');
  const input = 'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc';
  assert.equal(b64url(sign(key, Buffer.from(input, 'ascii'))),
    'hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg');
});

test('poll JWS vector, and it verifies', () => {
  for (const c of vectors.poll_jws_cases) {
    const key = keyFromSeed(seed(c.test_seed_hex));
    const jwk = publicJwk(key);
    assert.deepEqual(pollJwsHeader(thumbprint(jwk)), c.header);
    const jws = compactJws(key, c.header, c.payload);
    assert.equal(jws, c.jws);
    assert.deepEqual(verifyCompactJws(jws, jwk)?.payload, c.payload);
    const other = publicJwk(keyFromSeed(Buffer.alloc(32, 7)));
    assert.equal(verifyCompactJws(jws, other), null);
    const tampered = jws.replace(/\.[^.]+\./, `.${b64url(Buffer.from('{"request_id":"x"}'))}.`);
    assert.equal(verifyCompactJws(tampered, jwk), null);
  }
});

test('decline JWS vector: its own typ, so it is never a poll', () => {
  for (const c of vectors.decline_jws_cases) {
    const key = keyFromSeed(seed(c.test_seed_hex));
    const jwk = publicJwk(key);
    assert.deepEqual(declineJwsHeader(thumbprint(jwk)), c.header);
    assert.equal(c.header.typ, 'olaunch-mcp-relay-decline');
    const jws = compactJws(key, c.header, c.payload);
    assert.equal(jws, c.jws);
    assert.deepEqual(verifyCompactJws(jws, jwk)?.payload, c.payload);
    const poll = vectors.poll_jws_cases.find((p) => p.test_seed_hex === c.test_seed_hex);
    assert.notEqual(jws, poll.jws, 'the same payload signs differently as a poll');
  }
});

test('tools_hash vector', () => {
  for (const c of vectors.tools_hash_cases) assert.equal(toolsHash(c.tools), c.tools_hash);
});
