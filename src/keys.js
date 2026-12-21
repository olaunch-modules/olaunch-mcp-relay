// The relay's Ed25519 key: made on this machine, kept in key.pem (PKCS#8), never sent or logged.
// Its public half goes to HQ as a JWK, named by its RFC 7638 thumbprint (the kid). People compare
// the shorter fingerprint().

import crypto from 'node:crypto';
import { canonicalBytes } from './canonical.js';

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

export const b64url = (buf) => Buffer.from(buf).toString('base64url');

export function unb64url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new TypeError('not base64url');
  return Buffer.from(text, 'base64url');
}

export function generateKey() {
  return crypto.generateKeyPairSync('ed25519').privateKey;
}

// A key from a 32-byte seed: for test vectors only.
export function keyFromSeed(seed) {
  if (seed.length !== 32) throw new TypeError('seed must be 32 bytes');
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: 'der', type: 'pkcs8' });
}

export function toPem(privateKey) {
  return privateKey.export({ format: 'pem', type: 'pkcs8' });
}

export function fromPem(pem) {
  const key = crypto.createPrivateKey({ key: pem, format: 'pem' });
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('not an Ed25519 key');
  return key;
}

export function publicJwk(privateKey) {
  const jwk = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
  return { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
}

// RFC 7638: sha256 of the JWK's required members (crv, kty, x) in canonical form, base64url.
export function thumbprint(jwk) {
  const members = { crv: jwk.crv, kty: jwk.kty, x: jwk.x };
  return b64url(crypto.createHash('sha256').update(canonicalBytes(members)).digest());
}

// The fingerprint a person compares on the approve page: the first 48 bits of the SHA-256 of the
// raw 32-byte Ed25519 public key, as 12 upper-case hex characters in three groups of four.
export function fingerprint(jwk) {
  const hex = crypto.createHash('sha256').update(unb64url(jwk.x)).digest('hex').slice(0, 12).toUpperCase();
  return `${hex.slice(0, 4)} ${hex.slice(4, 8)} ${hex.slice(8, 12)}`;
}

export function sign(privateKey, bytes) {
  return crypto.sign(null, bytes, privateKey);
}

export function verify(jwk, bytes, signature) {
  try {
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
    return crypto.verify(null, bytes, key, signature);
  } catch {
    return false;
  }
}

// A compact JWS (RFC 7515) with alg EdDSA (RFC 8037). Header and payload are written as canonical
// JSON, so the same inputs always give the same bytes (Ed25519 signatures are deterministic).
export function compactJws(privateKey, header, payload) {
  const signingInput = `${b64url(canonicalBytes(header))}.${b64url(canonicalBytes(payload))}`;
  return `${signingInput}.${b64url(sign(privateKey, Buffer.from(signingInput, 'ascii')))}`;
}

// Verifies a compact EdDSA JWS against a JWK and returns {header, payload}, or null. Used by the
// tests' fake HQ, as HQ verifies the poll.
export function verifyCompactJws(jws, jwk) {
  const parts = typeof jws === 'string' ? jws.split('.') : [];
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(unb64url(parts[0]).toString('utf8'));
    if (header.alg !== 'EdDSA') return null;
    if (!verify(jwk, Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii'), unb64url(parts[2]))) return null;
    return { header, payload: JSON.parse(unb64url(parts[1]).toString('utf8')) };
  } catch {
    return null;
  }
}

export const sha256hex = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');
