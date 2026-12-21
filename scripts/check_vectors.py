"""Reproduces the relay's test vectors byte for byte with OLaunch's Python scheme: canonical JSON as
``json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)`` in UTF-8
(``olaunch_mcp_runner.models.canonical_json``), the RFC 7638 thumbprint as
``server_tools_protocol.thumbprint``, and Ed25519 from the ``cryptography`` package.

    python3 scripts/check_vectors.py test/vectors/relay_vectors.json [test/vectors/g24_hello_case.json]

Exits non-zero on the first mismatch."""
import base64
import hashlib
import json
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64url(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def thumbprint(jwk):
    members = {'crv': jwk['crv'], 'kty': jwk['kty'], 'x': jwk['x']}
    return b64url(hashlib.sha256(json.dumps(members, sort_keys=True, separators=(',', ':')).encode()).digest())


def key(seed_hex):
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return private, {'kty': 'OKP', 'crv': 'Ed25519', 'x': b64url(raw)}


checks = 0


def same(what, got, want):
    global checks
    checks += 1
    if got != want:
        sys.exit('MISMATCH %s:\n  got  %r\n  want %r' % (what, got, want))


def hello_input(challenge, hello):
    # G27 6.1: the challenge's nonce, hub and region with the hello's fields
    return canonical_json({'relay_uid': hello['relay_uid'], 'kid': hello['kid'], 'nonce': challenge['nonce'],
                           'hub': challenge['hub'], 'region': challenge['region'], 'ts': hello['ts'],
                           'client_version': hello['client_version'], 'target_kind': hello['target_kind']})


def main(path, g24_path=None):
    with open(path, encoding='utf-8') as handle:
        vectors = json.load(handle)
    for case in vectors['canonical_cases']:
        data = canonical_json(case['value'])
        same(case['name'] + ' bytes', base64.b64encode(data).decode(), case['canonical_b64'])
        same(case['name'] + ' sha256', hashlib.sha256(data).hexdigest(), case['sha256'])
    for case in vectors['hello_cases']:
        private, jwk = key(case['test_seed_hex'])
        same(case['name'] + ' jwk', jwk, case['jwk'])
        same(case['name'] + ' kid', thumbprint(jwk), case['kid'])
        digest = hashlib.sha256(unb64url(jwk['x'])).hexdigest()[:12].upper()
        same(case['name'] + ' fingerprint', ' '.join(digest[i:i + 4] for i in range(0, 12, 4)), case['fingerprint'])
        data = hello_input(case['challenge'], case['hello'])
        same(case['name'] + ' signing input', base64.b64encode(data).decode(), case['canonical_bytes_b64'])
        same(case['name'] + ' signing input object', json.loads(data), case['signing_input_object'])
        same(case['name'] + ' sha256', hashlib.sha256(data).hexdigest(), case['canonical_sha256'])
        same(case['name'] + ' sig', b64url(private.sign(data)), case['sig'])
        same(case['name'] + ' hello sig', case['hello']['sig'], case['sig'])
        Ed25519PublicKey.from_public_bytes(unb64url(jwk['x'])).verify(unb64url(case['sig']), data)
    for case in vectors['poll_jws_cases'] + vectors['decline_jws_cases']:
        private, jwk = key(case['test_seed_hex'])
        same(case['name'] + ' header kid', case['header']['kid'], thumbprint(jwk))
        signing_input = b64url(canonical_json(case['header'])) + '.' + b64url(canonical_json(case['payload']))
        jws = signing_input + '.' + b64url(private.sign(signing_input.encode('ascii')))
        same(case['name'] + ' jws', jws, case['jws'])
    for case in vectors['decline_jws_cases']:
        same(case['name'] + ' typ', case['header']['typ'], 'olaunch-mcp-relay-decline')
    for case in vectors['tools_hash_cases']:
        same(case['name'], hashlib.sha256(canonical_json(case['tools'])).hexdigest(), case['tools_hash'])
    if g24_path:
        with open(g24_path, encoding='utf-8') as handle:
            case = json.load(handle)
        private, jwk = key(case['test_seed_hex'])
        same('g24 kid', thumbprint(jwk), case['kid'])
        data = canonical_json(case['signing_input_object'])
        same('g24 bytes', base64.b64encode(data).decode(), case['canonical_bytes_b64'])
        same('g24 sig', b64url(private.sign(data)), case['sig'])
    print('ok: %d checks' % checks)


if __name__ == '__main__':
    main(*sys.argv[1:])
