#!/usr/bin/env python3
"""Independent second-language receipt verifier (R8 slice a).

Stdlib-only Python re-implementation of the Go receipt body
canonicalization, content addressing, and ES256 signature check,
consuming the published P20 vectors (testdata/p20-receipt-vectors.json).
It proves interoperability honestly: every number below is computed
here, nothing is imported from the Go implementation.

Exit codes mirror the Go verifier's conventions:
  0  every entry matches its expected verdict
  1  at least one entry mismatches (or the input is malformed)
  3  no mismatches, but at least one entry reports
     valid_primary_pq_pending (ML-DSA-65 leg unverifiable here —
     reported pending, never silently valid)

Usage: verify.py [vectors.json]   (default: ../../testdata/p20-receipt-vectors.json
relative to this file)
"""

import base64
import hashlib
import json
import os
import sys


# --- canonical JSON (mirrors internal/agentid/canon.go) ----------------

def _escape_string(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif ch == '\b':
            out.append('\\b')
        elif ch == '\f':
            out.append('\\f')
        elif ch == '\n':
            out.append('\\n')
        elif ch == '\r':
            out.append('\\r')
        elif ch == '\t':
            out.append('\\t')
        elif o < 0x20 or o > 0x7E:
            if o > 0xFFFF:
                o -= 0x10000
                hi = 0xD800 + (o >> 10)
                lo = 0xDC00 + (o & 0x3FF)
                out.append('\\u%04x\\u%04x' % (hi, lo))
            else:
                out.append('\\u%04x' % o)
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def canonical(value):
    """Go writeCanonical equivalent for JSON-decoded values."""
    if value is None:
        return 'null'
    if value is True:
        return 'true'
    if value is False:
        return 'false'
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        # Go rejects non-integer / float spellings in signed artifacts;
        # integral floats from JSON decoding are re-spelled as ints only
        # when they are exact (json parses 100 as int in Python, so this
        # path is for genuinely fractional inputs -> reject).
        if value == int(value):
            return str(int(value))
        raise ValueError('floating point values are not allowed in signed artifacts')
    if isinstance(value, list):
        return '[' + ','.join(canonical(v) for v in value) + ']'
    if isinstance(value, dict):
        keys = sorted(value.keys())
        return '{' + ','.join(_escape_string(k) + ':' + canonical(value[k]) for k in keys) + '}'
    raise ValueError('unsupported canonical value type: %r' % type(value))


# --- receipt body reconstruction (mirrors Receipt.Body) ----------------

def receipt_body(receipt):
    resource = receipt.get('resource') or {}
    attributes = resource.get('attributes') or {}
    system = resource.get('system') or attributes.get('system') or ''
    nonce = resource.get('nonce') or attributes.get('nonce') or ''
    body = {
        'action': receipt.get('action'),
        'action_type': receipt.get('action_type'),
        'actor': receipt.get('actor'),
        'decision': receipt.get('decision'),
        'delegation_id': receipt.get('delegation_id'),
        'fleet': receipt.get('fleet'),
        'outcome': receipt.get('outcome'),
        'prev_hash': receipt.get('prev_hash'),
        'resource': resource,
        'issued_at': receipt.get('issued_at'),
        'signature_alg': receipt.get('signature_alg'),
        'system': system,
        'nonce': nonce,
    }
    if (receipt.get('schema_version') or 0) >= 2:
        body['schema_version'] = receipt['schema_version']
    return body


# --- P-256 ECDSA verification (stdlib only) ----------------------------

_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _inv(x, mod):
    return pow(x % mod, -1, mod)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        slope = (3 * x1 * x1 + _A) * _inv(2 * y1, _P) % _P
    else:
        slope = (y2 - y1) * _inv(x2 - x1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    y3 = (slope * (x1 - x3) - y1) % _P
    return (x3, y3)


def _mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def _der_read_length(data, i):
    first = data[i]
    if first < 0x80:
        return first, i + 1
    n = first & 0x7F
    return int.from_bytes(data[i + 1:i + 1 + n], 'big'), i + 1 + n


def _der_read_integer(data, i):
    assert data[i] == 0x02
    length, j = _der_read_length(data, i + 1)
    return int.from_bytes(data[j:j + length], 'big'), j + length


def parse_der_signature(der):
    assert der[0] == 0x30
    length, i = _der_read_length(der, 1)
    r, i = _der_read_integer(der, i)
    s, i = _der_read_integer(der, i)
    return r, s


def pubkey_point_from_pem(pem):
    b64 = ''.join(line.strip() for line in pem.splitlines() if line and '-----' not in line)
    der = base64.b64decode(b64)
    # SubjectPublicKeyInfo for P-256 ends with the 65-byte uncompressed
    # point 0x04 || X(32) || Y(32); locate it as the trailing 65 bytes.
    point = der[-65:]
    assert point[0] == 0x04
    x = int.from_bytes(point[1:33], 'big')
    y = int.from_bytes(point[33:65], 'big')
    return (x, y)


def ecdsa_verify(pubkey_pem, message, der_signature_b64url):
    padded = der_signature_b64url + '=' * (-len(der_signature_b64url) % 4)
    der = base64.urlsafe_b64decode(padded.encode())
    r, s = parse_der_signature(der)
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, 'big')
    w = _inv(s, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    q = pubkey_point_from_pem(pubkey_pem)
    point = _add(_mul(u1, _G), _mul(u2, q))
    if point is None:
        return False
    return point[0] % _N == r


# --- per-entry verification ---------------------------------------------

def verify_receipt(receipt, keys):
    return _verify_receipt_body(receipt, keys)


def verify_entry(entry, keys):
    return _verify_receipt_body(entry['receipt'], keys)


def _verify_receipt_body(receipt, keys):
    body = receipt_body(receipt)
    canonical_bytes = canonical(body).encode('utf-8')
    expected_id = 'rcp_' + hashlib.sha256(canonical_bytes).hexdigest()
    id_ok = receipt.get('id') == expected_id
    sig = receipt.get('signature') or {}
    alg_ok = receipt.get('signature_alg') == sig.get('alg')
    outcome_status = (receipt.get('outcome') or {}).get('status')
    pending_pq = outcome_status == 'pending_pq'
    sig_ok = False
    pub = keys.get(sig.get('kid'))
    if pub is not None and sig.get('alg') == 'ES256' and sig.get('value'):
        try:
            sig_ok = ecdsa_verify(pub, canonical_bytes, sig['value'])
        except Exception:
            sig_ok = False
    verified = bool(id_ok and alg_ok and sig_ok)
    if pending_pq:
        # Go semantics: a pending_pq outcome is never plain valid; with
        # a valid primary signature it reports primary-pending (the
        # ML-DSA-65 leg is unverifiable here and stays pending).
        if verified:
            return {'verified': False, 'verdict': 'valid_primary_pq_pending'}
        return {'verified': False, 'verdict': 'invalid'}
    if verified:
        return {'verified': True, 'verdict': 'valid'}
    return {'verified': False, 'verdict': 'invalid'}


def _exit_for(verdicts):
    if any(v['verdict'] == 'invalid' for v in verdicts):
        return 1
    if any(v['verdict'] == 'valid_primary_pq_pending' for v in verdicts):
        return 3
    return 0


def _load_keys(path):
    with open(path, 'r', encoding='utf-8') as fh:
        return json.load(fh).get('keys') or {}


def _mode_receipt(receipt_path, keys):
    with open(receipt_path, 'r', encoding='utf-8') as fh:
        receipt = json.load(fh)
    if isinstance(receipt, dict) and 'receipt' in receipt and 'signature' not in receipt:
        receipt = receipt['receipt']
    got = verify_receipt(receipt, keys)
    print('receipt %s verified=%s verdict=%s' % (
        receipt.get('id'), got['verified'], got['verdict']))
    return _exit_for([got])


def _mode_bundle(bundle_dir, keys):
    # Mirrors Go VerifyHashes chain semantics (ledger.go): genesis
    # prev_hash is 64 zeroes, each next prev_hash is the previous
    # receipt's bare content hash (its id minus the rcp_ prefix), and
    # an empty bundle is invalid.
    path = os.path.join(bundle_dir, 'receipts.jsonl')
    verdicts = []
    expected_prev = '0' * 64
    with open(path, 'r', encoding='utf-8') as fh:
        lines = [ln for ln in fh.read().splitlines() if ln.strip()]
    if not lines:
        print('second-verifier bundle: empty bundle is invalid')
        return 1
    for i, line in enumerate(lines):
        receipt = json.loads(line)
        got = verify_receipt(receipt, keys)
        if receipt.get('prev_hash') != expected_prev:
            got = {'verified': False, 'verdict': 'invalid'}
            print('receipt[%d] %s verdict=invalid (prev_hash linkage mismatch)' % (i, receipt.get('id')))
        else:
            print('receipt[%d] %s verified=%s verdict=%s' % (
                i, receipt.get('id'), got['verified'], got['verdict']))
        verdicts.append(got)
        rid = receipt.get('id') or ''
        expected_prev = rid[4:] if rid.startswith('rcp_') else rid
    print('second-verifier bundle: %d receipts' % len(verdicts))
    return _exit_for(verdicts)


def main(argv):
    default = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           '..', '..', 'testdata', 'p20-receipt-vectors.json')
    args = argv[1:]
    mode = None
    mode_path = None
    keys_path = default
    positional = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ('--receipt', '--bundle'):
            mode = arg[2:]
            i += 1
            if i >= len(args):
                print('second-verifier: %s requires a path' % arg)
                return 1
            mode_path = args[i]
        elif arg == '--keys':
            i += 1
            if i >= len(args):
                print('second-verifier: --keys requires a path')
                return 1
            keys_path = args[i]
        else:
            positional.append(arg)
        i += 1
    if mode is not None:
        try:
            keys = _load_keys(keys_path)
            if mode == 'receipt':
                return _mode_receipt(mode_path, keys)
            return _mode_bundle(mode_path, keys)
        except Exception as exc:
            print('second-verifier: %s mode failed: %s' % (mode, exc))
            return 1
    path = positional[0] if positional else default
    try:
        with open(path, 'r', encoding='utf-8') as fh:
            doc = json.load(fh)
    except Exception as exc:
        print('second-verifier: cannot load %s: %s' % (path, exc))
        return 1
    if doc.get('format') != 'agentid-receipt/v1':
        print('second-verifier: unsupported format %r' % doc.get('format'))
        return 1
    keys = doc.get('keys') or {}
    mismatches = 0
    pending = 0
    for entry in doc.get('entries') or []:
        got = verify_entry(entry, keys)
        want = entry.get('expected') or {}
        ok = got['verified'] == want.get('verified') and got['verdict'] == want.get('verdict')
        status = 'OK' if ok else 'MISMATCH'
        if got['verdict'] == 'valid_primary_pq_pending':
            pending += 1
        if not ok:
            mismatches += 1
        print('%s %s verified=%s verdict=%s (expected verified=%s verdict=%s)' % (
            status, entry.get('name'), got['verified'], got['verdict'],
            want.get('verified'), want.get('verdict')))
    print('second-verifier: %d entries, %d mismatches, %d pending-pq' % (
        len(doc.get('entries') or []), mismatches, pending))
    if mismatches:
        return 1
    if pending:
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
