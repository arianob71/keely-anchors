"""Verify a Keely rental-record anchor against Bitcoin, without trusting Keely.

Usage:  python3 verify_keely_proof.py <proof-bundle.zip> [--root-keys]
        python3 verify_keely_proof.py <proof.ots> <anchor.txt> [path.json]
        python3 verify_keely_proof.py --entries <rows.json> [path.json]
        python3 verify_keely_proof.py --sig <signed.json>
        python3 verify_keely_proof.py --chain <log folder | manifest files in order…>
        python3 verify_keely_proof.py --root-keys <keely-root-keys> <keely-signing-key.json.sig> [--revoked <keely-root-keys.revoked>]
        add --key <keely-signing-key.json> to any of them to use a saved copy of
        Keely's public key instead of https://keely.ae/.well-known/keely-signing-key.json
        (and --pq-key <keely-pq-signing-key.json> for the post-quantum key of a v5 seal)

With a proof bundle (the zip a renter downloads from the receipt: "Download proof
bundle") it runs everything in one go and ends with the same four checks as
keely.ae/verify: Unchanged · In Bitcoin · Signed by Keely · Key confirmed by root key.
The bundle carries its own copy of every key; compare the root key fingerprints it
prints with https://keely.ae/.well-known/keely-root-keys and the public anchor log.

With --root-keys it checks that one of Keely's root keys (YubiKeys, OpenSSH
sk-ssh-ed25519) endorsed the signing key: the .sig is an SSHSIG (namespace
"keely-key") over the exact bytes of keely-signing-key.json, made by a key listed
in keely-root-keys (allowed_signers format), with the security key's own flags
saying it was touched (user presence) and unlocked with its PIN (user
verification), and not listed in keely-root-keys.revoked. The same check as
ssh-keygen -Y verify -f keely-root-keys -I keely-root-a -n keely-key -s <.sig> -r <revoked>.

With two arguments it proves the anchor itself: the .txt is what the .ots is a
proof of, and a Bitcoin block commits to it.

With a booking's path.json as a third argument it also proves that booking is
inside the anchor: the leaf is recomputed from the chain heads, its Merkle path
is replayed, and the result is compared with the anchor's root line.

With --entries it checks one booking's evidence rows (a JSON array of
booking_evidence rows): every link and entry hash under the row's own format
(1, 2 or 3), and for v3 rows the not-before block: it must exist, have the
recorded height, and be mined no later than created_iso + 10 minutes. A text
entry (damage_note, invoice_issued, renter_confirmation, dispute_reply, photo_check, documents_submitted,
identity_verified_in_person, handover_completed, pass_scanned, message) that carries its
hashed text as "payload" is checked against file_sha256, and a renter confirmation is
printed with its answer (an AI photo check with its result). With a path.json it also confirms the anchored
evidence head is in the chain.

From keely-anchor v4 on, the manifest is also signed by Keely: it names the
signing key (key_id, and the sha256 of the public key) and ends with a sig: line,
an Ed25519 signature of its fields. All of it is timestamped, so the key and the
signature are in Bitcoin with the root. The signature is checked against Keely's
public key.

From keely-anchor v5 on, the manifest carries two signatures of the same fields: Ed25519
(sig:) and ML-DSA-65, the post-quantum FIPS 204 signature (pq_sig:, context "keely-anchor"),
and names both keys. A v5 seal is signed only if BOTH verify; a v5 manifest missing either
line is bad. Checking the ML-DSA-65 signature needs the Python package "cryptography"
(version 51 or later: pip install cryptography); everything else needs nothing beyond Python.

From keely-anchor v6 on (v6 unsigned, v7 = v4's signature, v8 = v5's two), each manifest names
the previous run's: prev_manifest_sha256, the sha256 of its exact bytes (64 zeros for the first),
inside the signed fields too. A proof bundle carries that previous manifest (anchor/previous.manifest)
and the link is checked under Unchanged. With --chain it checks the whole public log (its folders'
manifest.txt files, or manifest files in order): every link, flagging a MISSING day (a broken link
across non-consecutive dates) or an ALTERED one (a broken link between consecutive runs); a night
with nothing new still has a manifest (leaves:0).

With --sig it checks a signed Keely document on its own, such as the signature
printed on a rental record certificate: a JSON file
{"payload": {...}, "sig": "<base64>", "key_id": "<8 hex>"} (or "canonical": the
exact signed text instead of "payload").

Needs only Python 3 and internet. Reads block headers from two independent
public Bitcoin explorers (mempool.space and blockstream.info).

Records sealed before October 2026 are labelled sayara (sayara-anchor v1/v2);
later ones keely-anchor v3. All three are accepted. tools/verify_sayara_proof.py
in the public log is an identical copy, kept so old links keep working.
"""
import base64, hashlib, json, os, re, sys, urllib.request, urllib.error, datetime

MAGIC = bytes.fromhex('004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294')
BITCOIN = bytes.fromhex('0588960d73d71901')
PENDING = bytes.fromhex('83dfe30d2ef90c8e')
# Every manifest header ever issued. v3 has the same rules as v2.
HEADERS = {'sayara-anchor v1': 1, 'sayara-anchor v2': 2, 'keely-anchor v3': 3, 'keely-anchor v4': 4, 'keely-anchor v5': 5,
           'keely-anchor v6': 6, 'keely-anchor v7': 7, 'keely-anchor v8': 8}
SIGNED = (4, 5, 7, 8)   # v6 is the unsigned linked manifest
KEY_URL = 'https://keely.ae/.well-known/keely-signing-key.json'
KEY_FILE = None   # --key
ROOT_KEYS_URL = 'https://keely.ae/.well-known/keely-root-keys'


# ── Ed25519 verification (RFC 8032 section 5.1), pure Python ────────────────
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x): return pow(x, _P - 2, _P)


def _xrecover(y, sign):
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P: x = x * _I % _P
    if (x * x - xx) % _P: return None
    if x == 0 and sign: return None
    return _P - x if (x & 1) != sign else x


_BY = 4 * _inv(5) % _P
_BX = _xrecover(_BY, 0)
_B = (_BX, _BY, 1, _BX * _BY % _P)


def _add(p, q):
    (x1, y1, z1, t1), (x2, y2, z2, t2) = p, q
    a, b = (y1 - x1) * (y2 - x2) % _P, (y1 + x1) * (y2 + x2) % _P
    c, d = t1 * 2 * _D * t2 % _P, z1 * 2 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: q = _add(q, p)
        p = _add(p, p); s >>= 1
    return q


def _enc(p):
    x, y, z, _ = p
    zi = _inv(z); x, y = x * zi % _P, y * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


def _dec(b):
    if len(b) != 32: return None
    y = int.from_bytes(b, 'little'); sign = y >> 255; y &= (1 << 255) - 1
    if y >= _P: return None
    x = _xrecover(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64: return False
    a, r = _dec(pub), _dec(sig[:32])
    if a is None or r is None: return False
    s = int.from_bytes(sig[32:], 'little')
    if s >= _L: return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), 'little') % _L
    p, q = _mul(s, _B), _add(r, _mul(h, a))
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


# ── Keely signature ──────────────────────────────────────────────────────────
def canonical(obj):
    """The signed text: JSON, keys sorted, no spaces, UTF-8, integers only."""
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


_KEYS = None


def keely_keys():
    """key_id -> (public key bytes, status), from --key or keely.ae. None if unreachable."""
    global _KEYS
    if _KEYS is not None: return _KEYS
    try:
        doc = json.load(open(KEY_FILE)) if KEY_FILE else json.loads(get(KEY_URL))
    except Exception:
        return None
    out = {}
    for k in [doc] + list(doc.get('previous') or []):
        if not k.get('key_id') or not k.get('public_key'): continue
        pub = base64.b64decode(k['public_key'])
        if hashlib.sha256(pub).hexdigest()[:8] != k['key_id']: continue   # a key id is its key's fingerprint
        out[k['key_id']] = (pub, k.get('status') or 'active')
    _KEYS = out
    return out


def check_keely_sig(payload_text, sig_b64, key_id):
    """-> ('ok' | 'bad' | 'unknown' | 'revoked' | 'offline', public key or None)"""
    keys = keely_keys()
    if keys is None: return ('offline', None)
    if key_id not in keys: return ('unknown', None)
    pub, status = keys[key_id]
    if status == 'revoked': return ('revoked', pub)
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return ('bad', pub)
    return ('ok' if ed25519_verify(pub, payload_text.encode(), sig) else 'bad', pub)


V4 = re.compile(r'\Akeely-anchor v4\ndate:(\d{4}-\d{2}-\d{2})\nroot:([0-9a-f]{64})\nleaves:(\d{1,9})\n'
                r'key_id:([0-9a-f]{8})\nkey_sha256:([0-9a-f]{64})\nsig:([A-Za-z0-9+/]{86}==)\n\Z')


# ── keely-anchor v5: Ed25519 + ML-DSA-65 (FIPS 204), both over the same canonical JSON — AND, never OR ──────────────────
PQ_KEY_URL = 'https://keely.ae/.well-known/keely-pq-signing-key.json'
PQ_KEY_FILE = None
_PQ_KEYS = None
V5 = re.compile(r'\Akeely-anchor v5\ndate:(\d{4}-\d{2}-\d{2})\nroot:([0-9a-f]{64})\nleaves:(\d{1,9})\n'
                r'key_id:([0-9a-f]{8})\nkey_sha256:([0-9a-f]{64})\npq_alg:ML-DSA-65\npq_key_id:([0-9a-f]{8})\npq_key_sha256:([0-9a-f]{64})\n'
                r'sig:([A-Za-z0-9+/]{86}==)\npq_sig:([A-Za-z0-9+/]{4412})\n\Z')


def keely_pq_keys():
    """pq key_id -> (ML-DSA-65 public key bytes, status), from --pq-key or keely.ae. None if unreachable."""
    global _PQ_KEYS
    if _PQ_KEYS is not None: return _PQ_KEYS
    try:
        doc = json.load(open(PQ_KEY_FILE)) if PQ_KEY_FILE else json.loads(get(PQ_KEY_URL))
    except Exception:
        return None
    out = {}
    for k in [doc] + list(doc.get('previous') or []):
        if k.get('alg') != 'ML-DSA-65' or not k.get('key_id') or not k.get('public_key'): continue
        pub = base64.b64decode(k['public_key'])
        if len(pub) != 1952 or hashlib.sha256(pub).hexdigest()[:8] != k['key_id']: continue
        out[k['key_id']] = (pub, k.get('status') or 'active')
    _PQ_KEYS = out
    return out


def mldsa65_verify(pub, msg, sig, ctx):
    """True / False, or None when the ML-DSA library is missing (pip install cryptography, version 51+)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    except ImportError:
        return None
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, msg, ctx)
        return True
    except InvalidSignature:
        return False
    except (UnsupportedAlgorithm, ValueError):
        return None if not isinstance(sig, (bytes, bytearray)) else False


def check_manifest_sig_v5(text):
    m = V5.match(text)
    if not m: sys.exit('FAIL  a keely-anchor v5 manifest must be exactly: header, date, root, leaves, key_id, key_sha256, pq_alg, pq_key_id, pq_key_sha256, sig, pq_sig')
    date, root, leaves, kid, ksha, pqid, pqsha, sig, pqsig = m.groups()
    payload = canonical({'type': 'keely-anchor', 'v': 2, 'date': date, 'root': root, 'leaves': int(leaves), 'key_sha256': ksha, 'key_id': kid,
                         'pq_key_sha256': pqsha, 'pq_key_id': pqid})
    res, pub = check_keely_sig(payload, sig, kid)
    if res == 'offline': sys.exit('WAIT  Keely\'s public key could not be fetched: the signatures were not checked (pass --key and --pq-key to use saved copies)')
    if res == 'unknown': sys.exit(f'FAIL  key {kid} is not one of Keely\'s signing keys')
    if res == 'revoked': sys.exit(f'FAIL  key {kid} has been revoked')
    if res != 'ok': sys.exit('FAIL  the Ed25519 signature does not match: not signed by Keely, or changed')
    if hashlib.sha256(pub).hexdigest() != ksha: sys.exit('FAIL  the Ed25519 key named in the manifest is not the key that signed it')
    keys = keely_pq_keys()
    if keys is None: sys.exit('WAIT  Keely\'s post-quantum key could not be fetched: the ML-DSA-65 signature was not checked (pass --pq-key)')
    if pqid not in keys: sys.exit(f'FAIL  ML-DSA-65 key {pqid} is not one of Keely\'s post-quantum keys')
    ppub, status = keys[pqid]
    if status == 'revoked': sys.exit(f'FAIL  ML-DSA-65 key {pqid} has been revoked')
    if hashlib.sha256(ppub).hexdigest() != pqsha: sys.exit('FAIL  the ML-DSA-65 key named in the manifest is not the published key')
    ok = mldsa65_verify(ppub, payload.encode(), base64.b64decode(pqsig), b'keely-anchor')
    if ok is None: sys.exit('WAIT  the ML-DSA-65 (post-quantum) signature needs the Python package cryptography 51+: pip install cryptography')
    if not ok: sys.exit('FAIL  the ML-DSA-65 signature does not match: not signed by Keely, or changed')
    print(f'OK    Signed by Keely · key {kid} + ML-DSA-65 key {pqid}  (Ed25519 and ML-DSA-65 both verified; both keys\' sha256 are timestamped with the manifest)')


# ── keely-anchor v6 / v7 / v8: the manifest chain — v3 / v4 / v5 + prev_manifest_sha256 (inside the signed payload: v 3 / v 4) ──
V6 = re.compile(r'\Akeely-anchor v6\ndate:(\d{4}-\d{2}-\d{2})\nroot:([0-9a-f]{64})\nleaves:(\d{1,9})\nprev_manifest_sha256:([0-9a-f]{64})\n\Z')
V7 = re.compile(r'\Akeely-anchor v7\ndate:(\d{4}-\d{2}-\d{2})\nroot:([0-9a-f]{64})\nleaves:(\d{1,9})\nprev_manifest_sha256:([0-9a-f]{64})\n'
                r'key_id:([0-9a-f]{8})\nkey_sha256:([0-9a-f]{64})\nsig:([A-Za-z0-9+/]{86}==)\n\Z')
V8 = re.compile(r'\Akeely-anchor v8\ndate:(\d{4}-\d{2}-\d{2})\nroot:([0-9a-f]{64})\nleaves:(\d{1,9})\nprev_manifest_sha256:([0-9a-f]{64})\n'
                r'key_id:([0-9a-f]{8})\nkey_sha256:([0-9a-f]{64})\npq_alg:ML-DSA-65\npq_key_id:([0-9a-f]{8})\npq_key_sha256:([0-9a-f]{64})\n'
                r'sig:([A-Za-z0-9+/]{86}==)\npq_sig:([A-Za-z0-9+/]{4412})\n\Z')


def prev_of(text):
    """The link a manifest carries (v6+): sha256 of the previous run's manifest bytes. None before v6."""
    if not re.match(r'keely-anchor v[678]\n', text): return None
    m = re.search(r'^prev_manifest_sha256:([0-9a-f]{64})$', text, re.M)
    return m.group(1) if m else None


def _ed_check(payload, sig, kid, ksha, wait_exit):
    res, pub = check_keely_sig(payload, sig, kid)
    if res == 'offline':
        msg = 'WAIT  Keely\'s public key could not be fetched: the signature was not checked (pass --key to use a saved copy)'
        if wait_exit: sys.exit(msg)
        print(msg); return False
    if res == 'unknown': sys.exit(f'FAIL  key {kid} is not one of Keely\'s signing keys')
    if res == 'revoked': sys.exit(f'FAIL  key {kid} has been revoked')
    if res != 'ok': sys.exit('FAIL  the manifest signature does not match: not signed by Keely, or changed')
    if hashlib.sha256(pub).hexdigest() != ksha: sys.exit('FAIL  the key named in the manifest is not the key that signed it')
    return True


def check_manifest_sig_v7(text):
    m = V7.match(text)
    if not m: sys.exit('FAIL  a keely-anchor v7 manifest must be exactly: header, date, root, leaves, prev_manifest_sha256, key_id, key_sha256, sig')
    date, root, leaves, prev, kid, ksha, sig = m.groups()
    payload = canonical({'type': 'keely-anchor', 'v': 3, 'date': date, 'root': root, 'leaves': int(leaves), 'prev_manifest_sha256': prev, 'key_sha256': ksha, 'key_id': kid})
    if _ed_check(payload, sig, kid, ksha, False): print(f'OK    Signed by Keely · key {kid}  (Ed25519, the link to the previous manifest included)')


def check_manifest_sig_v8(text):
    m = V8.match(text)
    if not m: sys.exit('FAIL  a keely-anchor v8 manifest must be exactly: header, date, root, leaves, prev_manifest_sha256, key_id, key_sha256, pq_alg, pq_key_id, pq_key_sha256, sig, pq_sig')
    date, root, leaves, prev, kid, ksha, pqid, pqsha, sig, pqsig = m.groups()
    payload = canonical({'type': 'keely-anchor', 'v': 4, 'date': date, 'root': root, 'leaves': int(leaves), 'prev_manifest_sha256': prev, 'key_sha256': ksha, 'key_id': kid,
                         'pq_key_sha256': pqsha, 'pq_key_id': pqid})
    _ed_check(payload, sig, kid, ksha, True)
    keys = keely_pq_keys()
    if keys is None: sys.exit('WAIT  Keely\'s post-quantum key could not be fetched: the ML-DSA-65 signature was not checked (pass --pq-key)')
    if pqid not in keys: sys.exit(f'FAIL  ML-DSA-65 key {pqid} is not one of Keely\'s post-quantum keys')
    ppub, status = keys[pqid]
    if status == 'revoked': sys.exit(f'FAIL  ML-DSA-65 key {pqid} has been revoked')
    if hashlib.sha256(ppub).hexdigest() != pqsha: sys.exit('FAIL  the ML-DSA-65 key named in the manifest is not the published key')
    ok = mldsa65_verify(ppub, payload.encode(), base64.b64decode(pqsig), b'keely-anchor')
    if ok is None: sys.exit('WAIT  the ML-DSA-65 (post-quantum) signature needs the Python package cryptography 51+: pip install cryptography')
    if not ok: sys.exit('FAIL  the ML-DSA-65 signature does not match: not signed by Keely, or changed')
    print(f'OK    Signed by Keely · key {kid} + ML-DSA-65 key {pqid}  (both verified; the link to the previous manifest included)')


def check_link(text, prev_text):
    """A v6+ manifest names sha256(previous manifest bytes); prev_text: that manifest (None: the first of the log)."""
    link = prev_of(text)
    if link is None: return
    if prev_text is None:
        if link == '0' * 64: print('OK    the first manifest of the log (its link is 64 zeros)')
        else: print('WAIT  the previous manifest is not here: the link to it was not checked')
        return
    got = hashlib.sha256(prev_text.encode('utf-8') if isinstance(prev_text, str) else prev_text).hexdigest()
    if got != link: sys.exit(f'FAIL  the previous manifest is not the one this night linked to ({got[:12]}… ≠ {link[:12]}…): a day of the log was removed or altered')
    d = re.search(r'^date:(\S+)$', prev_text if isinstance(prev_text, str) else prev_text.decode(), re.M)
    print(f'OK    linked to the previous manifest{" (" + d.group(1) + ")" if d else ""}  (sha256 {link[:16]}...)')


def check_chain(paths):
    """The public log (folders with manifest.txt, or manifest files), in publishing order (folder / file names sort by
    date and time): each v6+ manifest must name the sha256 of the one before it. A broken link is a MISSING day when the
    dates either side are not consecutive, else an ALTERED one. A gap with intact links is a night the anchor did not run."""
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in names if n == 'manifest.txt']
        else: files.append(p)
    files.sort()
    if len(files) < 2: sys.exit('FAIL  give at least two manifests (a log folder, or manifest files in order)')
    texts = [open(f, 'rb').read() for f in files]
    day = lambda t: (lambda m: datetime.date.fromisoformat(m.group(1).decode()) if m else None)(re.search(rb'^date:(\d{4}-\d{2}-\d{2})$', t, re.M))
    bad, links, gaps = [], 0, []
    for i in range(1, len(texts)):
        link = prev_of(texts[i].decode('utf-8', 'replace'))
        d0, d1 = day(texts[i - 1]), day(texts[i])
        broken = link is not None and hashlib.sha256(texts[i - 1]).hexdigest() != link
        if link is not None and not broken: links += 1
        if broken:
            if d0 and d1 and (d1 - d0).days > 1:
                miss = [str(d0 + datetime.timedelta(days=k)) for k in range(1, (d1 - d0).days)]
                bad.append(f'MISSING  the manifest(s) between {d0} and {d1} ({", ".join(miss)}): {files[i]} links to one that is not in the log')
            else:
                bad.append(f'ALTERED  {files[i - 1]} ({d0}) is not the manifest {files[i]} ({d1}) linked to')
        elif d0 and d1 and (d1 - d0).days > 1:
            gaps += [str(d0 + datetime.timedelta(days=k)) for k in range(1, (d1 - d0).days)]
    for b in bad: print('FAIL  ' + b)
    if gaps: print('WAIT  no manifest for ' + ', '.join(gaps) + ' (the links either side are intact: the anchor did not run those nights)')
    if bad: sys.exit(f'FAIL  the manifest chain is broken in {len(bad)} place(s)')
    print(f'OK    {links} link(s) checked across {len(files)} manifests: no day removed or altered')
    print('\nVERIFIED  The log is complete and unchanged from its first linked manifest on.')


def check_manifest_sig(text):
    """keely-anchor v4: exactly these lines; Keely signed the canonical JSON of the fields. v5: both signatures (above)."""
    if text.startswith('keely-anchor v5\n'): return check_manifest_sig_v5(text)
    if text.startswith('keely-anchor v8\n'): return check_manifest_sig_v8(text)
    if text.startswith('keely-anchor v7\n'): return check_manifest_sig_v7(text)
    m = V4.match(text)
    if not m: sys.exit('FAIL  a keely-anchor v4 manifest must be exactly: header, date, root, leaves, key_id, key_sha256, sig')
    date, root, leaves, kid, ksha, sig = m.groups()
    payload = canonical({'type': 'keely-anchor', 'v': 1, 'date': date, 'root': root, 'leaves': int(leaves), 'key_sha256': ksha, 'key_id': kid})
    res, pub = check_keely_sig(payload, sig, kid)
    if res == 'offline': print('WAIT  Keely\'s public key could not be fetched: the signature was not checked (pass --key to use a saved copy)')
    elif res == 'unknown': sys.exit(f'FAIL  key {kid} is not one of Keely\'s signing keys')
    elif res == 'revoked': sys.exit(f'FAIL  key {kid} has been revoked')
    elif res != 'ok': sys.exit('FAIL  the manifest signature does not match: not signed by Keely, or changed')
    elif hashlib.sha256(pub).hexdigest() != ksha: sys.exit('FAIL  the key named in the manifest is not the key that signed it')
    else: print(f'OK    Signed by Keely · key {kid}  (Ed25519; the key\'s sha256 is timestamped with the manifest)')


def check_sig_file(path):
    doc = json.load(open(path))
    key_id, sig = doc.get('key_id') or '', doc.get('sig') or ''
    text = doc['canonical'] if isinstance(doc.get('canonical'), str) and not doc.get('payload') else canonical(doc.get('payload') or {})
    p = json.loads(text)
    if p.get('key_id') and p['key_id'] != key_id:
        sys.exit(f'FAIL  the payload names key {p["key_id"]} but the signature says key {key_id}')
    res, _ = check_keely_sig(text, sig, key_id)
    if res == 'offline': sys.exit('WAIT  Keely\'s public key could not be fetched; try again online or pass --key')
    if res == 'unknown': sys.exit(f'FAIL  key {key_id} is not one of Keely\'s signing keys')
    if res == 'revoked': sys.exit(f'FAIL  key {key_id} has been revoked')
    if res != 'ok': sys.exit(f'FAIL  the signature does not match this text: it was changed or not signed by Keely')
    print(f'OK    Signed by Keely · key {key_id}  (Ed25519)')
    for k in ('type', 'booking_ref', 'record_code', 'anchor_root', 'anchor_date', 'issued_at'):
        if p.get(k) is not None: print(f'      {k}: {p[k]}')
    print('\nVERIFIED  Keely signed exactly this text.')


class Reader:
    def __init__(self, data): self.d, self.i = data, 0
    def byte(self):
        b = self.d[self.i]; self.i += 1; return b
    def take(self, n):
        out = self.d[self.i:self.i + n]; self.i += n; return out
    def varuint(self):
        v, shift = 0, 0
        while True:
            b = self.byte(); v |= (b & 0x7f) << shift; shift += 7
            if not b & 0x80: return v
    def varbytes(self): return self.take(self.varuint())


def walk(r, msg, found):
    """Replay one timestamp node; collect (attestation, message) pairs."""
    while True:
        tag = r.byte()
        last = tag != 0xff
        if not last: tag = r.byte()
        if tag == 0x00:  # attestation
            kind = r.take(8); payload = Reader(r.varbytes())
            if kind == BITCOIN: found.append(('bitcoin', payload.varuint(), msg))
            elif kind == PENDING: found.append(('pending', payload.varbytes().decode(), msg))
            else: found.append(('unknown', kind.hex(), msg))
        else:  # operation, then its child node
            if tag == 0x08: nxt = hashlib.sha256(msg).digest()
            elif tag == 0xf0: nxt = msg + r.varbytes()
            elif tag == 0xf1: nxt = r.varbytes() + msg
            else: raise ValueError(f'unsupported operation 0x{tag:02x}')
            walk(r, nxt, found)
        if last: return


EXPLORERS = (('mempool.space', 'https://mempool.space/api'),
             ('blockstream.info', 'https://blockstream.info/api'))
ZERO = '0' * 64
SKEW = 600   # a block's timestamp may run up to 10 minutes ahead of created_iso
TEXT_KINDS = ('damage_note', 'invoice_issued', 'renter_confirmation', 'dispute_reply', 'photo_check',
              'documents_submitted', 'identity_verified_in_person', 'handover_completed', 'pass_scanned', 'message',
              'payment_received', 'deposit_collected', 'deposit_deduction', 'deposit_refunded', 'documents_deleted',
              'office_decision', 'handover_route', 'contract_addendum', 'payment_reversed')


def get(url):
    return get_bytes(url).decode().strip()


def get_bytes(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'keely-verify/1'})
    return urllib.request.urlopen(req, timeout=20).read()


def header(url_base, height):
    block_hash = get(f'{url_base}/block-height/{height}')
    return bytes.fromhex(get(f'{url_base}/block/{block_hash}/header'))


def leaf_of(p):
    """Recompute a booking's leaf. v2 commits to both chains, v1 to one.

       v1  leaf = sha256( booking_id |head )
       v2  leaf = sha256( booking_id |evidence_head |audit_head )

    64 zeros stand in for a chain with no entries.
    """
    zero = '0' * 64
    bid = p['booking_id']
    if p.get('evidence_head') or p.get('audit_head'):
        pre = '|'.join([bid, p.get('evidence_head') or zero, p.get('audit_head') or zero])
        version = 2
    else:
        pre = '|'.join([bid, p.get('head') or zero])
        version = 1
    return version, pre, hashlib.sha256(pre.encode()).hexdigest()


def check_path(path_json, anchor_text):
    p = json.load(open(path_json))
    version, pre, leaf = leaf_of(p)
    print(f'\n--- booking inclusion (leaf format v{version}) ---')
    if p.get('leaf') and p['leaf'].lower() != leaf:
        sys.exit(f'FAIL  recomputed leaf {leaf[:16]}... does not match the stored {p["leaf"][:16]}...')
    print(f'OK    leaf recomputed from the chain heads  ({leaf[:16]}...)')

    h = bytes.fromhex(leaf)
    for step in p.get('path') or []:
        sib = bytes.fromhex(step['hash'])
        # side is where the SIBLING sits
        h = hashlib.sha256(sib + h).digest() if step['side'] == 'L' else hashlib.sha256(h + sib).digest()
    root = h.hex()
    print(f'OK    Merkle path replayed  ({len(p.get("path") or [])} steps -> {root[:16]}...)')

    m = re.search(r'^root:([0-9a-f]{64})$', anchor_text, re.M)
    if not m:
        sys.exit('FAIL  the anchor file has no root: line')
    if m.group(1) != root:
        sys.exit(f'FAIL  path leads to {root[:16]}... but the anchor root is {m.group(1)[:16]}...')
    if p.get('root') and p['root'].lower() != root:
        sys.exit('FAIL  path.json root disagrees with the replayed path')

    ref = re.sub(r'-path\.json$', '', path_json.split('/')[-1]) or p['booking_id']
    print(f'OK    root matches the anchor that Bitcoin commits to')
    print(f'\nOK  booking {ref} is in this anchor')


CONTEXT_FIELDS = ('actor_id', 'captured_iso', 'source', 'device_id', 'geo')


def context(r):
    """v4: the digest of who / when taken / camera or file / which device / where. With the raw fields (the operator's
    export) it is recomputed from them and must equal a stored context_sha256; the renter's bundle holds the digest only."""
    nz = lambda v: '' if v is None else str(v)
    if any(k in r for k in CONTEXT_FIELDS):
        d = hashlib.sha256('|'.join(nz(r.get(k)) for k in CONTEXT_FIELDS).encode()).hexdigest()
        if r.get('context_sha256') and r['context_sha256'] != d:
            sys.exit(f'FAIL  entry id {r.get("id")}: its actor / device / capture time / source / location do not match its context_sha256')
        return d
    if not r.get('context_sha256'): sys.exit(f'FAIL  entry id {r.get("id")} is format 4 but carries no context_sha256')
    return r['context_sha256']


def preimage(r):
    """The hashed text of one booking_evidence row, by its format (docs/evidence-format.md).

       v1  prev |booking_id |kind |file_sha256 |created_iso
       v2  prev |booking_id |kind |label |storage_path |file_sha256 |created_iso
       v3  prev |booking_id |kind |label |storage_path |file_sha256
                |btc_block_height |btc_block_hash |phash |created_iso
       v4  prev |booking_id |kind |label |storage_path |file_sha256
                |btc_block_height |btc_block_hash |phash |context_sha256 |created_iso
           context_sha256 = sha256( actor_id |captured_iso |source |device_id |geo )
    NULL is the empty string.
    """
    nz = lambda v: '' if v is None else str(v)
    f = int(r.get('format') or 1)
    if f >= 4:
        parts = [r['prev_hash'], r['booking_id'], r['kind'], nz(r.get('label')), nz(r.get('storage_path')),
                 r['file_sha256'], nz(r.get('btc_block_height')), nz(r.get('btc_block_hash')), nz(r.get('phash')),
                 context(r), r['created_iso']]
    elif f >= 3:
        parts = [r['prev_hash'], r['booking_id'], r['kind'], nz(r.get('label')), nz(r.get('storage_path')),
                 r['file_sha256'], nz(r.get('btc_block_height')), nz(r.get('btc_block_hash')), nz(r.get('phash')),
                 r['created_iso']]
    elif f == 2:
        parts = [r['prev_hash'], r['booking_id'], r['kind'], nz(r.get('label')), nz(r.get('storage_path')),
                 r['file_sha256'], r['created_iso']]
    else:
        parts = [r['prev_hash'], r['booking_id'], r['kind'], r['file_sha256'], r['created_iso']]
    return '|'.join(parts)


def block_by_hash(block_hash):
    """-> ('found', explorer, height, unix_time) | ('missing',) | ('unreachable',)"""
    missing = 0
    for name, base in EXPLORERS:
        try:
            j = json.loads(get(f'{base}/block/{block_hash}'))
        except urllib.error.HTTPError as e:
            if e.code in (400, 404): missing += 1
            continue
        except Exception:
            continue
        if j.get('id') == block_hash:
            return ('found', name, int(j['height']), int(j['timestamp']))
    return ('missing',) if missing == len(EXPLORERS) else ('unreachable',)


def check_entries(rows_path, path_json=None):
    rows = sorted(json.load(open(rows_path)), key=lambda r: int(r['id']))
    if not rows: sys.exit('FAIL  no rows in ' + rows_path)
    print(f'--- evidence chain ({len(rows)} entries, booking {rows[0]["booking_id"]}) ---')
    prev, formats = ZERO, {}
    for i, r in enumerate(rows, 1):
        f = int(r.get('format') or 1); formats[f] = formats.get(f, 0) + 1
        if r['prev_hash'] != prev:
            sys.exit(f'FAIL  entry {i} (id {r["id"]}) does not link to the one before it: something was removed or reordered')
        if hashlib.sha256(preimage(r).encode()).hexdigest() != r['entry_hash']:
            sys.exit(f'FAIL  entry {i} (id {r["id"]}, format {f}) does not hash to its entry_hash: it was changed')
        prev = r['entry_hash']
    print('OK    every link and hash holds  (formats: ' + ', '.join(f'v{k} x{v}' for k, v in sorted(formats.items())) + f')  head {prev[:16]}...')

    for i, r in enumerate(rows, 1):
        if r.get('kind') == 'staff_location' and r.get('geo') is not None:   # v4: the hashed text is the location itself
            if hashlib.sha256(str(r['geo']).encode()).hexdigest() != r['file_sha256']:
                sys.exit(f'FAIL  entry {i} (staff_location): the location does not hash to its file_sha256')
            print(f'OK    entry {i}: staff location at {r.get("label")}: {r["geo"]}')
            continue
        if r.get('kind') not in TEXT_KINDS or r.get('payload') is None: continue
        if hashlib.sha256(str(r['payload']).encode()).hexdigest() != r['file_sha256']:
            sys.exit(f'FAIL  entry {i} ({r["kind"]}): the payload does not hash to its file_sha256')
        if r['kind'] == 'damage_note' and str(r['payload']).startswith('{'):
            try:
                p = json.loads(r['payload'])
            except ValueError:
                p = {}
            if p.get('resolution') == 'agreed_with_renter':
                print(f'OK    entry {i}: damage added for the flagged {p.get("angle")} photo, agreed with the renter (round {p.get("round")}) at {p.get("ts")}')
            continue
        if r['kind'] == 'renter_confirmation':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the renter confirmation payload is not JSON')
            if p.get('status') == 'skipped':
                print(f'OK    entry {i}: not confirmed by the renter (driver continued: {p.get("reason")}) at {p.get("ts")}')
                continue
            extra = (f', {len(p.get("disputed_photo_ids") or [])} photo(s) disputed' if p.get('status') == 'disputed' else '') + \
                    (', with a photo' if p.get('photo_sha256') else '') + (', with a note' if p.get('note') else '') + \
                    (f', answered offline at {p.get("client_ts")}' if p.get('client_ts') else '') + \
                    (f', round {p.get("round")} after the driver retook {", ".join(p.get("retaken") or []) or "photos"}' if p.get('round') else '')
            print(f'OK    entry {i}: renter {p.get("status")} the inspection {p.get("inspection_id", "")[:8]}... at {p.get("ts")}{extra}')
        elif r['kind'] == 'dispute_reply':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the dispute reply payload is not JSON')
            print(f'OK    entry {i}: reply to the dispute by the {p.get("by_role")} at {p.get("ts")}')
        elif r['kind'] == 'photo_check':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the photo check payload is not JSON')
            n = len((p.get('details') or {}).get('findings') or [])
            extra = f', read {p.get("read_value")}' if p.get('read_value') else (f', {n} finding(s) for review' if p.get('kind') == 'damage_diff' else '')
            print(f'OK    entry {i}: AI photo check ({p.get("kind")}) {p.get("result")}{extra}, {len(p.get("evidence_ids") or [])} photo(s), {p.get("model") or "no model call"}, at {p.get("ts")}')
        elif r['kind'] == 'documents_submitted':
            lines = [x for x in r['payload'].split('\n') if x]
            if not all(len(x.split('|')) == 3 and len(x.split('|')[2]) == 64 for x in lines):
                sys.exit(f'FAIL  entry {i}: the document list is not "kind|side|sha256" lines')
            print(f'OK    entry {i}: renter documents sent: {", ".join(x.split("|")[0] for x in lines)}')
        elif r['kind'] == 'identity_verified_in_person':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the identity check payload is not JSON')
            seen_ = ', original ID seen' if p.get('original_seen') else ''
            print(f'OK    entry {i}: identity {"matched" if p.get("match") else "did not match"} in person{seen_} at {p.get("at")}')
        elif r['kind'] == 'handover_completed':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the handover statement is not JSON')
            print(f'OK    entry {i}: keys handed over at {p.get("at")}')
        elif r['kind'] == 'pass_scanned':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the pass scan statement is not JSON')
            print(f'OK    entry {i}: car pass scanned at {p.get("at")}')
        elif r['kind'] == 'message':
            print(f'OK    entry {i}: {(r.get("label") or "message").lower()} — its text matches the hash')
        elif r['kind'] == 'documents_deleted':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the deletion statement is not JSON')
            why = 'per the retention policy' if p.get('reason') == 'retention' else "at the renter's request"
            print(f'OK    entry {i}: {p.get("files")} ID image(s) deleted {why} at {p.get("at")} (their fingerprints stay in the record)')
        elif r['kind'] == 'office_decision':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the office decision is not JSON')
            print(f'OK    entry {i}: office decision {p.get("action")} by the {p.get("role")} at {p.get("at")} — reason: {p.get("reason")}')
        elif r['kind'] == 'contract_addendum':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the addendum statement is not JSON')
            print(f'OK    entry {i}: contract addendum signed by {p.get("signer")} ({p.get("via")}) at {p.get("at")} — addendum {str(p.get("statement_sha256"))[:12]}')
        elif r['kind'] == 'handover_route':
            try:
                p = json.loads(r['payload'])
            except ValueError:
                sys.exit(f'FAIL  entry {i}: the identity route statement is not JSON')
            why = f' — reason: {p.get("reason")}' if p.get('reason') else ''
            print(f'OK    entry {i}: {p.get("kind")} identity route {p.get("route")} at {p.get("at")}{why}')
        else:
            print(f'OK    entry {i}: {r["kind"]} text matches its hash')

    seen = {}
    for i, r in enumerate(rows, 1):
        h = r.get('btc_block_hash')
        if int(r.get('format') or 1) < 3 or not h: continue
        if h not in seen: seen[h] = block_by_hash(h)
        res = seen[h]
        if res[0] == 'unreachable':
            print(f'WAIT  entry {i}: block {r.get("btc_block_height")} could not be checked (explorers unreachable)'); continue
        if res[0] == 'missing':
            sys.exit(f'FAIL  entry {i} names block {h[:16]}... which does not exist: its not-before claim is false')
        _, name, height, ts = res
        if r.get('btc_block_height') is not None and int(r['btc_block_height']) != height:
            sys.exit(f'FAIL  entry {i} says block {r["btc_block_height"]} but that hash is block {height}')
        created = datetime.datetime.fromisoformat(r['created_iso'].replace('Z', '+00:00')).timestamp()
        mined = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
        if ts > created + SKEW:
            sys.exit(f'FAIL  entry {i}: block {height} was mined {mined:%Y-%m-%d %H:%M} UTC, after the entry was made')
        print(f'OK    entry {i} recorded after block {height}  (mined {mined:%Y-%m-%d %H:%M} UTC, checked on {name})')

    if path_json:
        p = json.load(open(path_json))
        anchored = p.get('evidence_head') or p.get('head') or ZERO
        hashes = [r['entry_hash'] for r in rows]
        if anchored == ZERO:
            print('OK    the anchor was taken before this booking had evidence entries')
        elif anchored not in hashes:
            sys.exit('FAIL  the anchored evidence head is not in these rows')
        else:
            k = hashes.index(anchored) + 1
            later = len(rows) - k
            print(f'OK    entries 1-{k} are the ones the anchor commits to' + (f'; {later} later entr{"y is" if later == 1 else "ies are"} not anchored yet' if later else ''))
    print('\nVERIFIED  The entries are intact' + (' and each v3 block checks out.' if seen else '.'))


def main(ots_path, txt_path, path_json=None):
    anchor_text = check_ots(ots_path, txt_path, sig=True)
    if path_json:
        check_path(path_json, anchor_text)


def check_ots(ots_path, txt_path, sig=True):
    """The .ots proves the anchor text; a Bitcoin block commits to it. Returns the anchor text."""
    data = open(ots_path, 'rb').read()
    if not data.startswith(MAGIC): sys.exit('FAIL  not an OpenTimestamps proof file')
    r = Reader(data); r.take(len(MAGIC))
    if r.varuint() != 1 or r.byte() != 0x08: sys.exit('FAIL  unexpected proof format')
    digest = r.take(32)

    anchor_text = open(txt_path, 'rb').read().decode('utf-8', 'replace')
    head = anchor_text.split('\n', 1)[0].strip()
    if head not in HEADERS: sys.exit(f'FAIL  unrecognised anchor header {head[:40]!r}')
    file_hash = hashlib.sha256(open(txt_path, 'rb').read()).digest()
    if file_hash != digest: sys.exit('FAIL  the .txt does not match this proof')
    print(f'OK    file fingerprint matches the proof  ({digest.hex()[:16]}...)  [{head}]')
    if HEADERS[head] in SIGNED and sig: check_manifest_sig(anchor_text)
    if HEADERS[head] == 6 and not V6.match(anchor_text): sys.exit('FAIL  a keely-anchor v6 manifest must be exactly: header, date, root, leaves, prev_manifest_sha256')

    found = []; walk(r, digest, found)
    btc = [f for f in found if f[0] == 'bitcoin']
    if not btc:
        sys.exit('WAIT  proof is still pending, no Bitcoin attestation yet')

    for _, height, merkle_root in btc:
        for name, base in EXPLORERS:
            h = header(base, height)
            if h[36:68] != merkle_root:
                sys.exit(f'FAIL  block {height} on {name} does not contain this record')
            when = datetime.datetime.fromtimestamp(int.from_bytes(h[68:72], 'little'), datetime.timezone.utc)
            print(f'OK    Bitcoin block {height} contains it  (checked on {name}, mined {when:%Y-%m-%d %H:%M} UTC)')
    print('\nVERIFIED  This exact record existed no later than that block, and has not changed since.')
    return anchor_text


# ── Keely's root keys: an SSHSIG endorsement of the signing key (OpenSSH PROTOCOL.sshsig, PROTOCOL.u2f) ──────────
ROOT_NS = 'keely-key'
KTYPES = ('ssh-ed25519', 'sk-ssh-ed25519@openssh.com')


def _sstr(b, i):
    n = int.from_bytes(b[i:i + 4], 'big')
    if i + 4 + n > len(b): raise ValueError('short')
    return b[i + 4:i + 4 + n], i + 4 + n


def _wrap(b): return len(b).to_bytes(4, 'big') + b


def ssh_pub(blob):
    t, i = _sstr(blob, 0); k, i = _sstr(blob, i); app = None
    t = t.decode()
    if t not in KTYPES or len(k) != 32: raise ValueError('key type')
    if t == KTYPES[1]: app, i = _sstr(blob, i)
    if i != len(blob): raise ValueError('key trailing')
    return t, k, app


def fingerprint(blob): return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def allowed_signers(text):
    """[(principal, key blob, namespaces | None, no_touch)] from an allowed_signers file."""
    out = []
    for line in text.splitlines():
        l = line.strip()
        if not l or l.startswith('#'): continue
        tok = re.findall(r'(?:[^\s"]+|"[^"]*")+', l)
        ti = next((k for k, t in enumerate(tok) if t in KTYPES), -1)
        if ti < 1 or ti + 1 >= len(tok): continue
        try:
            blob = base64.b64decode(tok[ti + 1]); ssh_pub(blob)
        except Exception:
            continue
        opts = ','.join(tok[1:ti]); m = re.search(r'namespaces="([^"]*)"', opts)
        out.append((tok[0], blob, [x.strip() for x in m.group(1).split(',')] if m else None, bool(re.search(r'(^|,)no-touch-required(,|$)', opts))))
    return out


def revoked_keys(text):
    out = []
    for line in (text or '').splitlines():
        t = line.split()
        if not t or t[0].startswith('#'): continue
        k = next((n for n, x in enumerate(t) if x in KTYPES), -1)
        if k >= 0 and k + 1 < len(t):
            try: out.append(base64.b64decode(t[k + 1]))
            except Exception: pass
    return out


def sshsig_blobs(text):
    return [base64.b64decode(''.join(m.split())) for m in re.findall(r'-----BEGIN SSH SIGNATURE-----(.*?)-----END SSH SIGNATURE-----', text, re.S)]


def verify_sshsig(blob, msg, signers, ns=ROOT_NS):
    """-> (ok, reason, principal, key blob). A security key must report touch (0x01) and PIN (0x04)."""
    try:
        if blob[:6] != b'SSHSIG' or int.from_bytes(blob[6:10], 'big') != 1: return (False, 'not an SSHSIG', None, None)
        i = 10; pub, i = _sstr(blob, i); nsb, i = _sstr(blob, i); reserved, i = _sstr(blob, i); halg, i = _sstr(blob, i); sig, i = _sstr(blob, i)
        if i != len(blob): return (False, 'trailing bytes', None, pub)
    except Exception:
        return (False, 'unreadable signature', None, None)
    if nsb.decode() != ns: return (False, f'namespace {nsb.decode()!r}, not {ns!r}', None, pub)
    if halg not in (b'sha512', b'sha256'): return (False, 'unknown hash', None, pub)
    who = next((s for s in signers if s[1] == pub), None)
    if not who: return (False, 'signed by a key that is not one of Keely\'s root keys', None, pub)
    if who[2] is not None and ns not in who[2]: return (False, 'that root key is not allowed for ' + ns, who[0], pub)
    t, key, app = ssh_pub(pub)
    try:
        st, j = _sstr(sig, 0); raw, j = _sstr(sig, j)
        if st.decode() != t or len(raw) != 64: raise ValueError
        flags = counter = None
        if app is not None: flags, counter = sig[j], int.from_bytes(sig[j + 1:j + 5], 'big'); j += 5
        if j != len(sig): raise ValueError
    except Exception:
        return (False, 'unreadable signature', who[0], pub)
    signed = b'SSHSIG' + _wrap(nsb) + _wrap(reserved) + _wrap(halg) + _wrap((hashlib.sha512 if halg == b'sha512' else hashlib.sha256)(msg).digest())
    data = signed
    if app is not None:
        if not who[3] and not flags & 0x01: return (False, 'the security key was not touched (no user-presence flag)', who[0], pub)
        if not flags & 0x04: return (False, 'the security key\'s PIN was not entered (no user-verification flag)', who[0], pub)
        data = hashlib.sha256(app).digest() + bytes([flags]) + counter.to_bytes(4, 'big') + hashlib.sha256(signed).digest()
    if not ed25519_verify(key, data, raw): return (False, 'the signature does not match the key file', who[0], pub)
    return (True, 'ok', who[0], pub)


def check_root_keys(root_keys_path, sig_path, revoked_path=None, key_bytes=None):
    """One of Keely's root keys endorsed the signing key file (its exact bytes)."""
    if key_bytes is None:
        try: key_bytes = open(KEY_FILE, 'rb').read() if KEY_FILE else get_bytes(KEY_URL)
        except Exception: sys.exit('WAIT  Keely\'s public key file could not be fetched (pass --key to use a saved copy)')
    signers = allowed_signers(open(root_keys_path, encoding='utf-8').read())
    if not signers: sys.exit('FAIL  no root keys in ' + root_keys_path)
    blobs = sshsig_blobs(open(sig_path, encoding='utf-8').read())
    if not blobs: sys.exit('FAIL  no SSH signature in ' + sig_path)
    revoked = revoked_keys(open(revoked_path, encoding='utf-8').read()) if revoked_path else []
    why = 'no valid endorsement'
    for b in blobs:
        ok, reason, who, pub = verify_sshsig(b, key_bytes, signers)
        if pub is not None and pub in revoked: why = f'root key {who or fingerprint(pub)} has been revoked'; continue
        if ok:
            kid = json.loads(key_bytes.decode()).get('key_id')
            print(f'OK    Key confirmed by root key {who}  ({fingerprint(pub)}; touch + PIN on the YubiKey) — signing key {kid}')
            return who, fingerprint(pub), kid
        why = reason
    sys.exit('FAIL  ' + why)


# ── a renter's proof bundle (receipt → "Download proof bundle"): everything at once ────────────────────────────────
def check_bundle(zip_path):
    import contextlib, io, os, tempfile, zipfile
    global KEY_FILE
    z = zipfile.ZipFile(zip_path)
    for n in z.namelist():
        if n.startswith('/') or '..' in n.split('/'): sys.exit('FAIL  the bundle has an unsafe file name: ' + n)
    d = tempfile.mkdtemp(prefix='keely-proof-'); z.extractall(d)
    P = lambda *a: os.path.join(d, *a)
    ls = lambda sub, ext: sorted(os.path.join(d, sub, f) for f in (os.listdir(P(sub)) if os.path.isdir(P(sub)) else []) if f.endswith(ext))
    meta = json.load(open(P('records', 'bundle.json'))) if os.path.exists(P('records', 'bundle.json')) else {}
    print(f'Keely proof bundle  {meta.get("ref", "")}  ({len(z.namelist())} files)\n')
    res = {}

    def run(name, fn, *a):
        buf = io.StringIO(); st = 'OK'; out = None
        try:
            with contextlib.redirect_stdout(buf): out = fn(*a)
        except SystemExit as e:
            msg = str(e.code if e.code is not None else '')
            buf.write(msg + '\n'); st = 'WAIT' if msg.startswith('WAIT') else 'FAIL'
        except Exception as e:
            buf.write(f'FAIL  {e}\n'); st = 'FAIL'
        text = buf.getvalue()
        if st == 'OK' and re.search(r'^WAIT', text, re.M): st = 'WAIT'
        print(f'--- {name} ---'); print(text.rstrip() + '\n')
        res[name] = (st, out, text)
        return out

    rows, path = P('records', 'evidence.json'), P('records', 'path.json')
    txts, otss = ls('anchor', '.txt'), ls('anchor', '.ots')
    has_anchor = os.path.exists(path) and txts

    def unchanged():
        files = json.load(open(P('records', 'files.json'))) if os.path.exists(P('records', 'files.json')) else []
        ev = {int(r['id']): r for r in json.load(open(rows))}
        gone = [f for f in files if f.get('missing')]
        files = [f for f in files if not f.get('missing')]
        for f in files:
            b = open(P('files', f['file']), 'rb').read()
            if hashlib.sha256(b).hexdigest() != ev[int(f['entry_id'])]['file_sha256']:
                sys.exit(f'FAIL  {f["file"]} does not match the fingerprint sealed for it: the file was changed')
        print(f'OK    {len(files)} file(s) match the fingerprints sealed for them')
        if gone: print(f'WAIT  {len(gone)} sealed file(s) could not be read from storage when the bundle was made; their records still check')
        check_entries(rows, path if os.path.exists(path) else None)
        if has_anchor:
            check_path(path, open(txts[0], encoding='utf-8').read())
            pm = P('anchor', 'previous.manifest')   # v6+: the run before, whose sha256 the night's manifest names
            if prev_of(open(txts[0], encoding='utf-8').read()) is not None:
                check_link(open(txts[0], encoding='utf-8').read(), open(pm, 'rb').read().decode('utf-8') if os.path.exists(pm) else None)
        else: print('WAIT  not sealed into an anchor yet (tonight)')
    run('Unchanged', unchanged)

    def bitcoin():
        if not has_anchor: sys.exit('WAIT  not sealed yet: the Bitcoin proof follows tonight\'s seal')
        if not otss: sys.exit('WAIT  no .ots proof in the bundle yet')
        last = None
        for o in otss:
            try:
                check_ots(o, txts[0], sig=False); return
            except SystemExit as e:
                last = str(e.code)
        sys.exit(last or 'FAIL  no proof matched')
    run('In Bitcoin', bitcoin)

    KEY_FILE = P('keys', 'keely-signing-key.json') if os.path.exists(P('keys', 'keely-signing-key.json')) else KEY_FILE
    global PQ_KEY_FILE
    PQ_KEY_FILE = P('keys', 'keely-pq-signing-key.json') if os.path.exists(P('keys', 'keely-pq-signing-key.json')) else PQ_KEY_FILE

    def signed():
        if not has_anchor: sys.exit('WAIT  not sealed yet')
        t = open(txts[0], encoding='utf-8').read()
        if t.startswith('keely-anchor v6\n'): sys.exit('WAIT  this anchor is not signed (keely-anchor v6: signing was unavailable that night)')
        if not re.match(r'keely-anchor v[4578]\n', t): sys.exit('WAIT  this anchor predates Keely\'s signature (keely-anchor v4)')
        check_manifest_sig(t)
    run('Signed by Keely', signed)

    def root():
        if not os.path.exists(P('keys', 'keely-root-keys')) or not os.path.exists(P('keys', 'keely-signing-key.json.sig')):
            sys.exit('WAIT  no root-key endorsement in this bundle')
        rv = P('keys', 'keely-root-keys.revoked')
        return check_root_keys(P('keys', 'keely-root-keys'), P('keys', 'keely-signing-key.json.sig'), rv if os.path.exists(rv) else None,
                               open(P('keys', 'keely-signing-key.json'), 'rb').read())
    run('Key confirmed by root key', root)

    print('=== The four checks (as on keely.ae/verify) ===')
    for name in ('Unchanged', 'In Bitcoin', 'Signed by Keely', 'Key confirmed by root key'):
        st, out, text = res[name]
        last = [l for l in text.splitlines() if l.strip()]
        note = (last[-1][6:] if last else '') if st != 'OK' else ''
        if name == 'Key confirmed by root key' and st == 'OK' and out: note = f'{out[0]}  {out[1]}'
        if name == 'Signed by Keely' and st == 'OK':
            mk = re.search(r'key ([0-9a-f]{8})( \+ ML-DSA-65 key ([0-9a-f]{8}))?', text)
            note = ('key ' + mk.group(1) + (' + ML-DSA-65 key ' + mk.group(3) if mk.group(3) else '')) if mk else ''
        if name == 'In Bitcoin' and st == 'OK':
            m = re.search(r'Bitcoin block (\d+) contains it .*?mined ([^)]+)\)', text); note = f'block {m.group(1)}, mined {m.group(2)}' if m else ''
        print(f'{st:<5} {name:<27} {note}'.rstrip())
    if any(r[0] == 'FAIL' for r in res.values()): sys.exit(1)
    if any(r[0] == 'WAIT' for r in res.values()): sys.exit(2)
    print('\nVERIFIED  Unchanged, in Bitcoin, signed by Keely, and the key confirmed by Keely\'s root key.')


if __name__ == '__main__':
    if '--pq-key' in sys.argv:
        i = sys.argv.index('--pq-key')
        if i + 1 >= len(sys.argv): sys.exit(__doc__)
        PQ_KEY_FILE = sys.argv[i + 1]; del sys.argv[i:i + 2]
    if '--key' in sys.argv:
        i = sys.argv.index('--key')
        if i + 1 >= len(sys.argv): sys.exit(__doc__)
        KEY_FILE = sys.argv[i + 1]; del sys.argv[i:i + 2]
    if len(sys.argv) in (2, 3) and sys.argv[1].lower().endswith('.zip') and sys.argv[2:] in ([], ['--root-keys']):
        check_bundle(sys.argv[1])   # --root-keys: the root-key check (always part of a bundle check; keely.ae/verify prints it)
    elif len(sys.argv) >= 4 and sys.argv[1] == '--root-keys':
        rv = None
        if '--revoked' in sys.argv:
            i = sys.argv.index('--revoked'); rv = sys.argv[i + 1] if i + 1 < len(sys.argv) else sys.exit(__doc__); del sys.argv[i:i + 2]
        if len(sys.argv) != 4: sys.exit(__doc__)
        check_root_keys(sys.argv[2], sys.argv[3], rv)
        print('\nVERIFIED  Keely\'s signing key is endorsed by one of its root keys.')
    elif len(sys.argv) >= 3 and sys.argv[1] == '--chain':
        check_chain(sys.argv[2:])
    elif len(sys.argv) == 3 and sys.argv[1] == '--sig':
        check_sig_file(sys.argv[2])
    elif len(sys.argv) in (3, 4) and sys.argv[1] == '--entries':
        check_entries(*sys.argv[2:])
    elif len(sys.argv) in (3, 4):
        main(*sys.argv[1:])
    else:
        sys.exit(__doc__)
