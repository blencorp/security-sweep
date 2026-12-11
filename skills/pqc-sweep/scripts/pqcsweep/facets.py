"""Normalised names ("facets") for a finding, so `scan --algorithm X` can
answer for an algorithm family (SHA-3), a parameter (P-256, AES-128, GCM), a
protocol version (TLS 1.2) or a composite (HMAC-SHA-256, X25519 inside
X25519MLKEM768) whatever spelling the code used."""

import re

from . import rules

CURVES = {
    "p256": "P-256", "prime256v1": "P-256", "secp256r1": "P-256", "p384": "P-384", "secp384r1": "P-384",
    "p521": "P-521", "secp521r1": "P-521", "secp256k1": "secp256k1", "x25519": "X25519", "curve25519": "X25519",
    "x448": "X448", "ed25519": "Ed25519", "ed448": "Ed448",
}
MODES = ("gcm", "cbc", "ctr", "ccm", "ocb", "ecb", "cfb", "ofb", "xts", "siv")
TLS_NAMES = {0: "SSLv2", 1: "SSLv3", 2: "TLS1.0", 3: "TLS1.1", 4: "TLS1.2", 5: "TLS1.3"}


def _norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _sha_specific(n):
    """'sha3-224' -> {'SHA3-224', 'SHA-3'}; 'sha256' -> {'SHA-256'}; 'hs384' -> {'SHA-384'}"""
    out = set()
    m = re.search(r"sha3[-_/]?(224|256|384|512)", n)
    if m:
        return {"SHA3-" + m.group(1), "SHA-3"}
    m = re.search(r"sha[-_]?(1|224|256|384|512)(?:[-_/](224|256))?", n)
    if m:
        out.add("SHA-1" if m.group(1) == "1" else ("SHA-%s/%s" % (m.group(1), m.group(2)) if m.group(2) else "SHA-" + m.group(1)))
        if m.group(1) != "1":
            out.add("SHA-2")
    m = re.match(r"^(?:hs|rs|ps|es)(256|384|512)$", n)
    if m:
        out |= {"SHA-" + m.group(1), "SHA-2"}
    return out


def of_name(name):
    """Facets for one raw name or token part."""
    if not name:
        return set()
    raw = name.strip().strip("'\"`")
    n = raw.lower()
    nn = _norm(raw)
    out = set()
    h = rules.hash_algo(raw)
    if h:
        out.add(h)
    out |= _sha_specific(n)
    if "md5" in nn:
        out.add("MD5")
    c = rules.cipher_algo(raw)
    if c:
        out.add(c)
        if c in ("AES", "ECB") and n.startswith(("aes", "id-aes")):
            out.add("AES")
            m = re.search(r"(128|192|256)", n)
            if m:
                out.add("AES-" + m.group(1))
            m = re.search(r"-(gcm|cbc|ctr|ccm|ocb|ecb|cfb|ofb|xts|siv)\b", n)
            if m:
                out.add(m.group(1).upper())
    rank = rules.tls_version(raw)
    if rank is not None:
        out.add(TLS_NAMES[rank])
    rest = nn
    if "secp256k1" in rest:          # contains "p256" but is not P-256
        out.add("secp256k1")
        rest = rest.replace("secp256k1", "#")
    for key, label in CURVES.items():
        if key != "secp256k1" and key in rest:
            out.add(label)
    for fn in (rules.ssh_kex_algo, rules.ssh_sig_algo, rules.ssh_cipher_algo, rules.ssh_mac_algo):
        if fn(raw):
            out.add(fn(raw))
    g = rules.group_algo(raw)
    if g:
        out.add(g)
        if g == "HYBRID-KEM":
            out.add("ML-KEM")
    if "mlkem" in nn:
        out.add("ML-KEM")
        m = re.search(r"mlkem(512|768|1024)", nn)
        if m:
            out.add("ML-KEM-" + m.group(1))
    if "mldsa" in nn:
        out.add("ML-DSA")
        m = re.search(r"mldsa(44|65|87)", nn)
        if m:
            out.add("ML-DSA-" + m.group(1))
    for fn in (rules.keytype, rules.jwt_alg, rules.webcrypto):
        a = fn(raw)[0]
        if a:
            out.add(a)
    if re.match(r"^(rs|ps)(256|384|512)$", n) or n.startswith("rsa"):
        out.add("RSA")
    m = re.match(r"^es(256|384|512)(k?)$", n)
    if m:
        out |= {"ECDSA", "SHA-" + m.group(1), "secp256k1" if m.group(2) else
                {"256": "P-256", "384": "P-384", "512": "P-521"}[m.group(1)]}
    if n.startswith("hs") and re.match(r"^hs(256|384|512)$", n):
        out |= {"HMAC-SHA-" + n[2:], "HMAC-SHA-2"}
    if n.startswith("hmac"):
        out |= {"HMAC-" + x for x in _sha_specific(n[4:]) if x != "SHA-2"}
    if n.startswith("ec") and ":" not in n and n in ("ec", "ecdsa"):
        out.add("EC")
    return out


def _split(token):
    return [x for x in re.split(r"[\s:,]+", token or "") if x]


def of_finding(f):
    out = {f["algorithm"]}
    parts = _split(f.get("token")) + [f.get("curve") or "", f.get("type") or ""]
    for part in parts:
        out |= of_name(part)
    if f.get("sig_algo"):
        out.add(f["sig_algo"])
    if f.get("sig_hash"):
        out |= of_name(f["sig_hash"])
    if f["usage"] == "mac":
        out |= {"HMAC-" + x for x in out if x.startswith(("SHA-", "SHA3-")) and x not in ("SHA-2", "SHA-3")}
        out |= {x for x in ("HMAC-SHA-2", "HMAC-SHA-3") if f["algorithm"] == x}
    if f["algorithm"] == "HYBRID-KEM":
        out.add("ML-KEM")
    out.discard("")
    return sorted(out)


def of_term(term):
    """Facets a search term can mean."""
    out = of_name(term)
    up = term.strip().upper()
    if up in rules.load()["algorithms"]:
        out.add(up)
    for a in rules.load()["algorithms"]:
        if a.upper() == up:
            out.add(a)
    nn = _norm(term)
    if nn in ("sha2",):
        out.add("SHA-2")
    if nn in ("sha3",):
        out.add("SHA-3")
    if nn in MODES:
        out.add(nn.upper())
    m = re.match(r"^HMAC[-_ ]?(.*)$", up)
    if m and m.group(1):
        out |= {"HMAC-" + x for x in _sha_specific(m.group(1).lower()) if x not in ("SHA-2", "SHA-3")}
        if m.group(1).replace("-", "") in ("SHA2",):
            out.add("HMAC-SHA-2")
        if m.group(1).replace("-", "") in ("SHA3",):
            out.add("HMAC-SHA-3")
    return out
