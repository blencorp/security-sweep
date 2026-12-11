"""Certificates, public keys and private keys found in the project.

Certificates and public keys are parsed (a minimal DER reader) for the key
algorithm, size, signature algorithm and expiry. Private keys are reported
from their PEM header only: their contents are never decoded, printed or
copied. OIDs come from `openssl list -public-key-algorithms` and
`openssl list -signature-algorithms` (OpenSSL 4.1)."""

import base64
import datetime
import re

PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----", re.S)
SSH_PUB_RE = re.compile(r"(?:^|[ \t])(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|"
                        r"sk-ecdsa-sha2-nistp256@openssh\.com)[ \t]+[A-Za-z0-9+/=]{20,}", re.M)
BINARY_STORES = (".p12", ".pfx", ".jks", ".keystore", ".der", ".p7b", ".p7c", ".bks")

KEY_OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", "undetermined"),
    "1.2.840.113549.1.1.10": ("RSA", "signature"),
    "1.2.840.10045.2.1": ("EC", "undetermined"),
    "1.2.840.10040.4.1": ("DSA", "signature"),
    "1.2.840.113549.1.3.1": ("DH", "key-establishment"),
    "1.2.840.10046.2.1": ("DH", "key-establishment"),
    "1.3.101.110": ("ECDH", "key-establishment"),
    "1.3.101.111": ("ECDH", "key-establishment"),
    "1.3.101.112": ("EdDSA", "signature"),
    "1.3.101.113": ("EdDSA", "signature"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", "signature"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", "signature"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", "signature"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM", "key-establishment"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM", "key-establishment"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM", "key-establishment"),
}
SIG_OIDS = {
    "1.2.840.113549.1.1.4": ("RSA", "MD5"),
    "1.2.840.113549.1.1.5": ("RSA", "SHA-1"),
    "1.2.840.113549.1.1.14": ("RSA", "SHA-224"),
    "1.2.840.113549.1.1.11": ("RSA", "SHA-256"),
    "1.2.840.113549.1.1.12": ("RSA", "SHA-384"),
    "1.2.840.113549.1.1.13": ("RSA", "SHA-512"),
    "1.2.840.113549.1.1.10": ("RSA", None),
    "1.2.840.10045.4.1": ("ECDSA", "SHA-1"),
    "1.2.840.10045.4.3.1": ("ECDSA", "SHA-224"),
    "1.2.840.10045.4.3.2": ("ECDSA", "SHA-256"),
    "1.2.840.10045.4.3.3": ("ECDSA", "SHA-384"),
    "1.2.840.10045.4.3.4": ("ECDSA", "SHA-512"),
    "1.2.840.10040.4.3": ("DSA", "SHA-1"),
    "2.16.840.1.101.3.4.3.2": ("DSA", "SHA-256"),
    "1.3.101.112": ("EdDSA", None),
    "1.3.101.113": ("EdDSA", None),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", None),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", None),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", None),
}
# Parameter sets, kept so `scan --algorithm ML-DSA-87` can answer.
PQ_PARAMS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
# RFC 5280 extensions: basicConstraints, keyUsage, extKeyUsage.
EXT_BASIC, EXT_KU, EXT_EKU = "2.5.29.19", "2.5.29.15", "2.5.29.37"
KU_BITS = ("digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign",
           "cRLSign", "encipherOnly", "decipherOnly")
EKU_NAMES = {"1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth", "1.3.6.1.5.5.7.3.3": "codeSigning",
             "1.3.6.1.5.5.7.3.4": "emailProtection", "1.3.6.1.5.5.7.3.8": "timeStamping",
             "1.3.6.1.5.5.7.3.9": "OCSPSigning", "2.5.29.37.0": "anyExtendedKeyUsage"}
CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}


class DerError(ValueError):
    pass


def _tlv(b, i):
    if i + 2 > len(b):
        raise DerError("truncated")
    tag = b[i]
    ln = b[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        if k == 0 or k > 4 or i + k > len(b):
            raise DerError("bad length")
        ln = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + ln > len(b):
        raise DerError("truncated value")
    return tag, b[i:i + ln], i + ln


def _children(b):
    out, i = [], 0
    while i < len(b):
        tag, val, i = _tlv(b, i)
        out.append((tag, val))
    return out


def _oid(v):
    if not v:
        raise DerError("empty oid")
    parts = [v[0] // 40, v[0] % 40] if v[0] < 80 else [2, v[0] - 80]
    n = 0
    for c in v[1:]:
        n = (n << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(n)
            n = 0
    return ".".join(str(p) for p in parts)


def _time(tag, v):
    s = v.decode("ascii", "replace").rstrip("Z")
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSS
            d = datetime.datetime.strptime(s[:12], "%y%m%d%H%M%S")
        else:
            d = datetime.datetime.strptime(s[:14], "%Y%m%d%H%M%S")
        return d.strftime("%Y-%m-%d")
    except ValueError:
        return None


def spki(seq_value):
    """SubjectPublicKeyInfo contents -> {"algo", "usage", "oid", "bits"|"curve"}"""
    kids = _children(seq_value)
    alg = _children(kids[0][1])
    oid = _oid(alg[0][1])
    algo, usage = KEY_OIDS.get(oid, ("unrecognized:" + oid, "undetermined"))
    info = {"algo": algo, "usage": usage, "oid": oid}
    if oid in PQ_PARAMS:
        info["params"] = PQ_PARAMS[oid]
    if algo == "EC" and len(alg) > 1 and alg[1][0] == 0x06:
        info["curve"] = CURVE_OIDS.get(_oid(alg[1][1]), _oid(alg[1][1]))
    if algo == "RSA":
        try:
            bits = kids[1][1][1:]  # BIT STRING: skip unused-bits byte
            rsa = _children(_tlv(bits, 0)[1])
            mod = rsa[0][1].lstrip(b"\x00")
            info["bits"] = len(mod) * 8 - (8 - mod[0].bit_length())
        except (DerError, IndexError):
            pass
    return info


def _extensions(tbs, k):
    """-> {"ca": bool|None, "key_usage": [names]|None, "eku": [names]|None}"""
    out = {"ca": None, "key_usage": None, "eku": None}
    for tag, val in tbs[k + 6:]:
        if tag != 0xA3:  # [3] extensions
            continue
        for _, ext in _children(_children(val)[0][1]):
            parts = _children(ext)
            oid = _oid(parts[0][1])
            body = parts[-1][1]  # OCTET STRING (after an optional critical BOOLEAN)
            if oid == EXT_BASIC:
                inner = _children(_tlv(body, 0)[1])
                out["ca"] = bool(inner and inner[0][0] == 0x01 and inner[0][1] not in (b"", b"\x00"))
            elif oid == EXT_KU:
                _, bits, _ = _tlv(body, 0)
                unused, data = bits[0], bits[1:]
                names = []
                for i, name in enumerate(KU_BITS):
                    byte, bit = divmod(i, 8)
                    if byte < len(data) and data[byte] & (0x80 >> bit) and not (byte == len(data) - 1 and bit >= 8 - unused):
                        names.append(name)
                out["key_usage"] = names
            elif oid == EXT_EKU:
                out["eku"] = [EKU_NAMES.get(_oid(v), _oid(v)) for _, v in _children(_tlv(body, 0)[1])]
    return out


def _role(ca, self_issued):
    """What the certificate is, from what it says. Trust is never checked: a
    self-issued CA is only a possible root."""
    if ca:
        return "possible root" if self_issued else "CA"
    return "self-issued" if self_issued else "end entity"


def certificate(der):
    tag, cert, _ = _tlv(der, 0)
    kids = _children(cert)
    tbs = _children(kids[0][1])
    k = 1 if tbs[0][0] == 0xA0 else 0  # optional [0] version
    validity = _children(tbs[k + 3][1])
    key = spki(tbs[k + 5][1])
    sig_oid = _oid(_children(kids[1][1])[0][1])
    sig_algo, sig_hash = SIG_OIDS.get(sig_oid, ("unrecognized:" + sig_oid, None))
    try:
        ext = _extensions(tbs, k)
    except (DerError, IndexError):
        ext = {"ca": None, "key_usage": None, "eku": None}
    self_issued = tbs[k + 2][1] == tbs[k + 4][1]  # issuer and subject names, byte for byte
    out = {"key": key, "sig_algo": sig_algo, "sig_hash": sig_hash, "sig_oid": sig_oid,
           "not_after": _time(*validity[1]), "self_issued": self_issued, "role": _role(ext["ca"], self_issued),
           "key_usage": ext["key_usage"], "eku": ext["eku"]}
    if sig_oid in PQ_PARAMS:
        out["sig_params"] = PQ_PARAMS[sig_oid]
    return out


def _private_key_type(label):
    m = re.match(r"(RSA|EC|DSA|OPENSSH|ENCRYPTED)? ?PRIVATE KEY$", label)
    if not m:
        return None
    t = m.group(1)
    return {"RSA": "RSA", "EC": "EC", "DSA": "DSA"}.get(t or "", "unknown type")


def scan_text(text):
    """-> list of items: {"kind", "line", ...}. Private key bodies are never
    decoded."""
    out = []
    for m in PEM_RE.finditer(text):
        label = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        pk = _private_key_type(label)
        if pk:
            out.append({"kind": "private-key", "line": line, "key_type": pk, "label": label})
            continue
        if label not in ("CERTIFICATE", "PUBLIC KEY", "RSA PUBLIC KEY", "X509 CRL", "TRUSTED CERTIFICATE"):
            continue
        try:
            der = base64.b64decode(re.sub(r"\s+", "", m.group(2)), validate=True)
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
                c = certificate(der)
                out.append({"kind": "certificate", "line": line, **c})
            elif label == "PUBLIC KEY":
                out.append({"kind": "public-key", "line": line, "key": spki(_tlv(der, 0)[1])})
            elif label == "X509 CRL":
                out.append({"kind": "unparsed-pem", "line": line, "label": "X509 CRL (not inspected)"})
            elif label == "RSA PUBLIC KEY":
                mod = _children(_tlv(der, 0)[1])[0][1].lstrip(b"\x00")
                out.append({"kind": "public-key", "line": line,
                            "key": {"algo": "RSA", "usage": "undetermined", "bits": len(mod) * 8 - (8 - mod[0].bit_length())}})
        except (DerError, ValueError, IndexError, TypeError):
            out.append({"kind": "unparsed-pem", "line": line, "label": label})
    for m in SSH_PUB_RE.finditer(text):
        t = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        if "rsa" in t:
            a = "RSA"
        elif "dss" in t:
            a = "DSA"
        elif "ed25519" in t or "ed448" in t:
            a = "EdDSA"
        else:
            a = "ECDSA"
        out.append({"kind": "ssh-public-key", "line": line, "key": {"algo": a, "usage": "signature", "type": t}})
    return out
