"""Algorithm classification from rules.json, and the name normalisation that
maps what code writes ('sha1', 'des-ede3-cbc', 'RS256', 'ec') to a rule.

The classifications themselves live in rules.json with a cited source each;
this module only maps spellings to those entries."""

import json
import os
import re

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES_PATH = os.path.join(SKILL_DIR, "rules.json")

ATTENTION = ("quantum-vulnerable", "disallowed", "deprecated", "not-approved", "not-tls13", "review", "legacy-use")
INVENTORY = ("approved", "post-quantum", "hybrid")
CLASS_ORDER = {c: i for i, c in enumerate(ATTENTION + INVENTORY)}

_rules = None


def load():
    global _rules
    if _rules is None:
        with open(RULES_PATH) as f:
            _rules = json.load(f)
    return _rules


def algo(name):
    return load()["algorithms"].get(name)


def needs_attention(cls):
    return cls in ATTENTION


def deadlines(usage):
    d = load()["deadlines"]
    if usage == "signature-verification":
        usage = "signature"
    if usage in d:
        return [d[usage]["federal"], d[usage]["nist"]]
    if usage == "undetermined":
        return [d["key-establishment"]["federal"], d["signature"]["federal"],
                "NIST: quantum-vulnerable public-key cryptography deprecated after 2030, disallowed after 2035 (IR 8547 Tables 2 and 4)"]
    return []


def _clean(s):
    return re.sub(r"[\s_]", "", s.lower())


# ---------------------------------------------------------------- hashes

def hash_algo(name):
    """'sha1' / 'SHA-1' / 'sha512-224' / 'md5' -> rule name, or None."""
    n = _clean(name).replace("/", "-")
    if n in ("md5", "md4", "md2"):
        return "MD5" if n == "md5" else None
    if n in ("sha1", "sha-1", "sha", "dss1"):
        return "SHA-1"
    if n in ("sha224", "sha-224", "sha512-224", "sha-512-224", "sha512224", "sha3-224", "sha3224"):
        return "SHA-224"
    if n in ("sha256", "sha-256", "sha512-256", "sha-512-256", "sha512256"):
        return "SHA-256"
    if n in ("sha384", "sha-384"):
        return "SHA-384"
    if n in ("sha512", "sha-512"):
        return "SHA-512"
    if re.match(r"^sha3-?(256|384|512)$", n) or re.match(r"^shake(128|256)$", n):
        return "SHA-3"
    if n in ("ripemd160", "rmd160", "ripemd-160", "ripemd"):
        return "RIPEMD-160"
    if n.startswith("blake2"):
        return "BLAKE2"
    return None


def mac_algo(hash_name):
    h = hash_algo(hash_name)
    if h == "SHA-1":
        return "HMAC-SHA-1"
    if h == "MD5":
        return "HMAC-MD5"
    if h == "SHA-224":
        return "HMAC-SHA-224"
    if h in ("SHA-256", "SHA-384", "SHA-512"):
        return "HMAC-SHA-2"
    if h == "SHA-3":
        return "HMAC-SHA-3"
    return None


# --------------------------------------------------------------- ciphers

# Key size is optional: node-forge and WebCrypto-style names ('AES-CBC') take
# it from the key.
_AES = re.compile(r"^(?:id-)?aes(?:-?(?:128|192|256))?(?:-(?:cbc|cfb|cfb1|cfb8|ofb|ctr|gcm|ccm|ocb|xts|wrap|wrap-pad|siv|"
                  r"gcm-siv|cbc-hmac-sha1|cbc-hmac-sha256))?$")
_AES_ECB = re.compile(r"^(?:id-)?aes(?:-?(?:128|192|256))?-ecb$")
_TDEA = re.compile(r"^(?:des-ede3?(?:-(?:cbc|cfb|cfb1|cfb8|ofb|ecb))?|des3|des-ede3-wrap|tripledes|3des(?:-(?:cbc|ecb))?|"
                   r"triple-des)$")
_DES = re.compile(r"^(?:des(?:-(?:cbc|cfb|cfb1|cfb8|ofb|ecb))?|desx(?:-cbc)?)$")


def cipher_algo(name):
    """Complete OpenSSL-style cipher names ('aes-256-gcm', 'des-ede3-cbc',
    'aes-128-ecb') -> rule; an unknown or invented name -> None (reported as
    unrecognised, never as a near match)."""
    n = name.lower()
    if _AES_ECB.match(n):
        return "ECB"
    if _AES.match(n):
        return "AES"
    if _TDEA.match(n):
        return "TDEA"
    if _DES.match(n):
        return "DES"
    if re.match(r"^(?:rc4(?:-40|-hmac-md5)?|arcfour)$", n):
        return "RC4"
    if re.match(r"^(?:bf|blowfish)(?:-(?:cbc|cfb|ecb|ofb))?$", n):
        return "BLOWFISH"
    if re.match(r"^x?chacha20(?:-poly1305)?$", n):
        return "CHACHA20"
    return None


# ------------------------------------------------------------ public key

def keytype(name):
    """Key or algorithm type -> (rule, usage). usage is 'undetermined' when the
    key type alone does not say whether it signs or establishes keys."""
    n = name.lower().replace("_", "-")
    if n in ("rsa", "rsa-pss", "rsassa-pss"):
        return ("RSA", "signature") if "pss" in n else ("RSA", "undetermined")
    if n in ("dsa",):
        return "DSA", "signature"
    if n in ("ec", "ecdsa"):
        return ("ECDSA", "signature") if n == "ecdsa" else ("EC", "undetermined")
    if n in ("ed25519", "ed448", "eddsa"):
        return "EdDSA", "signature"
    if n in ("x25519", "x448", "ecdh"):
        return "ECDH", "key-establishment"
    if n in ("dh", "dhx"):
        return "DH", "key-establishment"
    if re.match(r"^ml-?kem(?:-?(?:512|768|1024))?$", n):
        return "ML-KEM", "key-establishment"
    if re.match(r"^ml-?dsa(?:-?(?:44|65|87))?$", n):
        return "ML-DSA", "signature"
    if re.match(r"^slh-?dsa(?:-[\w-]+)?$", n):
        return "SLH-DSA", "signature"
    return None, None


def jwt_alg(name):
    if re.match(r"^(RS|PS)(256|384|512)$", name):
        return "RSA", "signature"
    if re.match(r"^ES(256|384|512|256K)$", name):
        return "ECDSA", "signature"
    if name in ("EdDSA", "Ed25519", "Ed448"):
        return "EdDSA", "signature"
    if re.match(r"^HS(256|384|512)$", name):
        return "HMAC-SHA-2", "mac"
    if name.startswith("ML-DSA"):
        return "ML-DSA", "signature"
    return None, None


def webcrypto(name):
    n = name.upper()
    if n in ("RSASSA-PKCS1-V1_5", "RSA-PSS"):
        return "RSA", "signature"
    if n == "RSA-OAEP":
        return "RSA", "key-establishment"
    if n == "ECDSA":
        return "ECDSA", "signature"
    if n in ("ECDH", "X25519", "X448"):
        return "ECDH", "key-establishment"
    if n in ("ED25519", "ED448"):
        return "EdDSA", "signature"
    if n.startswith("ML-KEM"):
        return "ML-KEM", "key-establishment"
    if n.startswith("ML-DSA"):
        return "ML-DSA", "signature"
    return None, None


# ------------------------------------------------------------------ TLS

_TLS_RANK = {"sslv2": 0, "sslv3": 1, "tlsv1": 2, "tlsv1.0": 2, "tlsv1.1": 3, "tlsv1.2": 4, "tlsv1.3": 5}


def tls_version(name):
    """'TLSv1.2' / 'TLSv1_2' / 'tls1.2' -> rank 0..5 or None."""
    n = re.sub(r"\s+", "", name.lower()).replace("_", ".")
    n = re.sub(r"\.method$", "", n)
    n = re.sub(r"^tls(?=\d)", "tlsv", n)
    return _TLS_RANK.get(n)


def tls_rule(lowest_rank):
    return "TLS1.3" if lowest_rank is not None and lowest_rank >= 5 else "TLS<1.3"


# TLS group names as `openssl list -all-tls-groups` (OpenSSL 4.1) prints them,
# plus the curve aliases nginx and Apache accept. Exact names only: an invented
# name ('mlkemBOGUS') is reported as unrecognised, never as a near match.
TLS_GROUPS = {
    "x25519": "ECDH", "x448": "ECDH", "secp256r1": "ECDH", "prime256v1": "ECDH", "p-256": "ECDH", "p256": "ECDH",
    "secp384r1": "ECDH", "p-384": "ECDH", "p384": "ECDH", "secp521r1": "ECDH", "p-521": "ECDH", "p521": "ECDH",
    "secp256k1": "ECDH", "secp224r1": "ECDH", "secp192r1": "ECDH", "prime192v1": "ECDH",
    "brainpoolp256r1": "ECDH", "brainpoolp384r1": "ECDH", "brainpoolp512r1": "ECDH",
    "brainpoolp256r1tls13": "ECDH", "brainpoolp384r1tls13": "ECDH", "brainpoolp512r1tls13": "ECDH",
    "curvesm2": "ECDH",
    "ffdhe2048": "DH", "ffdhe3072": "DH", "ffdhe4096": "DH", "ffdhe6144": "DH", "ffdhe8192": "DH",
    "mlkem512": "ML-KEM", "mlkem768": "ML-KEM", "mlkem1024": "ML-KEM",
    "x25519mlkem768": "HYBRID-KEM", "secp256r1mlkem768": "HYBRID-KEM", "secp384r1mlkem1024": "HYBRID-KEM",
    "curvesm2mlkem768": "HYBRID-KEM",
}


def group_algo(name):
    """TLS key-exchange group name -> rule; '' for 'auto' (the library's
    default list); None if not recognised."""
    n = name.strip().lower()
    if n == "auto":
        return ""
    return TLS_GROUPS.get(n)


# ------------------------------------------------------------------ OpenSSH

# OpenSSH algorithm names as `ssh -Q kex`, `ssh -Q key`, `ssh -Q sig`,
# `ssh -Q cipher` and `ssh -Q mac` (OpenSSH 10.3p1) print them. Exact names
# only. 'sha1' marks names whose exchange hash or signature uses SHA-1.
SSH_KEX = {
    "diffie-hellman-group1-sha1": ("DH", True), "diffie-hellman-group14-sha1": ("DH", True),
    "diffie-hellman-group14-sha256": ("DH", False), "diffie-hellman-group16-sha512": ("DH", False),
    "diffie-hellman-group18-sha512": ("DH", False), "diffie-hellman-group-exchange-sha1": ("DH", True),
    "diffie-hellman-group-exchange-sha256": ("DH", False),
    "ecdh-sha2-nistp256": ("ECDH", False), "ecdh-sha2-nistp384": ("ECDH", False), "ecdh-sha2-nistp521": ("ECDH", False),
    "curve25519-sha256": ("ECDH", False), "curve25519-sha256@libssh.org": ("ECDH", False),
    "sntrup761x25519-sha512": ("SNTRUP761-HYBRID", False), "sntrup761x25519-sha512@openssh.com": ("SNTRUP761-HYBRID", False),
    "mlkem768x25519-sha256": ("HYBRID-KEM", False),
}
# Protocol markers that can appear in a KexAlgorithms list but are not key exchanges.
SSH_KEX_MARKERS = ("ext-info-c", "ext-info-s", "kex-strict-c-v00@openssh.com", "kex-strict-s-v00@openssh.com")
SSH_SIG = {
    "ssh-ed25519": ("EdDSA", False), "ssh-ed25519-cert-v01@openssh.com": ("EdDSA", False),
    "sk-ssh-ed25519@openssh.com": ("EdDSA", False), "sk-ssh-ed25519-cert-v01@openssh.com": ("EdDSA", False),
    "ecdsa-sha2-nistp256": ("ECDSA", False), "ecdsa-sha2-nistp384": ("ECDSA", False),
    "ecdsa-sha2-nistp521": ("ECDSA", False), "ecdsa-sha2-nistp256-cert-v01@openssh.com": ("ECDSA", False),
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": ("ECDSA", False),
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": ("ECDSA", False),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA", False), "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": ("ECDSA", False),
    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA", False),
    "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": ("ECDSA", False),
    "ssh-rsa": ("RSA", True), "ssh-rsa-cert-v01@openssh.com": ("RSA", True),
    "rsa-sha2-256": ("RSA", False), "rsa-sha2-512": ("RSA", False),
    "rsa-sha2-256-cert-v01@openssh.com": ("RSA", False), "rsa-sha2-512-cert-v01@openssh.com": ("RSA", False),
    # Removed from current OpenSSH, still found in old configs.
    "ssh-dss": ("DSA", True), "ssh-dss-cert-v01@openssh.com": ("DSA", True),
}
SSH_CIPHER = {
    "3des-cbc": "TDEA", "aes128-cbc": "AES", "aes192-cbc": "AES", "aes256-cbc": "AES", "aes128-ctr": "AES",
    "aes192-ctr": "AES", "aes256-ctr": "AES", "aes128-gcm@openssh.com": "AES", "aes256-gcm@openssh.com": "AES",
    "chacha20-poly1305@openssh.com": "CHACHA20",
    # Removed from current OpenSSH, still found in old configs.
    "arcfour": "RC4", "arcfour128": "RC4", "arcfour256": "RC4", "blowfish-cbc": "BLOWFISH",
}
SSH_MAC = {
    "hmac-sha1": "HMAC-SHA-1", "hmac-sha1-96": "HMAC-SHA-1", "hmac-sha1-etm@openssh.com": "HMAC-SHA-1",
    "hmac-sha1-96-etm@openssh.com": "HMAC-SHA-1",
    "hmac-sha2-256": "HMAC-SHA-2", "hmac-sha2-512": "HMAC-SHA-2", "hmac-sha2-256-etm@openssh.com": "HMAC-SHA-2",
    "hmac-sha2-512-etm@openssh.com": "HMAC-SHA-2",
    "hmac-md5": "HMAC-MD5", "hmac-md5-96": "HMAC-MD5", "hmac-md5-etm@openssh.com": "HMAC-MD5",
    "hmac-md5-96-etm@openssh.com": "HMAC-MD5",
    "umac-64@openssh.com": "UMAC", "umac-128@openssh.com": "UMAC", "umac-64-etm@openssh.com": "UMAC",
    "umac-128-etm@openssh.com": "UMAC",
}


def ssh_kex_algo(name):
    """OpenSSH KexAlgorithms name -> rule; '' for protocol markers; None if not recognised."""
    n = name.strip().lower()
    if n in SSH_KEX_MARKERS:
        return ""
    return SSH_KEX.get(n, (None, False))[0]


def ssh_sig_algo(name):
    """OpenSSH host key / public key algorithm name -> rule, or None."""
    return SSH_SIG.get(name.strip().lower(), (None, False))[0]


def ssh_uses_sha1(name):
    n = name.strip().lower()
    return (SSH_KEX.get(n) or SSH_SIG.get(n) or (None, False))[1]


def ssh_cipher_algo(name):
    return SSH_CIPHER.get(name.strip().lower())


def ssh_mac_algo(name):
    return SSH_MAC.get(name.strip().lower())
