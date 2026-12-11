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
    if n.startswith("ml-kem") or n.startswith("mlkem"):
        return "ML-KEM", "key-establishment"
    if n.startswith("ml-dsa") or n.startswith("mldsa"):
        return "ML-DSA", "signature"
    if n.startswith("slh-dsa") or n.startswith("slhdsa"):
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


def group_algo(name):
    """TLS key-exchange group name -> rule."""
    n = name.strip().lower()
    if "mlkem" in n or "ml-kem" in n or "kyber" in n:
        return "HYBRID-KEM" if re.search(r"x25519|x448|secp|p256|p384|p-256|p-384|curve", n) else "ML-KEM"
    if n.startswith("ffdhe"):
        return "DH"
    if n in ("auto",):
        return None
    if re.match(r"^(x25519|x448|prime256v1|secp\d+[rk]1|p-?\d+|brainpool\w*)$", n):
        return "ECDH"
    return None


# ------------------------------------------------------------------ OpenSSH

def ssh_kex_algo(name):
    """OpenSSH KexAlgorithms name -> rule; '' for names that are protocol
    markers, not key exchanges; None if not recognised."""
    n = name.strip().lower().rstrip("*")
    if n.startswith(("ext-info-", "kex-strict-")):
        return ""
    if n.startswith("mlkem"):
        return "HYBRID-KEM" if re.search(r"x25519|nistp", n) else "ML-KEM"
    if n.startswith("sntrup761x25519-sha512"):
        return "SNTRUP761-HYBRID"
    if n.startswith(("curve25519-sha256", "curve448-sha512", "ecdh-sha2-nistp")):
        return "ECDH"
    if n.startswith("diffie-hellman-group"):
        return "DH"
    return None


def ssh_sig_algo(name):
    """OpenSSH host key / public key algorithm name -> rule, or None."""
    n = name.strip().lower().rstrip("*")
    if n.startswith(("ssh-ed25519", "sk-ssh-ed25519", "ssh-ed448")):
        return "EdDSA"
    if n.startswith(("ecdsa-sha2-nistp", "sk-ecdsa-sha2-nistp", "webauthn-sk-ecdsa-sha2-nistp")):
        return "ECDSA"
    if n.startswith(("rsa-sha2-256", "rsa-sha2-512", "ssh-rsa")):
        return "RSA"
    if n.startswith("ssh-dss"):
        return "DSA"
    return None
