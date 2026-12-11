"""Source-code patterns for JavaScript/TypeScript, PHP and Python.

Each pattern names the API it matches. A match records only the matched
text (never the whole line, which may hold a secret). Comments are blanked
before matching, keeping line numbers, so commented-out code is not counted.
An algorithm passed as a variable is reported as 'dynamic': the inventory
cannot say what it is, and the run is INCOMPLETE."""

import re

from . import rules

JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte")
PHP_EXT = (".php", ".phtml", ".inc", ".module", ".install", ".theme", ".profile", ".engine")  # last five: Drupal
PY_EXT = (".py", ".pyw")

Q = r"""(['"`])"""


def lang_of(path):
    p = path.lower()
    if p.endswith(".min.js") or p.endswith(".d.ts"):
        return None
    if p.endswith(JS_EXT):
        return "js"
    if p.endswith(PHP_EXT):
        return "php"
    if p.endswith(PY_EXT):
        return "py"
    return None


def _fstring_literals(text, a, b):
    """-> [(start, end)] of the literal text of an f-string body text[a:b],
    leaving out each {expression} ('{{' is a literal brace)."""
    segs, start, k, depth = [], a, a, 0
    while k < b:
        c = text[k]
        if depth == 0:
            if c == "{":
                if text.startswith("{{", k):
                    k += 2
                    continue
                segs.append((start, k))
                depth = 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                start = k + 1
        k += 1
    if depth == 0:
        segs.append((start, b))
    return segs


def _strip_python(text):
    """Python: blank '#' comments; strings ('', "", triple-quoted, with any
    r/b/f/u prefix) are inert text, except the {...} expressions of an
    f-string, which are code."""
    out, spans = [], []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "#":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
            continue
        if c in ("'", '"'):
            q = text[i:i + 3] if text[i:i + 3] in ("'''", '"""') else c
            j = i + len(q)
            pm = re.search(r"(?<![\w])([rRbBuUfF]{1,2})$", text[max(0, i - 3):i])
            raw = bool(pm and "r" in pm.group(1).lower())
            while j < n:
                if text[j] == "\\" and not raw:
                    j += 2
                    continue
                if text.startswith(q, j):
                    break
                if len(q) == 1 and text[j] == "\n":
                    break
                j += 1
            if j >= n and len(q) == 3:
                return text, False, []
            end = min(j + len(q) - 1, n - 1) if j < n and text.startswith(q, j) else j
            if pm and "f" in pm.group(1).lower():
                # f-string: only the text between {...} is inert; an expression
                # in braces is code, and a call in it is seen.
                for a, b in _fstring_literals(text, i + len(q), end - len(q) + 1):
                    spans.append((a - 1, b))
            else:
                spans.append((i + len(q) - 1, end - len(q) + 1))
            out.append(text[i:end + 1])
            i = end + 1
            continue
        out.append(c)
        i += 1
    spans.sort()
    return "".join(out), True, spans


# ------------------------------------------------------------- comments

_REGEX_PREV = set("(,=:[!&|?{};+-*%<>~^")
_REGEX_KEYWORDS = ("return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield", "await")


def _regex_allowed(out, ctrl_close):
    """Can a '/' here start a JavaScript regex literal (rather than divide)?
    ctrl_close is the output index of the last ')' that closed an if/while/
    for/with condition: a '/' right after it starts a regex."""
    j = len(out) - 1
    while j >= 0 and out[j] in " \t\r\n":
        j -= 1
    if j < 0:
        return True
    if out[j] in _REGEX_PREV or j == ctrl_close:
        return True
    k = j
    while k >= 0 and (out[k].isalnum() or out[k] in "_$"):
        k -= 1
    return "".join(out[k + 1:j + 1]) in _REGEX_KEYWORDS


def strip_comments(text, lang):
    if lang == "py":
        return _strip_python(text)
    return _strip_comments_c(text, lang)


def _strip_comments_c(text, lang):
    """Lex just enough to blank comments, keeping newlines and string contents.
    -> (clean_text, ok, string_spans), where string_spans are (opening quote
    index, closing quote index) pairs of inert text: quoted strings and the
    literal parts of template strings, but not ${...} expressions.

    JavaScript: '...' and "..." end at a newline (an apostrophe in JSX text
    must not swallow the file); `...` may span lines and nest ${...} code;
    regex literals are skipped so a quote inside one does not open a string.
    PHP: only code inside <?php ... ?> / <?= ... ?> is processed; HTML around
    it is kept as is. ok is False when a comment or string is still open at
    the end of the file: the caller then scans the raw text instead, so
    nothing is hidden."""
    out = []
    i, n = 0, len(text)
    in_str = None          # "'", '"' or "`" while inside literal text
    str_start = 0
    spans = []
    tmpl = []              # brace depth of each open ${ ... } expression
    parens = []            # for each open '(': was it an if/while/for/with condition?
    ctrl_close = -1
    in_code = lang != "php"
    while i < n:
        c = text[i]
        if not in_code:
            if text[i:i + 5].lower() == "<?php" or text.startswith("<?=", i):
                in_code = True
                k = 5 if text[i:i + 5].lower() == "<?php" else 3
                out.append(text[i:i + k])
                i += k
                continue
            out.append(c)
            i += 1
            continue
        if in_str:
            if c == "\\" and i + 1 < n:
                out.append(text[i:i + 2])
                i += 2
                continue
            if in_str == "`" and text.startswith("${", i):
                spans.append((str_start, i))
                tmpl.append(0)
                in_str = None
                out.append("${")
                i += 2
                continue
            if (c == "\n" and lang == "js" and in_str in ("'", '"')) or c == in_str:
                in_str = None
                spans.append((str_start, i))
            out.append(c)
            i += 1
            continue
        if lang == "js" and tmpl:
            if c == "{":
                tmpl[-1] += 1
            elif c == "}":
                if tmpl[-1] == 0:
                    tmpl.pop()
                    in_str = "`"   # back to template text
                    str_start = i
                    out.append(c)
                    i += 1
                    continue
                tmpl[-1] -= 1
        if c in ("'", '"') or (c == "`" and lang == "js"):
            in_str = c
            str_start = i
            out.append(c)
            i += 1
            continue
        if lang == "php" and text.startswith("?>", i):
            in_code = False
            out.append("?>")
            i += 2
            continue
        two = text[i:i + 2]
        if two == "/*":
            j = text.find("*/", i + 2)
            if j < 0:
                return text, False, []
            j += 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
            continue
        if two == "//" or (lang == "php" and c == "#" and two != "#["):
            j = text.find("\n", i)
            j = n if j < 0 else j
            if lang == "php":
                k = text.find("?>", i, j)
                j = k if k >= 0 else j
            out.append(" " * (j - i))
            i = j
            continue
        if lang == "js" and c == "(":
            m_kw = re.search(r"\b(if|while|for|with)\s*$", "".join(out[-12:]))
            parens.append(bool(m_kw))
        elif lang == "js" and c == ")":
            if parens and parens.pop():
                ctrl_close = len(out)
        if lang == "js" and c == "/" and _regex_allowed(out, ctrl_close):
            j, cls = i + 1, False
            while j < n and text[j] != "\n":
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "[":
                    cls = True
                elif text[j] == "]":
                    cls = False
                elif text[j] == "/" and not cls:
                    break
                j += 1
            if j < n and text[j] == "/":
                spans.append((i, j))   # regex contents are inert, like a string
                out.append(text[i:j + 1])
                i = j + 1
                continue
        out.append(c)
        i += 1
    if (in_str and (in_str == "`" or lang == "php")) or tmpl:
        return text, False, []
    spans.sort()
    return "".join(out), True, spans


def _blank_strings(clean, spans):
    """clean with the contents of inert strings replaced by spaces: context
    words must come from code, not from an unrelated string."""
    chars = list(clean)
    for s0, e in spans:
        for k in range(s0 + 1, min(e, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


# -------------------------------------------------------------- patterns
# kind:
#   fixed      -> algo/usage given
#   hash       -> group names a hash
#   mac        -> group names the HMAC hash
#   cipher     -> group names a cipher
#   keytype    -> group names a key type
#   jwt        -> group names a JOSE alg
#   webcrypto  -> group names a WebCrypto algorithm
#   tlsmin     -> group names a minimum TLS version
#   tlsmax     -> group names a maximum TLS version
#   tlsmethod  -> group names a TLS method constant
#   dynamic    -> algorithm is a variable

P = []


def _p(pid, langs, regex, kind, group=None, algo=None, usage=None, flags=0):
    P.append({"id": pid, "langs": langs, "re": re.compile(regex, flags), "kind": kind,
              "group": group, "algo": algo, "usage": usage})


JS, PHP, BOTH, PY = ("js",), ("php",), ("js", "php"), ("py",)

# Node.js crypto
_p("node-hash", JS, r"\b(?:createHash|crypto\.hash)\s*\(\s*" + Q + r"([\w./-]+)\1" + r"(?=\s*[,)])", "hash", 2)
# An argument that is not one plain string literal (a variable, a template
# with ${...}, a concatenation) is dynamic: the inventory cannot classify it.
_NOT_LITERAL = r"(?!(['\"`])[\w./-]+\1\s*[,)])"
_p("node-hash-dynamic", JS, r"\b(?:createHash|crypto\.hash)\s*\(\s*" + _NOT_LITERAL, "dynamic", usage="hash")
_p("node-kdf-hash", JS, r"\bpbkdf2(?:Sync)?\s*\((?:[^;()]|\([^()]*\))*?(['\"`])(sha[\w-]*|md5|ripemd160)\1", "hash", 2)
_p("node-hkdf-hash", JS, r"\bhkdf(?:Sync)?\s*\(\s*" + Q + r"([\w-]+)\1", "hash", 2)
_p("webcrypto-digest", JS, r"\bsubtle\s*\.\s*digest\s*\(\s*(?:\{\s*name\s*:\s*)?" + Q + r"([\w-]+)\1", "hash", 2)
_p("node-hmac", JS, r"\bcreateHmac\s*\(\s*" + Q + r"([\w./-]+)\1" + r"(?=\s*[,)])", "mac", 2)
_p("node-hmac-dynamic", JS, r"\bcreateHmac\s*\(\s*" + _NOT_LITERAL, "dynamic", usage="mac")
_p("node-cipher", JS, r"\bcreate(?:Cipheriv|Decipheriv|Cipher|Decipher)\s*\(\s*" + Q + r"([\w.-]+)\1" + r"(?=\s*[,)])", "cipher", 2)
_p("node-cipher-dynamic", JS, r"\bcreate(?:Cipheriv|Decipheriv)\s*\(\s*" + _NOT_LITERAL, "dynamic", usage="encryption")
_p("node-keygen", JS, r"\bgenerateKeyPair(?:Sync)?\s*\(\s*" + Q + r"([\w.-]+)\1" + r"(?=\s*[,)])", "keytype", 2)
_p("node-keygen-dynamic", JS, r"\bgenerateKeyPair(?:Sync)?\s*\(\s*" + _NOT_LITERAL, "dynamic", usage="undetermined")
_p("node-ecdh", JS, r"\bcreateECDH\s*\(\s*(?:" + Q + r"([\w-]+)\1)?", "fixed", group=2, algo="ECDH", usage="key-establishment")
_p("node-dh", JS, r"\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(", "fixed", algo="DH", usage="key-establishment")
_p("node-sign", JS, r"\b(?:createSign|createVerify)\s*\(\s*" + Q + r"(RSA-[\w-]+)\1", "fixed", group=2, algo="RSA",
   usage="signature")
_p("node-sign-keytype", JS, r"\b(?:createSign|createVerify)\s*\(\s*" + Q + r"(?!RSA-)([\w-]+)\1", "fixed",
   algo="UNKNOWN-PUBLIC-KEY", usage="signature")
_p("node-sign-oneshot", JS, r"\bcrypto\.(?:sign|verify)\s*\(", "fixed", algo="UNKNOWN-PUBLIC-KEY", usage="signature")
_p("node-rsa-encrypt", JS, r"\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\s*\(", "fixed",
   algo="RSA", usage="key-establishment")
_p("node-encapsulate", JS, r"\bcrypto\.(?:encapsulate|decapsulate)\s*\(", "fixed", algo="UNKNOWN-PUBLIC-KEY",
   usage="key-establishment")
_p("node-tls-min", JS, r"\bminVersion\s*:\s*" + Q + r"((?:TLSv1(?:\.[0-3])?)|SSLv3)\1", "tlsmin", 2)
_p("node-tls-max", JS, r"\bmaxVersion\s*:\s*" + Q + r"((?:TLSv1(?:\.[0-2])?)|SSLv3)\1", "tlsmax", 2)
_p("node-tls-method", JS, r"\bsecureProtocol\s*:\s*" + Q + r"(\w+_method)\1", "tlsmethod", 2)
_p("node-tls-groups", JS, r"\becdhCurve\s*:\s*" + Q + r"([\w:.-]+)\1", "groups", 2)

# WebCrypto (browser and Node)
_p("webcrypto", JS, r"\bname\s*:\s*" + Q + r"(RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|Ed448|X25519|X448|"
   r"ML-KEM-\d+|ML-DSA-\d+)\1", "webcrypto", 2, flags=re.I)

# JS libraries
_p("forge-rsa", JS, r"\bforge\.pki\.rsa\b", "fixed", algo="RSA", usage="undetermined")
_p("forge-ed25519", JS, r"\bforge\.pki\.ed25519\b", "fixed", algo="EdDSA", usage="signature")
_p("forge-md", JS, r"\bforge\.md\.(md5|sha1|sha256|sha384|sha512)\b", "hash", 1)
_p("forge-cipher", JS, r"\bforge\.cipher\.create(?:Cipher|Decipher)\s*\(\s*" + Q + r"([\w-]+)\1" + r"(?=\s*[,)])", "cipher", 2)
_p("node-rsa-lib", JS, r"\bnew\s+NodeRSA\b", "fixed", algo="RSA", usage="undetermined")
_p("elliptic", JS, r"\bnew\s+(?:elliptic\.)?(?:ec|EC|eddsa|EdDSA)\s*\(\s*" + Q + r"(\w+)\1", "curve", 2)
_p("tweetnacl-box", JS, r"\bnacl\.(box)\b", "fixed", group=1, algo="ECDH", usage="key-establishment")
_p("tweetnacl-sign", JS, r"\bnacl\.sign\b", "fixed", algo="EdDSA", usage="signature")
_p("noble-sign", JS, r"\b(?:secp256k1|p256|p384|p521|ed25519|ed448)\.(?:sign|verify)\s*\(", "curvelib", 0)
_p("noble-ecdh", JS, r"\b(?:secp256k1|p256|p384|p521|x25519|x448)\.getSharedSecret\s*\(", "fixed",
   algo="ECDH", usage="key-establishment")
_p("noble-pq-kem", JS, r"\bml_kem(?:512|768|1024)\b", "fixed", algo="ML-KEM", usage="key-establishment")
_p("noble-pq-dsa", JS, r"\bml_dsa(?:44|65|87)\b", "fixed", algo="ML-DSA", usage="signature")
_p("noble-pq-slh", JS, r"\bslh_dsa_\w+", "fixed", algo="SLH-DSA", usage="signature")
_p("cryptojs", JS, r"\bCryptoJS\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160|HmacMD5|HmacSHA1|HmacSHA224|HmacSHA256|HmacSHA384|HmacSHA512|AES|TripleDES|DES|RC4|RC4Drop|Rabbit)\b",
   "cryptojs", 1)

_p("cryptojs-ecb", JS, r"\bCryptoJS\.mode\.ECB\b", "fixed", algo="ECB", usage="encryption")

# JOSE / JWT algorithm names (both languages)
_p("jwt-alg", BOTH + PY, Q + r"((?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA|HS(?:256|384|512))\1", "jwt", 2)

# PHP
# PHP function names are case-insensitive (MD5() is md5()).
_p("php-hash-fn", PHP, r"(?<![\w$>:])(md5|sha1|md5_file|sha1_file)\s*\(", "phpfn", 1, flags=re.I)
_p("php-hash", PHP, r"(?<![\w$>:])hash(?:_file|_init|_pbkdf2)?\s*\(\s*(['\"])([\w/,-]+)\1" + r"(?=\s*[,)])", "hash", 2, flags=re.I)
_p("php-hmac", PHP, r"(?<![\w$>:])hash_hmac(?:_file)?\s*\(\s*(['\"])([\w/,-]+)\1" + r"(?=\s*[,)])", "mac", 2, flags=re.I)
_p("php-hash-dynamic", PHP, r"(?<![\w$>:])hash(?:_file|_init|_pbkdf2)?\s*\(\s*(?!(['\"])[\w/,-]+\1\s*[,)])", "dynamic",
   usage="hash", flags=re.I)
_p("php-hmac-dynamic", PHP, r"(?<![\w$>:])hash_hmac(?:_file)?\s*\(\s*(?!(['\"])[\w/,-]+\1\s*[,)])", "dynamic",
   usage="mac", flags=re.I)
_p("php-digest", PHP, r"\bopenssl_digest\s*\(" + r"(?:[^,()]|\((?:[^()]|\([^()]*\))*\))*,\s*(['\"])([\w/-]+)\1", "hash", 2, flags=re.I)
_p("php-keytype", PHP, r"\bOPENSSL_KEYTYPE_(RSA|DSA|DH|EC|X25519|ED25519|X448|ED448)\b", "keytype", 1)
_p("php-sign", PHP, r"\bopenssl_(?:sign|verify)\s*\(", "fixed", algo="UNKNOWN-PUBLIC-KEY", usage="signature")
_p("php-openssl-algo", PHP, r"\bOPENSSL_ALGO_(SHA1|MD5|MD4|SHA224|SHA256|SHA384|SHA512|RMD160|DSS1)\b", "hash", 1)
_p("php-rsa-encrypt", PHP, r"\bopenssl_(?:public_encrypt|private_decrypt|private_encrypt|public_decrypt|seal|open)\s*\(",
   "fixed", algo="RSA", usage="key-establishment")
_p("php-derive", PHP, r"\bopenssl_(?:pkey_derive|dh_compute_key)\s*\(", "fixed", algo="UNKNOWN-PUBLIC-KEY",
   usage="key-establishment")
_ARG1 = r"(?:[^,()]|\((?:[^()]|\([^()]*\))*\))*"   # first argument, allowing nested calls
_p("php-cipher", PHP, r"\bopenssl_(?:encrypt|decrypt)\s*\(" + _ARG1 + r",\s*(['\"])([\w.-]+)\1" + r"(?=\s*[,)])", "cipher", 2, flags=re.I)
_p("php-cipher-dynamic", PHP, r"\bopenssl_(?:encrypt|decrypt)\s*\(" + _ARG1 + r",\s*(?!(['\"])[\w.-]+\1\s*[,)])", "dynamic",
   flags=re.I,
   usage="encryption")
_p("php-mcrypt", PHP, r"\bMCRYPT_(RIJNDAEL_\d+|DES|TRIPLEDES|3DES|BLOWFISH|RC4|ARCFOUR)\b", "mcrypt", 1)
_p("sodium-kx", PHP, r"\bsodium_crypto_(box|kx|scalarmult)\w*\s*\(", "fixed", group=1, algo="ECDH", usage="key-establishment",
   flags=re.I)
_p("sodium-sign", PHP, r"\bsodium_crypto_sign\w*\s*\(", "fixed", algo="EdDSA", usage="signature")
# Sodium: only the encrypt/decrypt operations; _keygen and _is_available are
# not uses of the cipher.
_p("sodium-secretbox", PHP, r"\bsodium_crypto_secretbox(_open)?\s*\(", "sodium", 1, algo="XSALSA20")
_p("sodium-aead-aes", PHP, r"\bsodium_crypto_aead_aes256gcm_(encrypt|decrypt)\s*\(", "sodium", 1, algo="AES")
_p("sodium-aead-chacha", PHP, r"\bsodium_crypto_aead_x?chacha20poly1305(?:_ietf)?_(encrypt|decrypt)\s*\(", "sodium", 1,
   algo="CHACHA20")
_p("sodium-generichash", PHP, r"\bsodium_crypto_generichash\w*\s*\(", "fixed", algo="BLAKE2", usage="hash")
_p("phpseclib", PHP, r"(?<![\w\\])(?:\\?phpseclib3?\\Crypt\\)?(RSA|EC|DSA)::(?:createKey|load|loadPrivateKey|loadPublicKey|loadParameters)\b",
   "keytype", 1)
_p("phpseclib-legacy", PHP, r"\bnew\s+\\?Crypt_(RSA|DSA)\b", "keytype", 1)
_p("php-stream-tls", PHP, r"\bSTREAM_CRYPTO_METHOD_(TLSv1_[0-3]|SSLv23|SSLv[23]|TLS|ANY)_(?:CLIENT|SERVER)\b", "tlsmethod", 1)
_p("php-curl-tls", PHP, r"\bCURL_SSLVERSION_(MAX_)?(TLSv1_[0-3]|TLSv1|SSLv[23])\b", "curltls", 2)

# Python: hashlib, hmac, ssl, pyca/cryptography, PyCryptodome
_PYQ = r"""(['"])"""
_PY_NOT_LITERAL = r"(?!(?:[rRbBuU]{0,2})(['\"])[\w./-]+\1\s*[,)])"
_p("py-hashlib", PY, r"\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha512_224|sha512_256|sha3_224|sha3_256|sha3_384|"
   r"sha3_512|shake_128|shake_256|blake2b|blake2s)\s*\(", "pyhash", 1)
_p("py-hashlib-new", PY, r"\bhashlib\.new\s*\(\s*" + _PYQ + r"([\w./-]+)\1(?=\s*[,)])", "pyhash", 2)
_p("py-hashlib-dynamic", PY, r"\bhashlib\.new\s*\(\s*" + _PY_NOT_LITERAL, "dynamic", usage="hash")
_p("py-hmac", PY, r"\bhmac\.(?:new|digest)\s*\((?:[^;()]|\([^()]*\))*?(?:hashlib\.(\w+)|" + _PYQ + r"([\w-]+)\2)\s*\)",
   "pymac", 1)
# Any other hmac call: its digest is a variable or an expression.
_p("py-hmac-dynamic", PY, r"\bhmac\.(?:new|digest)\s*\(", "dynamic", usage="mac")
_p("py-hashes", PY, r"\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA512_224|SHA512_256|SHA3_224|SHA3_256|SHA3_384|"
   r"SHA3_512|SHAKE128|SHAKE256|BLAKE2b|BLAKE2s|SM3)\s*\(", "pyhash", 1)
_p("py-cipher", PY, r"\balgorithms\.(AES|AES128|AES256|TripleDES|ChaCha20|Blowfish|ARC4|CAST5|IDEA|SEED|SM4|Camellia)\s*\(",
   "pycipher", 1)
_p("py-aead", PY, r"\b(AESGCM|AESCCM|AESOCB3|AESSIV|AESGCMSIV|ChaCha20Poly1305)\s*\(", "pycipher", 1)
_p("py-ecb", PY, r"\bmodes\.ECB\s*\(", "fixed", algo="ECB", usage="encryption")
_p("pycryptodome-cipher", PY, r"\b(AES|DES3|DES|ARC4|ARC2|Blowfish|CAST|ChaCha20|ChaCha20_Poly1305|Salsa20)\.new\s*\(", "pycipher", 1)
_p("pycryptodome-ecb", PY, r"\bAES\.MODE_ECB\b", "fixed", algo="ECB", usage="encryption")
_p("pycryptodome-hash", PY, r"\b(MD5|MD4|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_224|SHA3_256|SHA3_384|SHA3_512|RIPEMD160|BLAKE2b|"
   r"BLAKE2s)\.new\s*\(", "pyhash", 1)
_p("py-rsa", PY, r"\brsa\.generate_private_key\s*\(", "fixed", algo="RSA", usage="undetermined")
_p("py-ec", PY, r"\bec\.generate_private_key\s*\(\s*(?:curve\s*=\s*)?(?:ec\.)?(\w+)", "pycurve", 1)
_p("py-ecdh", PY, r"\bec\.ECDH\s*\(", "fixed", algo="ECDH", usage="key-establishment")
_p("py-ecdsa", PY, r"\bec\.ECDSA\s*\(", "fixed", algo="ECDSA", usage="signature")
_p("py-dsa", PY, r"\bdsa\.generate_private_key\s*\(", "fixed", algo="DSA", usage="signature")
_p("py-dh", PY, r"\bdh\.generate_parameters\s*\(", "fixed", algo="DH", usage="key-establishment")
_p("py-ed", PY, r"\bEd(?:25519|448)PrivateKey\.generate\s*\(", "fixed", algo="EdDSA", usage="signature")
_p("py-x", PY, r"\bX(?:25519|448)PrivateKey\.generate\s*\(", "fixed", algo="ECDH", usage="key-establishment")
_p("py-oaep", PY, r"\bpadding\.OAEP\s*\(", "fixed", algo="RSA", usage="key-establishment")
_p("py-pss", PY, r"\bpadding\.PSS\s*\(", "fixed", algo="RSA", usage="signature")
_p("pycryptodome-rsa", PY, r"\bRSA\.generate\s*\(", "fixed", algo="RSA", usage="undetermined")
_p("pycryptodome-oaep", PY, r"\bPKCS1_OAEP\.new\s*\(", "fixed", algo="RSA", usage="key-establishment")
_p("pycryptodome-rsasig", PY, r"\b(?:pss|pkcs1_15)\.new\s*\(", "fixed", algo="RSA", usage="signature")
_p("pycryptodome-ecc", PY, r"\bECC\.generate\s*\(\s*curve\s*=\s*" + _PYQ + r"([\w-]+)\1", "pycurve", 2)
_p("pycryptodome-dsa", PY, r"\bDSA\.generate\s*\(", "fixed", algo="DSA", usage="signature")
_p("py-tls-protocol", PY, r"\bssl\.PROTOCOL_(TLSv1_[12]|TLSv1|SSLv23|SSLv3|SSLv2|TLS)\b(?!_)", "tlsmethod", 1)
_p("py-tls-min", PY, r"\.minimum_version\s*=\s*ssl\.TLSVersion\.(TLSv1_[123]|TLSv1|SSLv3|MINIMUM_SUPPORTED)\b", "pytlsmin", 1)
_p("py-tls-max", PY, r"\.maximum_version\s*=\s*ssl\.TLSVersion\.(TLSv1_[12]|TLSv1|SSLv3)\b", "tlsmax", 1)
_p("py-tls-groups", PY, r"\.(?:set_ecdh_curve|set_groups)\s*\(\s*" + _PYQ + r"([\w:.-]+)\1", "groups", 2)


# Names that are only cryptography in context: a JOSE alg string needs an
# alg/sign/verify/JWT/key word earlier on the line; a WebCrypto name needs a
# WebCrypto parameter or call nearby.
# A JOSE alg string counts only as the value of an alg/algorithm(s) property
# (or array of them), or as an argument of a sign/verify/encode/decode/Key
# call. A WebCrypto name counts only in an object that also has WebCrypto
# parameters, or that is passed to a WebCrypto call.
_JWT_PROP = re.compile(r"(?i)(?:\balg|\balgorithms?|['\"]alg['\"]|['\"]algorithms?['\"])\s*(?:=>|[:=])\s*\[?"
                       r"(?:\s*['\"`][\w-]*['\"`]\s*,)*\s*$")
_JWT_CALL = re.compile(r"(?i)\b(?:sign|verify|encode|decode|Key|signJwt|verifyJwt|SignJWT|jwtVerify)\s*\([^;{}]*$|"
                       r"\bsetProtectedHeader\s*\(\s*\{[^;}]*$")
_WEBCRYPTO_PARAMS = re.compile(r"\b(namedCurve|modulusLength|publicExponent|hash)\s*:")
_WEBCRYPTO_CALL = re.compile(r"\b(generateKey|importKey|exportKey|deriveKey|deriveBits|wrapKey|unwrapKey|sign|verify|"
                             r"encrypt|decrypt)\s*\([^;]*$")


def _context_ok(pid, clean, blank, m):
    if pid == "jwt-alg":
        return bool(_JWT_PROP.search(clean[max(0, m.start() - 120):m.start()]) or
                    _JWT_CALL.search(blank[max(0, m.start() - 200):m.start()]))
    if pid == "webcrypto":
        lo = clean.rfind("{", 0, m.start())
        hi = clean.find("}", m.end())
        if lo < 0 or hi < 0:
            return False
        return bool(_WEBCRYPTO_PARAMS.search(blank[lo:hi]) or _WEBCRYPTO_CALL.search(blank[max(0, lo - 200):lo]))
    return True


def _in_string(spans, pos):
    import bisect
    i = bisect.bisect_right(spans, (pos, float("inf"))) - 1
    return i >= 0 and spans[i][0] < pos <= spans[i][1]


_ALL_TLS = ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")


def tls_enabled(kind, m, group):
    """The TLS versions a setting allows, as a space-separated token."""
    rank = rules.tls_version(m.group(group).replace("_method", ""))
    ranks = {v: rules.tls_version(v) for v in _ALL_TLS}
    if kind == "tlsmethod":
        keep = [v for v, k in ranks.items() if rank is None or k == rank]
    elif kind == "tlsmax" or (kind == "curltls" and m.group(1)):
        keep = [v for v, k in ranks.items() if rank is not None and k <= rank]
    else:
        keep = [v for v, k in ranks.items() if rank is not None and k >= rank]
    return " ".join(keep)


def _call_window(clean, start, limit=200):
    """The text after a match up to where the call that holds it closes, so a
    neighbouring statement's mode (GCM) is not read as this call's mode."""
    depth = 0
    end = min(len(clean), start + limit)
    for i in range(start, end):
        c = clean[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return clean[start:i]
        elif c in "\n;" and depth <= 0:
            return clean[start:i]  # the statement ended outside any call
    return clean[start:end]


def g_rank_ok(v, name):
    """For a Python minimum_version: is version v still allowed?"""
    if name == "MINIMUM_SUPPORTED":
        return True
    lo = rules.tls_version(name.replace("_", "."))
    return lo is not None and rules.tls_version(v) >= lo


def _rule(kind, m, p):
    """-> (algo, usage) for a match, or (None, None) to drop it."""
    g = m.group(p["group"]) if p["group"] else None
    if kind == "fixed":
        return p["algo"], p["usage"]
    if kind == "sodium":
        return p["algo"], ("decryption" if g in ("_open", "decrypt") else "encryption")
    if kind == "hash":
        a = rules.hash_algo(g)
        return (a, "hash") if a else ("unrecognized:" + g, "hash")
    if kind == "mac":
        a = rules.mac_algo(g)
        return (a, "mac") if a else ("unrecognized:" + g, "mac")
    if kind == "cipher":
        a = rules.cipher_algo(g)
        callee = m.group(0).split("(", 1)[0]
        use = "decryption" if re.search(r"(?i)decipher|decrypt", callee) else "encryption"
        return (a, use) if a else ("unrecognized:" + g, use)
    if kind == "keytype":
        return rules.keytype(g)
    if kind == "jwt":
        return rules.jwt_alg(g)
    if kind == "webcrypto":
        return rules.webcrypto(g)
    if kind == "tlsmin":
        return rules.tls_rule(rules.tls_version(g)), "protocol"
    if kind == "tlsmax":
        return "TLS<1.3", "protocol"
    if kind == "tlsmethod":
        v = g.replace("_method", "").replace("_", ".")
        rank = rules.tls_version(v)
        if rank is None:  # TLS_method / SSLv23_method: any version
            return "TLS<1.3", "protocol"
        return rules.tls_rule(rank), "protocol"
    if kind == "curltls":
        is_max, v = m.group(1), m.group(2)
        rank = rules.tls_version(v)
        if is_max:
            return ("TLS<1.3", "protocol") if rank is not None and rank < 5 else (None, None)
        return rules.tls_rule(rank), "protocol"
    if kind == "groups":
        from .configs import _groups
        a, unknown = _groups(g, r":")
        if unknown:  # never classify a list by its known part while a name in it is unknown
            return "unrecognized:" + unknown[0], "key-establishment"
        return (a, "key-establishment") if a else (None, None)
    if kind == "curve":
        n = g.lower()
        if n in ("ed25519", "ed448"):
            return "EdDSA", "signature"
        if n in ("curve25519", "x25519"):
            return "ECDH", "key-establishment"
        return "EC", "undetermined"
    if kind == "curvelib":
        name = m.group(0).split(".")[0]
        return ("EdDSA" if name.startswith("ed") else "ECDSA"), "signature"
    if kind == "cryptojs":
        n = g.upper()
        if n.startswith("HMAC"):
            return rules.mac_algo(n[4:]) or "unrecognized:" + g, "mac"
        if n in ("AES",):
            return "AES", "encryption"
        if n in ("TRIPLEDES",):
            return "TDEA", "encryption"
        if n in ("DES", "RC4", "RC4DROP", "RABBIT"):
            return {"DES": "DES", "RABBIT": "unrecognized:Rabbit"}.get(n, "RC4"), "encryption"
        return rules.hash_algo(n) or "unrecognized:" + g, "hash"
    if kind == "phpfn":
        return ("MD5" if g.lower().startswith("md5") else "SHA-1"), "hash"
    if kind == "mcrypt":
        n = g.upper()
        a = {"DES": "DES", "TRIPLEDES": "TDEA", "3DES": "TDEA", "BLOWFISH": "BLOWFISH", "RC4": "RC4", "ARCFOUR": "RC4"}.get(n)
        if n.startswith("RIJNDAEL_128"):
            a = "AES"
        elif n.startswith("RIJNDAEL"):
            a = "unrecognized:" + g
        return a, "encryption"
    if kind == "pyhash":
        n = g.lower().replace("_", "-")
        n = {"shake-128": "shake128", "shake-256": "shake256", "sha512-224": "sha512-224", "sm3": "sm3"}.get(n, n)
        a = rules.hash_algo(n)
        return (a, "hash") if a else ("unrecognized:" + g, "hash")
    if kind == "pymac":
        name = m.group(1) or m.group(3)
        a = rules.mac_algo(name.replace("_", "-"))
        return (a, "mac") if a else ("unrecognized:" + name, "mac")
    if kind == "pycipher":
        n = g.lower()
        a = {"aes": "AES", "aes128": "AES", "aes256": "AES", "aesgcm": "AES", "aesccm": "AES", "aesocb3": "AES",
             "aessiv": "AES", "aesgcmsiv": "AES", "tripledes": "TDEA", "des3": "TDEA", "des": "DES", "arc4": "RC4",
             "blowfish": "BLOWFISH", "chacha20": "CHACHA20", "chacha20poly1305": "CHACHA20",
             "chacha20_poly1305": "CHACHA20"}.get(n)
        return (a or "unrecognized:" + g), "encryption"
    if kind == "pycurve":
        n = g.lower().replace("_", "")
        if n in ("x25519", "curve25519"):
            return "ECDH", "key-establishment"
        if n in ("ed25519", "ed448"):
            return "EdDSA", "signature"
        if re.match(r"^(secp\d+[rk]1|p-?\d+|prime256v1|nistp\d+|brainpoolp\d+r1)$", n.replace("-", "")) or \
                re.match(r"^(secp\d+[rk]1|p-?\d+)$", n):
            return "EC", "undetermined"
        return "unrecognized:" + g, "undetermined"
    if kind == "pytlsmin":
        if g == "MINIMUM_SUPPORTED":
            return "TLS<1.3", "protocol"
        return rules.tls_rule(rules.tls_version(g.replace("_", "."))), "protocol"
    if kind == "dynamic":
        return "dynamic", p["usage"]
    return None, None


# Patterns whose match spans the call's leading arguments (to reach the
# algorithm literal). Their arguments may hold a secret (a literal password)
# or another call that is a finding of its own.
_NESTED = ("node-kdf-hash", "php-digest", "php-cipher", "php-cipher-dynamic", "py-hmac")


def _evidence(p, m):
    ev = re.sub(r"\s+", " ", m.group(0)).strip()
    if p["id"] == "py-hmac":
        # Never the key argument: only the call and the digest.
        digest = ("hashlib." + m.group(1)) if m.group(1) else "%s%s%s" % (m.group(2), m.group(3), m.group(2))
        return "%s(..., %s)" % (ev.split("(", 1)[0], digest)
    if p["id"] in _NESTED and p["group"]:
        head, _, rest = ev.partition("(")
        cut = m.start(p["group"]) - m.start()
        lit = m.group(0)[cut - 1:] if cut > 0 else ""
        prefix = m.group(0)[len(m.group(0).split("(", 1)[0]) + 1:cut - 1]
        if re.search(r"['\"`]", prefix):
            ev = re.sub(r"\s+", " ", "%s(..., %s" % (head, lit)).strip()
    return ev


def scan_text(text, lang):
    """-> ([(pattern_id, line, algo, usage, evidence, token)], warning or None)"""
    clean, ok, spans = strip_comments(text, lang)
    blank = _blank_strings(clean, spans)
    warning = None if ok else "comments could not be separated from code (unterminated comment or string); comments were scanned too"
    starts = [0]
    for i, c in enumerate(clean):
        if c == "\n":
            starts.append(i + 1)
    import bisect
    cands = []
    for order, p in enumerate(P):
        if lang not in p["langs"]:
            continue
        for m in p["re"].finditer(clean):
            if p["id"] in ("php-hash-fn", "php-hash", "php-hmac", "php-hash-dynamic", "php-hmac-dynamic"):
                before = clean[max(0, m.start() - 30):m.start()]
                if re.search(r"(?i)function\s+&?\s*$", before) or re.search(r"(->|::|\$)\s*$", before):
                    continue  # a definition, a method or a variable, not the built-in
            if _in_string(spans, m.start()):
                continue  # text inside a string literal, e.g. an example in a message
            if not _context_ok(p["id"], clean, blank, m):
                continue
            a, u = _rule(p["kind"], m, p)
            if not a:
                continue
            ev = _evidence(p, m)
            tok = m.group(p["group"]) if p["group"] else None
            if p["kind"] in ("tlsmin", "tlsmax", "tlsmethod", "curltls"):
                tok = tls_enabled(p["kind"], m, p["group"])
            if p["id"] in ("tweetnacl-box", "sodium-kx"):
                tok = "x25519"   # NaCl/libsodium box, kx and scalarmult are Curve25519
            if p["id"] == "node-keygen" and tok and tok.lower() == "ec":
                cm = re.search(r"\bnamedCurve\s*:\s*['\"`]([\w-]+)['\"`]", clean[m.end():m.end() + 300])
                if cm:
                    tok = "ec:" + cm.group(1)
            if p["kind"] == "pyhash" and tok:
                tok = tok.replace("_", "-")
            if p["kind"] == "pymac":
                tok = (m.group(1) or m.group(3)).replace("_", "-")
            if p["kind"] == "pytlsmin":
                tok = " ".join(v for v in _ALL_TLS if g_rank_ok(v, m.group(1)))
            if p["kind"] == "pycipher":
                # The key decides the AES size in these APIs; the mode is in
                # the call or next to it.
                near = _call_window(clean, m.start())
                if tok == "AESGCM" or (tok in ("AES", "AES128", "AES256") and re.search(r"modes\.GCM\b|MODE_GCM\b", near)):
                    tok = {"AES128": "aes-128-gcm", "AES256": "aes-256-gcm"}.get(tok, "aes-gcm")
            if p["id"] == "sodium-aead-aes":
                tok = "aes-256-gcm"   # the only cipher this Sodium API offers
            elif p["kind"] == "sodium":
                tok = None
            if p["id"] == "webcrypto":
                lo = clean.rfind("{", 0, m.start())
                hi = clean.find("}", m.end())
                obj = clean[lo if lo >= 0 else m.start():hi if hi >= 0 else m.end()]
                cm = re.search(r"\bnamedCurve\s*:\s*['\"`]([\w-]+)['\"`]", obj)
                if cm:
                    tok = "%s:%s" % (tok, cm.group(1))
            end = m.start() + m.group(0).index("(") + 1 if p["id"] in _NESTED else m.end()
            cands.append((m.start(), -(m.end() - m.start()), order, end, (p["id"], a, u, ev, tok)))
    # One call, one finding: 'forge.cipher.createCipher(...)' also matches the
    # Node pattern for 'createCipher(...)'. The longest match wins.
    cands.sort()
    out, taken = [], []
    for start, _, _, end, (pid, a, u, ev, tok) in cands:
        if any(start < e and s0 < end for s0, e in taken):
            continue
        taken.append((start, end))
        out.append((pid, bisect.bisect_right(starts, start), a, u, ev, tok))
    return out, warning
