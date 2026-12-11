# What pqc-sweep scans

## Code: JavaScript/TypeScript (`.js .mjs .cjs .jsx .ts .mts .cts .tsx .vue .svelte`)

- Node.js `crypto`: `createHash`, `crypto.hash`, `createHmac`, `pbkdf2[Sync]` and `hkdf[Sync]` digests, `createCipheriv`/`createDecipheriv`, `generateKeyPair[Sync]`, `createECDH`, `createDiffieHellman[Group]`, `getDiffieHellman`, `createSign`/`createVerify`, `crypto.sign`/`verify`, `publicEncrypt`/`privateDecrypt`, `encapsulate`/`decapsulate`
- Node.js TLS options: `minVersion`, `maxVersion`, `secureProtocol`, `ecdhCurve`
- WebCrypto: `subtle.digest`, and algorithm names (`name: 'RSA-OAEP'`, `'ECDSA'`, `'X25519'`, `'ML-KEM-768'`, any case) in an object with WebCrypto parameters or passed to a WebCrypto call; `namedCurve` in any property order
- Libraries: node-forge, node-rsa, elliptic, tweetnacl, @noble/curves and @noble/post-quantum, crypto-js
- JOSE/JWT algorithm names (`'RS256'`, `'ES256'`, `'EdDSA'`, `'HS256'`, and others) in either language, as the value of an `alg`/`algorithm(s)` property or an argument of a sign/verify/encode/decode/Key call

## Code: PHP (`.php .phtml .inc`, and Drupal `.module .install .theme .profile .engine`)

- `md5`, `sha1`, `md5_file`, `sha1_file` (any case), `hash`, `hash_file`, `hash_init`, `hash_pbkdf2`, `hash_hmac`, `openssl_digest`
- OpenSSL extension: `OPENSSL_KEYTYPE_*`, `OPENSSL_ALGO_*`, `openssl_sign`/`verify`, `openssl_public_encrypt` and related, `openssl_seal`/`open`, `openssl_pkey_derive`, `openssl_dh_compute_key`, `openssl_encrypt`/`decrypt`
- Sodium: `sodium_crypto_box*`, `kx*`, `scalarmult*`, `sign*`, `secretbox*`, `aead_*`, `generichash*`
- phpseclib (`RSA::createKey`, `EC::load` and others; legacy `Crypt_RSA`), mcrypt constants
- TLS: `STREAM_CRYPTO_METHOD_*` (including the generic `TLS`/`ANY` methods), `CURL_SSLVERSION_*`

## Configuration

- nginx: `ssl_protocols`, `ssl_ecdh_curve`, `ssl_conf_command Groups|Curves`
- Apache httpd: `SSLProtocol` (with `all`, `+` and `-` arithmetic), `SSLOpenSSLConfCmd Groups|Curves`
- Caddy: `protocols`, `curves`
- Files: `*.conf` (and `.conf.template`, `.conf.j2`, `.conf.tmpl`, `.vhost`), `Caddyfile`, and anything under `nginx/`, `apache2/`, `httpd/`, `conf.d/`, `sites-available/`, `sites-enabled/`

## OpenSSH configuration

- `KexAlgorithms`, and the signature lists `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (`PubkeyAcceptedKeyTypes`), `CASignatureAlgorithms` and `HostbasedAcceptedAlgorithms`, in any case, with `Keyword value` or `Keyword=value`
- Files: `sshd_config`, `ssh_config` (and templates such as `sshd_config.j2` or `.example`), `*.conf` in `sshd_config.d/` and `ssh_config.d/`, and `.ssh/config`
- A plain list, or one starting with `^`, is in order of preference: its first entry decides. `+` appends to the OpenSSH version's default list, so the finding is for what was added and the plan is blocked: the default stays preferred and is not in the repository. `-` removes from the default list (wildcards allowed): it is a finding only when it removes a post-quantum key exchange.
- `sntrup761x25519-sha512` is reported as `not-approved` (NTRU Prime is not in IR 8547 Table 5); the target is `mlkem768x25519-sha256` first in `KexAlgorithms`, blocked until `--ssh-cmd` shows the server's OpenSSH offers it (`ssh -Q kex`). Signature lists are blocked: OpenSSH has no post-quantum signature algorithm yet.
- Not read: `Ciphers`, `MACs`, `HostKey` paths (key material is never read), and the effective configuration when a directive is absent (the OpenSSH version's default applies).

## Keys and certificates

- PEM certificates and public keys: key algorithm, RSA size or EC curve, signature algorithm, expiry
- PEM private keys: reported from the header only (`RSA`, `EC`, `DSA` or unknown). The contents are never decoded.
- OpenSSH public keys in `.pub` and `authorized_keys` files (with comments or key options)
- Binary key stores (`.p12 .pfx .jks .keystore .der .p7b .bks`), binary DER certificates, CRLs and symlinked files are listed as not inspected

## Files a migration will not touch

`plan --fix` refuses a footprint (including `--allow-file` paths) that holds a PEM private-key marker (also when escaped in a string, such as `\x20`), a private or secret (`kty: "oct"`) JWK, binary content, a key or key-store extension (`.key .pem .p8 .pk8 .p12 .pfx .jks .keystore .der .p7b .p7c .bks`), a symlink, or a path outside the project. Key material in other encodings (a base64-wrapped PEM, a key split across concatenated strings) is not recognised: keep keys out of source files.

## Searching (`scan --algorithm X`)

Each use carries normalised names: the rule (`ECDH`), and the parameters its code spelled out (`P-256`, `X25519`, `AES-128`, `GCM`, `SHA3-224`, `HMAC-SHA-256`, and the TLS versions a setting allows, e.g. `TLS1.2`). A term matches a use that carries every specific name the term implies, so `aes-128-ecb` does not match `aes-256-gcm`, and `P-256` does not match `X25519`. A curve name also matches a use whose curve the code does not show. A term the tool does not recognise is reported as such, never as "not used".

## Dependencies

npm, pnpm, Yarn and Composer lockfiles are checked for known cryptography libraries (the list is in `rules.json`). They are context: pqc-sweep does not look inside them.

Directories named `node_modules` or `vendor`, and git-ignored files, are never scanned, even when git tracks them. First-party code kept in a directory with one of those names (for example `lib/vendor/Crypto.php`) is not seen, and the scan does not list it under Not covered.

## Not scanned (makes the result INCOMPLETE)

- Other languages: Python, Go, Java, Kotlin, Ruby, C#, Rust, Swift, C/C++, Scala, Elixir, Dart, Objective-C, Perl, Lua, shell, PowerShell
- An algorithm that is not one plain string literal (`createHash(alg)`, `` createHash(`${alg}`) ``, `hash('' . $x, …)`)
- An algorithm or file format the tool does not recognise (`createHash('whirlpool')`, an unparseable PEM block, a CRL)
- A public-key operation whose key type is set elsewhere (`openssl_sign`, `createSign('SHA256')`)
- A private key file of unknown type (`-----BEGIN PRIVATE KEY-----`): its contents are never read
- Minified bundles, binary key stores, binary DER certificates, symlinked files, files over 2 MB
- A manifest without a lockfile, or a lockfile that cannot be parsed

## Never visible from the repository

Cryptography inside dependencies, the language runtime, managed services, load balancers, CDNs, service meshes or a TLS proxy in front of the app. Zero findings never means the project has no quantum-vulnerable cryptography.
