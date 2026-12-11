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

## Code: Python (`.py .pyw`)

- `hashlib` (`md5()`, `sha1()`, ..., `new('name')`), `hmac.new`/`hmac.digest` with a `hashlib` or string digest
- pyca/cryptography: `hashes.*`, `algorithms.*` and the AEAD classes (`AESGCM`, `ChaCha20Poly1305`, ...), `modes.ECB`, `rsa`/`ec`/`dsa`/`dh` key generation, `ec.ECDH`/`ec.ECDSA`, Ed25519/Ed448 and X25519/X448 keys, `padding.OAEP`/`padding.PSS`
- PyCryptodome: `AES/DES3/DES/ARC4/Blowfish/ChaCha20/....new`, `AES.MODE_ECB`, `Crypto.Hash` `*.new`, `RSA/DSA.generate`, `ECC.generate(curve=...)`, `PKCS1_OAEP`, `pss`/`pkcs1_15`
- `ssl`: `PROTOCOL_TLSv1*`/`SSLv23`/`TLS` (not the recommended `PROTOCOL_TLS_CLIENT`/`SERVER`), `minimum_version`/`maximum_version`, `set_ecdh_curve`
- JOSE/JWT algorithm names, as for JavaScript and PHP
- AES key size comes from the key in these APIs, so `AESGCM(key)` and `algorithms.AES` with `modes.GCM` count as the AES-GCM target. The runtime probe (`--python-cmd`) checks `ssl` hybrid groups and whether pyca/cryptography offers ML-KEM/ML-DSA modules.
- Python dependency files are read for cryptography libraries (`rules.json` `packages.pypi`): `requirements*.txt` (with `\` continuations, `--hash`, extras, markers and `-r` includes inside the project), `poetry.lock`, `Pipfile.lock`, `uv.lock` and `pdm.lock`. A requirement without an exact `==` version is listed with its spec and named under blind spots: what it installs, and what that pulls in, is decided at install time. A file that cannot be parsed, or an include outside the project, makes the result INCOMPLETE.

## Configuration

- nginx: `ssl_protocols`, `ssl_ecdh_curve`, `ssl_conf_command Groups|Curves`
- TLS group names must be exact (`openssl list -all-tls-groups`, plus aliases such as `prime256v1`); an unknown name is reported as unrecognised. A group list is one finding for its preferred group and records every member (`members`). The OpenSSL probe shows what the library supports, not what the server application negotiates.
- Apache httpd: `SSLProtocol` (with `all`, `+` and `-` arithmetic), `SSLOpenSSLConfCmd Groups|Curves`
- Caddy: `protocols`, `curves`
- Files: `*.conf` (and `.conf.template`, `.conf.j2`, `.conf.tmpl`, `.vhost`), `Caddyfile`, and anything under `nginx/`, `apache2/`, `httpd/`, `conf.d/`, `sites-available/`, `sites-enabled/`
- HAProxy (`haproxy.cfg`, `haproxy/*.cfg`): `ssl-min-ver`/`ssl-max-ver`/`force-*`/`no-sslv3`/`no-tlsv1x` on `bind`, `server` and `ssl-default-*-options`; `curves` and `ssl-default-*-curves`. Without `ssl-min-ver`, HAProxy's own default minimum applies (not in the repository), so only TLS 1.2 and 1.3 are counted as known to be on.
- Envoy (YAML or JSON): `tls_minimum_protocol_version` and `tls_maximum_protocol_version` (paired only within one `tls_params` block) (not `TLS_AUTO`, Envoy's own default) and `ecdh_curves`. Envoy uses BoringSSL, which pqc-sweep cannot probe, so a group change there stays blocked until you confirm your Envoy build offers the target.
- ingress-nginx ConfigMap keys `ssl-protocols` and `ssl-ecdh-curve`
- Terraform (`*.tf`): minimum TLS version attributes (`min_tls_version`, `minimum_tls_version`, `minimum_protocol_version`, ...) and key specs by exact name (AWS `customer_master_key_spec`/`key_spec`, Google KMS `algorithm`, Azure `key_type`, `tls_private_key` `algorithm`); an unlisted name shaped like a key spec (`ML_DSA_BOGUS`) is unrecognised. KMS keys are inventory only.
- Named provider TLS policies (`ssl_policy` on `aws_lb_listener`, `security_policy` on API Gateway domain names, `policy_name` in `azurerm_application_gateway`, and the same attributes elsewhere) are looked up by exact name in `rules.json` `tls_policies`: each gives a TLS version finding and a key-exchange finding (hybrid ML-KEM or classical). `plan` targets a provider policy with hybrid ML-KEM where the provider lists one, and is blocked where it lists none. A policy given as `var.x` is resolved from the variable's default and `.tfvars` values in the project (a value set with `-var` or `TF_VAR_` is not seen; differing values are unresolved); `google_compute_ssl_policy.x.id` is resolved when the project defines that policy. An unlisted name or any other expression makes the result INCOMPLETE. Cloud Armor `security_policy`, IAM `policy_name` and SES `tls_policy` are not TLS policies and are ignored.
- IPsec (`ipsec.conf`, `swanctl.conf`, `strongswan.conf`, `ipsec.secrets`, `ipsec.d/`, `swanctl/`) is listed as not scanned and never read.
- Kubernetes: Traefik `TLSOption` (`minVersion`, `maxVersion`, `curvePreferences`), Envoy Gateway `ClientTrafficPolicy` (`tls.minVersion`, `tls.maxVersion`, `tls.ecdhCurves`), Istio `Gateway` (`minProtocolVersion`, `maxProtocolVersion`), ingress-nginx ConfigMaps, and the AWS Load Balancer Controller `ssl-policy` annotations (looked up as named policies). An Ingress or Gateway that terminates TLS sets no versions itself; it is covered when the project holds its controller's TLS settings (the controller is found from `IngressClass`/`GatewayClass` objects in the project, or from the class name): an ingress-nginx ConfigMap that sets `ssl-protocols`, a Traefik `TLSOption`, an Envoy Gateway `ClientTrafficPolicy`, the ALB `ssl-policy` annotation, or a GKE `FrontendConfig` whose `sslPolicy` names a `google_compute_ssl_policy` defined in the project. Otherwise it is listed as not covered, saying what to add (INCOMPLETE). The controller's built-in defaults are never assumed, since its release decides them.

## OpenSSH configuration

- `KexAlgorithms`, `Ciphers`, `MACs`, and the signature lists `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (`PubkeyAcceptedKeyTypes`), `CASignatureAlgorithms` and `HostbasedAcceptedAlgorithms`, in any case, with `Keyword value` or `Keyword=value`
- Files: `sshd_config`, `ssh_config` (and templates such as `sshd_config.j2` or `.example`), `*.conf` in `sshd_config.d/` and `ssh_config.d/`, and `.ssh/config`. `sshd_config*` is the server; the others are the client.
- Names must be exact OpenSSH names (the tables in `rules.py`, from `ssh -Q kex|key|sig|cipher|mac`); anything else is reported as unrecognised.
- One finding per directive, for its preferred algorithm: the first entry of a plain or `^` list. The finding lists every member (`members`) so `scan --algorithm curve25519-sha256` finds fallbacks too. A classical key exchange listed after a hybrid one is the recommended setup and is not a finding. A member that is disallowed, deprecated or not approved (for example `3des-cbc`, `hmac-sha1`, `ssh-dss`, `sntrup761x25519-sha512`) is a finding of its own, and so is every SHA-1 inside a name: `ssh-rsa` and `ssh-dss` (disallowed where that side signs, legacy use where it only verifies) and the `*-sha1` key exchanges (deprecated hash use).
- `+` appends to the OpenSSH version's default list, which stays preferred and is not in the repository: the finding is the first appended entry that needs attention, and its plan is blocked. `-` removes from the default list (wildcards allowed): removing `mlkem768x25519-sha256` is a finding (put it back, keeping the other exclusions), removing only `sntrup761x25519-sha512` is a review note, and removing anything else is not reported.
- Targets: `mlkem768x25519-sha256` first in `KexAlgorithms` (blocked until `--ssh-cmd` shows the server's OpenSSH offers it, `ssh -Q kex`), an AES cipher first in `Ciphers`, HMAC-SHA-2 first in `MACs`, and "remove this one algorithm" for a weak member. `check` compares the file with its plan-time copy: only the finding's line may change (or go, when no member or exclusion is left). Signature lists are blocked: OpenSSH has no post-quantum signature algorithm yet.
- Not resolved: `Host`/`Match` blocks and `Include` (each directive is read where it is written, not per host or user), first-value-wins when a directive appears twice, and the effective configuration when a directive is absent (the OpenSSH version's default applies). `ssh -Q kex` shows what that OpenSSH build supports, not what sshd is configured to offer or what a peer negotiates. `HostKey` paths are not read (key material is never read).

## Keys and certificates

- PEM certificates and public keys: key algorithm, RSA size or EC curve, ML-KEM/ML-DSA parameter set, expiry
- Each certificate is two records: its own key, and the signature its issuer put on it (an ML-DSA key in a certificate signed with RSA still depends on RSA). A weak hash in that signature (SHA-1, MD5, SHA-224) sets the second record's class.
- Certificate role from basicConstraints and whether issuer and subject names are identical: `possible root` (a self-issued CA; trust is never checked), `CA`, `self-issued` or `end entity`. A CA key is a signature key; otherwise keyUsage decides what the key is for, and without keyUsage it stays undetermined. Extended key usage (serverAuth, codeSigning, ...) is recorded. `plan` lists CA certificates first among signatures.
- PEM private keys: reported from the header only (`RSA`, `EC`, `DSA` or unknown). The contents are never decoded.
- OpenSSH public keys in `.pub` and `authorized_keys` files (with comments or key options)
- Binary key stores (`.p12 .pfx .jks .keystore .der .p7b .bks`), binary DER certificates, CRLs and symlinked files are listed as not inspected

## Signing setups and host keys (inventory, not findings)

- CI and release files (`.github/workflows/*`, `.gitlab-ci.yml`, `.circleci/config.yml`, `azure-pipelines.yml`, `Jenkinsfile`, `bitbucket-pipelines.yml`, `.buildkite/*`, `.goreleaser.yml`): cosign, sigstore/attestation actions, `gpg --sign`, `codesign`, `signtool sign`, `jarsigner`, `notation sign`, `npm publish --provenance`, goreleaser `signs`
- Git commit and tag signing (`git commit -S`, `git tag -s`, `commit.gpgsign`, `gpg.format`, `user.signingkey`) in CI files and a `.gitconfig` kept in the repository
- `package.json` `publishConfig.provenance`, `.npmrc` `provenance=true`
- `ssh_host_*_key.pub` files are labelled as SSH host keys
- sshd `HostKey` and `HostCertificate` paths (the files are not read)
- The keys these use live outside the repository, so their algorithms are not known and nothing is classified; each entry says to check it. They do not change the scan status.

## Files a migration will not touch

`plan --fix` refuses a footprint (including `--allow-file` paths) that holds a PEM private-key marker (also when escaped in a string, such as `\x20`), a private or secret (`kty: "oct"`) JWK, binary content, a key or key-store extension (`.key .pem .p8 .pk8 .p12 .pfx .jks .keystore .der .p7b .p7c .bks`), a symlink, or a path outside the project. Key material in other encodings (a base64-wrapped PEM, a key split across concatenated strings) is not recognised: keep keys out of source files.

## Comparing with a revision (`scan --base REF`)

The base revision is read from git objects in memory (`git ls-tree`, `git cat-file --batch`): nothing is checked out, written to disk or run from it, and the working tree's `.gitignore`, the dependency-directory rule and `--exclude` apply to both sides. Both sides are scanned by the same code and rules. Lockfiles and runtimes are not compared.

- Regressions (exit 1): a lockfile this change touched that can no longer be read, a new finding that needs attention (a downgrade when the same file and kind of setting had an approved or post-quantum use), a post-quantum or hybrid use removed and not replaced by another in the same file and kind of setting, and a file that can no longer be inspected (new symlink, binary key store, oversized or binary file). With `--strict-incomplete`, new files in an unsupported language too.
- Warnings: new files in an unsupported language, and a classical fallback added to an OpenSSH list whose preferred algorithm did not change.
- A use that only moved (another line, or another file with the same evidence and the same class) is not new. Each removed post-quantum use needs its own replacement. Tracked files are compared even when `.gitignore` matches them, as in the working-tree scan. Findings are compared by their key (pattern, file, algorithm, evidence), counted, so a second copy of an existing use is new.

## Searching (`scan --algorithm X`)

Each use carries normalised names: the rule (`ECDH`), and the parameters its code spelled out (`P-256`, `X25519`, `AES-128`, `GCM`, `SHA3-224`, `HMAC-SHA-256`, and the TLS versions a setting allows, e.g. `TLS1.2`). A term matches a use that carries every specific name the term implies, so `aes-128-ecb` does not match `aes-256-gcm`, and `P-256` does not match `X25519`. A curve name also matches a use whose curve the code does not show. A term the tool does not recognise is reported as such, never as "not used".

## Dependencies

npm, pnpm, Yarn and Composer lockfiles are checked for known cryptography libraries (the list is in `rules.json`). They are context: pqc-sweep does not look inside them.

Directories named `node_modules` or `vendor`, and git-ignored files, are never scanned, even when git tracks them. First-party code kept in a directory with one of those names (for example `lib/vendor/Crypto.php`) is not seen, and the scan does not list it under Not covered.

## Not scanned (makes the result INCOMPLETE)

- Other languages: Go, Java, Kotlin, Ruby, C#, Rust, Swift, C/C++, Scala, Elixir, Dart, Objective-C, Perl, Lua, shell, PowerShell
- An algorithm that is not one plain string literal (`createHash(alg)`, `` createHash(`${alg}`) ``, `hash('' . $x, …)`)
- An algorithm or file format the tool does not recognise (`createHash('whirlpool')`, an unparseable PEM block, a CRL)
- A public-key operation whose key type is set elsewhere (`openssl_sign`, `createSign('SHA256')`)
- A private key file of unknown type (`-----BEGIN PRIVATE KEY-----`): its contents are never read
- Minified bundles, binary key stores, binary DER certificates, symlinked files, files over 2 MB
- A manifest without a lockfile, or a lockfile that cannot be parsed

## Never visible from the repository

Cryptography inside dependencies, the language runtime, managed services, load balancers, CDNs, service meshes or a TLS proxy in front of the app. Zero findings never means the project has no quantum-vulnerable cryptography.
