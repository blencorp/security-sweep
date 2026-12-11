# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **pqc-sweep 0.1.0** (named cipher-sweep before release), a second skill in `skills/pqc-sweep/`. It inventories cryptography in JavaScript/TypeScript and PHP code, nginx, Apache and Caddy TLS settings, PEM and SSH certificates and keys, and cryptography libraries in lockfiles, and classifies each finding against NIST IR 8547 (final), SP 800-131A Rev. 3 (draft, labelled as such) and EO 14412, citing the source. It then migrates chosen findings one approved change at a time with `plan --fix`, `check` and `revert`. Post-quantum targets are blocked unless the declared runtime was probed and supports them. No network use.
- pqc-sweep scans OpenSSH configuration (`sshd_config`, `ssh_config`, their `.d/` directories and `.ssh/config`): `KexAlgorithms` and the host key and public key algorithm lists, including `+`, `-` and `^` lists. The key-exchange target is `mlkem768x25519-sha256`, gated on a probe of the server's OpenSSH (`--ssh-cmd`, `ssh -Q kex`); signature lists are blocked until OpenSSH has a post-quantum signature algorithm. Sources are quoted from the OpenSSH release notes and post-quantum page.
- pqc-sweep `plan` lists findings in priority order: key establishment and TLS versions, then signatures, then hashes, MACs and ciphers, with the reason for each tier. Finding IDs do not change.
- pqc-sweep reads exact algorithm names only (OpenSSH names from `ssh -Q`, TLS groups from `openssl list -all-tls-groups`): an invented name such as `mlkemBOGUS` is reported as unrecognised, in TLS group lists too, which used to drop unknown names. OpenSSH lists record every member; a weak fallback (`3des-cbc`, `hmac-sha1`, `ssh-dss`) and every SHA-1 inside a name are findings of their own, classed by whether that side signs or verifies. `Ciphers` and `MACs` are scanned. `plan` puts anything already disallowed first. Targets and what `check` requires of them moved into `rules.json`.
- pqc-sweep certificates: each certificate is two records, its own key and its issuer's signature, so an ML-DSA key signed with RSA is no longer reported as post-quantum only. The role (possible root, CA, self-issued, end entity), keyUsage and extended key usage are read, a key's use comes from them, and `plan` lists CA certificates first among signatures. ML-KEM and ML-DSA parameter sets are kept. Signing setups in CI and release files (cosign, sigstore, gpg, codesign, signtool, jarsigner, notation, npm provenance, goreleaser) and sshd `HostKey` paths are listed as inventory.
- pqc-sweep `scan --base REF` compares the project with a git revision for a pull request check: exit 1 on a new finding that needs attention, a downgrade, a post-quantum use removed without replacement, or a file that can no longer be inspected (`--strict-incomplete` also fails on new files in unsupported languages). The base is read from git objects in memory, never checked out. A use that only moved is not new. `scan.json` now carries `"schema": 1`.
- pqc-sweep `report` ends with a table of blocked findings: what would unblock each (the probe to run, the runtime capability missing, what to find out), with empty owner, interim mitigation and recheck columns for the team. Nothing is stored; `report --json` carries the same rows.
- pqc-sweep scans Python (`hashlib`, `hmac`, `ssl`, pyca/cryptography, PyCryptodome, JWT algorithm names), with a `--python-cmd` runtime probe and declared versions from `.python-version`, `runtime.txt`, `pyproject.toml` and Dockerfiles. It also reads TLS settings in HAProxy, Envoy, ingress-nginx ConfigMaps and Terraform, and KMS key specs in Terraform (inventory only). IPsec configuration is listed as not covered (INCOMPLETE) and never read.
- pqc-sweep reads Python dependency files (`requirements*.txt` with includes, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pdm.lock`) for cryptography libraries; named AWS ELB, API Gateway and Azure Application Gateway TLS policies, by exact name from the providers' tables, including Terraform variables and Google Cloud SSL policy references; and Kubernetes TLS settings (Traefik `TLSOption`, Envoy Gateway `ClientTrafficPolicy`, Istio `Gateway`, ALB `ssl-policy` annotations). An Ingress or Gateway is covered when its controller's TLS settings are in the project, and otherwise listed with what to add. `plan` targets a provider policy with hybrid ML-KEM where one exists.
- The build had a second three-way review (Claude, Codex, Antigravity) and a code review; each reproduced issue has a regression test (`BuildReviewTest`, `GuardReviewTest`). Among them: `check` now requires an OpenSSH list to be exactly the old one minus the removed algorithm (`list_changed`); the AES size and mode are read from the call itself; `scan --base` no longer lets a move hide a class change or one replacement excuse several removals, compares lockfiles the change touched, and reads tracked files the same way on both sides; Envoy is never approved on the OpenSSL probe; KMS names are exact; finding keys keep the whole matched text.
- A second review pass found more and each has a regression test (`SecondPassTest`): `check` now compares an OpenSSH fix with the plan-time copy of the file, so only the finding's line may change; PyCryptodome's AES mode is read from its own call; Envoy limits are paired only within one `tls_params` block; `.gitconfig` signing is read by section and value; symlinked YAML/JSON is reported; Python `set_groups` is scanned.
- pqc-sweep had several rounds of independent adversarial review before release; every reproduced issue has a regression test in `tests/test_pqc_sweep.py`.
- README: screenshots of real output for both skills, a workflow diagram and a summary of each skill. `docs/images/render.py` regenerates the screenshots offline from the test fixtures.
- `socket.yml` excludes the intentionally vulnerable sample projects in `tests/fixtures/` from Socket scans, and `tests/fixtures/README.md` explains why.

### Fixed

- security-sweep: a lockfile that is not valid UTF-8, or a `yarn.lock` that is a dangling symlink, is now reported as a lockfile problem (INCOMPLETE) instead of stopping the scan. A `package.json` or `composer.json` whose top level or `require` is not an object no longer crashes manifest discovery.

## [1.0.0] - 2026-10-22

### Added

- `scan`: critical issues (severity critical, CISA KEV, or user-named CVE) in npm, pnpm, Yarn and Composer lockfiles, and PHP/Node.js runtimes declared in Dockerfiles, version files and `config.platform.php`. Distro packages are judged by the distro's tracker via OSV. Manifests without lockfiles and unpinned runtimes make the result INCOMPLETE.
- `plan`: smallest same-major fix per issue, with safety checks (cooldown, malicious package, new install script or Composer plugin, new critical advisory). The footprint is computed in a scratch copy with lockfile-only commands, and each fix gets a prompt.
- `check`: footprint-only scope check against a plan-time snapshot, rescan, test result recording; refuses stale plans and unapproved fixes.
- `revert` and `report`.
- Scoped overrides as the last resort for npm and pnpm transitive fixes.
- Private package patterns (`--private`, `SECURITY_SWEEP_PRIVATE`, `.security-sweep.json`): never sent to public services.
- osv-scanner v2.7.0 pinned by SHA-256 per platform.
- Offline replay test suite with 14 sample projects, including a trap where `npm audit fix --force` breaks the app.

[Unreleased]: https://github.com/blencorp/security-sweep/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/blencorp/security-sweep/releases/tag/v1.0.0
