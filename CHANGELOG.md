# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **cipher-sweep 0.1.0**, a second skill in `skills/cipher-sweep/`. It inventories cryptography in JavaScript/TypeScript and PHP code, nginx, Apache and Caddy TLS settings, PEM and SSH certificates and keys, and cryptography libraries in lockfiles, and classifies each finding against NIST IR 8547 (final), SP 800-131A Rev. 3 (draft, labelled as such) and EO 14412, citing the source. It then migrates chosen findings one approved change at a time with `plan --fix`, `check` and `revert`. Post-quantum targets are blocked unless the declared runtime was probed and supports them. No network use.
- cipher-sweep had several rounds of independent adversarial review before release; every reproduced issue has a regression test in `tests/test_cipher_sweep.py`.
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
