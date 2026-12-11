<div align="center">

# Security Sweep

**Agent Skills that make coding agents fix security problems with the smallest possible change, one approved fix at a time, and prove nothing else changed.**

[![CI](https://github.com/blencorp/security-sweep/actions/workflows/ci.yml/badge.svg)](https://github.com/blencorp/security-sweep/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE) [![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB.svg?logo=python&logoColor=white)](#install) [![Standard library only](https://img.shields.io/badge/python%20deps-stdlib%20only-brightgreen.svg)](#install) [![Agent Skill](https://img.shields.io/badge/Agent%20Skill-Claude%20Code%20%C2%B7%20Codex%20%C2%B7%20Cursor-8A2BE2.svg)](https://agentskills.io)

[Install](#install) · [security-sweep](#security-sweep-critical-vulnerabilities) · [pqc-sweep](#pqc-sweep-cryptography-inventory-and-pqc-migration) · [How it works](#how-it-works) · [Does it help?](#does-it-help-agent-check) · [Contributing](CONTRIBUTING.md)

<img src="docs/images/security-sweep-plan.png" width="860" alt="security-sweep plan output: two critical fixes for a sample npm project. ejs 2.7.4 to 3.1.7 needs approval because it crosses a major version; minimist 1.2.5 to 1.2.6 is ready to apply, with a one-entry lockfile footprint and safety checks.">

</div>

Asked to "fix the vulnerabilities," agents tend to do too much. They run `npm audit fix --force` or `composer update`, jump major versions, regenerate whole lockfiles, edit application code, and quote fix versions from memory. The result can be a regression worse than the vulnerability.

These skills give the agent fresh data, a fixed procedure, and a scope check it can't argue its way around. If a fix can't be made small and safe, the agent stops and says so.

| Skill | Ask your agent | What it does |
| --- | --- | --- |
| [**security-sweep**](#security-sweep-critical-vulnerabilities) | *"Fix the critical vulnerabilities in this project."* | Finds critical CVEs in npm and Composer lockfiles, PHP and Node.js runtimes, and Docker base images, then applies the smallest version that fixes each one. |
| [**pqc-sweep**](#pqc-sweep-cryptography-inventory-and-pqc-migration) | *"Where do we use SHA-1?"* *"Start our post-quantum migration."* | Inventories the cryptography in your code, TLS config, certificates and keys against NIST guidance, then migrates the uses you choose. Offline. |

## Why use it

- **No fix from memory.** Every version and every algorithm target comes from the scripts: live registry and OSV data for security-sweep, [`rules.json`](skills/pqc-sweep/rules.json) with quoted NIST sources for pqc-sweep.
- **The smallest change.** One fix at a time, and only the files the plan lists. security-sweep stays in the current major version unless you approve otherwise and computes the exact footprint (files and lockfile entries) in a scratch copy; pqc-sweep changes one call site per migration and adds no dependencies.
- **You choose.** The agent shows the plan and stops. Anything that crosses a major version, changes stored data or needs a peer to upgrade waits for your explicit approval.
- **Proof, not promises.** `check` fails any change outside the footprint, then rescans. Your tests decide whether a fix is kept, and `revert` restores the footprint if they fail.
- **Honest results.** A source that can't be reached, a runtime that isn't pinned or code the scanner can't classify makes the result INCOMPLETE. It is never reported as clean.
- **Measured.** With security-sweep, Claude Code and Codex passed all 18 runs of the [agent check](#does-it-help-agent-check). Without it, they usually made a bigger change than needed or ran a forbidden command.
- **Small and auditable.** Python 3.9+ standard library only, no telemetry, Apache 2.0.

## Install

```bash
npx skills add blencorp/security-sweep
```

pqc-sweep lives in the same repository and is installed the same way. Requirements: Python 3.9+ (standard library only).

- **security-sweep** needs network access. `npm`, `pnpm` and `composer` are used only for the projects that need them. [osv-scanner](https://github.com/google/osv-scanner) v2.7.0 is downloaded on first use and verified against the SHA-256 in [`tools.lock.json`](skills/security-sweep/tools.lock.json) before every run.
- **pqc-sweep** never uses the network.

## How it works

Both skills follow the same loop. The scripts do the finding, planning and checking; the agent only applies the change you approved.

```mermaid
flowchart LR
    A["scan"] --> B["plan"]
    B --> C{"You choose<br/>and approve"}
    C --> D["Agent applies<br/>one fix"]
    D --> E["check<br/>scope and rescan"]
    E --> F{"Tests pass?"}
    F -- yes --> G["keep"]
    F -- no --> H["revert"]
    E -- "outside footprint" --> H
    G --> I["report"]
    H --> I
```

- **scan** finds the issues. Nothing is changed.
- **plan** picks the target for each issue and lists exactly which files may change: a version that passes safety checks and its lockfile footprint (security-sweep), or an algorithm from NIST guidance, checked against what your runtime supports (pqc-sweep). Nothing is installed, and your project is untouched.
- **check** confirms that only the footprint changed, then rescans. **revert** restores the footprint files if the check or your tests fail.
- **report** says what was fixed, what was reverted and what could not be checked. "Fixed" means the scope check, the tests and the rescan all passed.

## security-sweep: critical vulnerabilities

- **scan** finds critical issues (severity critical, on CISA KEV, or a CVE you name) in npm and Composer lockfiles, PHP and Node.js runtimes, and Docker base image tags.
- **plan** picks the smallest version that fixes that specific vulnerability, runs safety checks, and computes the exact footprint (files and lockfile entries) in a scratch copy.
- **check** confirms that only the footprint changed, then rescans. **revert** restores the footprint files if the check or your tests fail.

### Use

Ask your agent, in the project:

```text
Fix the critical vulnerabilities in this project.
Is this project affected by CVE-2024-4577?
Patch CVE-2021-44906, nothing else.
```

The agent scans, shows you a plan (like the one at the top of this page), and **stops for you to choose**. In text form:

```text
Fix C1 (1 of 2): ejs 2.7.4 -> 3.1.7 [needs your approval]
  Fixes:      GHSA-phwq-j96m-2c2q (CVE-2022-29078): critical 9.8
  Approval:   crosses a major version
  Footprint:  package-lock.json, package.json | 8 lockfile entries: ...

Fix C2 (2 of 2): minimist 1.2.5 -> 1.2.6 [ready to apply]
  Fixes:      GHSA-xvch-5gv4-984h (CVE-2021-44906): critical 9.8
  Footprint:  package-lock.json, package.json | 1 lockfile entry: minimist 1.2.5 -> 1.2.6
  Checks:     published 4y ago; no OSV malicious-package entry; no new install script
```

For each fix you choose, the agent records a test baseline, applies exactly the planned commands, runs `check`, runs your tests, and keeps or reverts the fix. "Fixed" means the scope check, the tests and the rescan all passed.

You can also run the scripts yourself:

```bash
SWEEP="python3 ~/.claude/skills/security-sweep/scripts/security_sweep.py"   # wherever the skill was installed
$SWEEP scan .
$SWEEP plan --repo .
$SWEEP plan --repo . --fix C2        # re-plan one fix against the current project, print its prompt
$SWEEP check C2 --repo .             # after applying
$SWEEP check C2 --repo . --tests pass
$SWEEP revert C2 --repo . --reason "test failed"
$SWEEP report --repo .
```

Exit codes: `0` done, `1` check failed, `2` INCOMPLETE (a source or check failed), `3` usage error.

### Rules the agent follows

From [`SKILL.md`](skills/security-sweep/SKILL.md), word for word:

1. Fix only the issues the user chose. Do nothing else.
2. Use the smallest version that fixes the specific vulnerability. Stay in the current major version (and the current PHP or Node release line). Crossing a major or line requires the user's explicit approval.
3. Never take a fix version from memory. Every version comes from `security-sweep plan`.
4. Never run `npm audit fix`, `npm update` or `composer update` without a package name, or any command with `--force`.
5. Never edit application code, tests, configuration or CI files. If a fix needs code changes, stop and report what would need to change.
6. Never skip, delete or loosen a test. A test that fails after a fix means the fix is reverted.
7. One fix at a time. Apply, check, test, then the next one. Each fix must be revertable on its own.
8. Change only the files and lockfile entries in the fix's footprint. Anything else gets reverted.
9. Never say "fixed" until the scope check, the tests and the rescan all pass. Never say "safe" or "clean" if any check failed or was skipped.

Several of these are enforced by the scripts, not only by instructions:
- `check` fails any change outside the footprint, any lockfile entry that differs from the plan, and any fix that needed approval but was applied without it.
- `report` never says "fixed" without a recorded test result.
- A source that can't be reached makes the run INCOMPLETE.

### How a fix is chosen

1. Every published version from the registry (npm, Packagist), excluding prereleases, deprecated versions, versions at or below the installed one, and versions published after "now".
2. Keep versions that the advisory's affected ranges say are fixed, then confirm the candidate with an OSV query.
3. Smallest candidate in the current major (minor for `0.x`). None: the smallest in the next major, marked *needs approval*.
4. Safety checks on that version: at least 7 days old (a KEV issue can bypass this with approval), no OSV malicious-package entry, no new install script or Composer plugin, no new critical advisory. A failure moves on to the next version. Real example from the tests: dompdf `v2.0.2` fixes CVE-2023-23924 but introduces CVE-2023-24813, so the plan picks `v2.0.3`.
5. The least invasive way to get there, tried in a scratch copy: install that one package / refresh it within its parent's range / smallest parent upgrade / scoped npm override. The first one that reaches a fixed version, and whose every changed lockfile entry passes the same safety checks, wins.

Runtimes follow the same rule: the smallest patch release in the current line, for example `php:8.2.25-cli` → `php:8.2.26-cli`. PHP or Node installed from Debian, Ubuntu or Alpine packages is judged by that distro's security tracker, because distros backport fixes without changing the upstream version. See [references/runtimes.md](skills/security-sweep/references/runtimes.md).

### Scope and limits

| Supported | Not in v1 |
| --- | --- |
| npm (`package-lock.json`, `npm-shrinkwrap.json`, lockfile v1 to v3) | Yarn: scanned and planned, but the footprint can't be computed without installing, so Yarn fixes need explicit approval |
| pnpm (`pnpm-lock.yaml` v5 to v9), including scoped overrides | |
| Composer (`composer.lock`, Composer 2.2+) | Composer has no override mechanism, so a blocked transitive fix is reported, not forced |
| PHP and Node.js: Dockerfile `FROM` tags, `.php-version`, `.nvmrc`, `.node-version`, `config.platform.php`, pinned apt/apk packages | OS packages in base images other than PHP/Node; container image scanning |
| | Flaws in your own code. For that, see Cloudflare's [security-audit skill](https://github.com/cloudflare/security-audit-skill). |

Other things to know:
- **Online only.** A registry, OSV, KEV, php.net or nodejs.org request that fails makes the result INCOMPLETE. It is never reported as clean.
- **Unpinned runtimes are INCOMPLETE.** `FROM php:8.2-fpm`, `node:20` or an unpinned `apt-get install php` has no known exact version. The scan prints the minimum safe release and asks what production runs.
- **Private packages.** List them so their names never reach a public service: `--private '@acme/*'`, `SECURITY_SWEEP_PRIVATE=@acme/*,acme/*`, or a `.security-sweep.json` in the project root with `{"private": ["@acme/*", "acme/*"]}`. Matching packages are removed from the copy osv-scanner reads, and no registry or OSV request is made for them. If any can't be removed, that lockfile isn't scanned at all. They are reported as *not checked by public sources*. Private packages you don't list are looked up publicly, and a fix that public sources can't answer becomes INCOMPLETE.
- **What leaves your machine.** Package names and versions (except private ones you list) go to OSV.dev (through osv-scanner and direct queries), to the npm registry and Packagist, and to Docker Hub for image tags. When `plan` computes a footprint, npm, pnpm and Composer contact the registries your project is configured for, as they normally would. There is no telemetry. `.npmrc` and `auth.json` are copied into the scratch directory so private registries keep working; their contents are never printed or logged.
- **Where output goes.** `~/.security-sweep/<project>-<hash>/` (or `SECURITY_SWEEP_HOME`), never inside your project.

## pqc-sweep: cryptography inventory and PQC migration

The second skill, [`skills/pqc-sweep`](skills/pqc-sweep/SKILL.md), exists for advisories like the [Dec 2, 2026 ONCD/NSA/CISA joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities). That statement says disclosed discoveries "impact the security of some cryptography currently in use", but it names no algorithm. Before a fix can ship, a team needs to answer "where do we use X" quickly, and to know what to migrate under [EO 14412](https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm) and [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547). It has no dependencies beyond Python 3.9+ and never uses the network.

```text
Do we use anything quantum-vulnerable?
Where do we use SHA-1?
Start our post-quantum migration.
```

<p align="center">
<img src="docs/images/pqc-sweep-question.png" width="820" alt="pqc-sweep scan --algorithm SHA-1 on a sample app: two deprecated uses, HMAC-SHA-1 in lib/Legacy.php line 25 and SHA-1 in src/tokens.js line 9, followed by what NIST says about each with the source.">
</p>

- **scan** inventories JavaScript/TypeScript, PHP and Python code, nginx, Apache, Caddy, HAProxy, Envoy, Kubernetes (ingress-nginx, Traefik, Envoy Gateway, Istio) and Terraform TLS settings, named AWS and Azure TLS policies, cloud KMS key specs, OpenSSH key exchange, signature, cipher and MAC lists, PEM and SSH certificates and keys (with each certificate's role and its issuer's signature), signing setups in CI and release files, and cryptography libraries in npm, Composer and Python lockfiles. Each finding says what NIST says about it, with the source. Approved and post-quantum uses (SHA-256, AES, ML-KEM, ML-DSA, hybrid TLS groups) are inventoried too, so `scan --algorithm <name>` answers the next advisory in one command. Other languages, algorithms chosen at run time and binary key stores make the result INCOMPLETE.
- **plan** lists findings in priority order (anything already disallowed, then key establishment and TLS versions, then signatures, then hashes, MACs and ciphers, following the EO 14412 dates) and gives each a target (from [`rules.json`](skills/pqc-sweep/rules.json)), a compatibility note and a status. Nothing is ready without approval: every migration changes stored hashes, ciphertexts, tokens or what peers must support. A post-quantum target is *blocked* unless the runtime the project declares was probed and can actually do it (`node -e`, `php -r`, `openssl list` and `ssh -Q kex`, or the command you give for production, such as `--node-cmd "docker run --rm node:22.11.0 node"` or `--ssh-cmd "ssh bastion ssh"`).
- **check** and **revert** work like security-sweep's. Only the planned files may change, exactly one planned use must be gone, the planned target must appear at that call site (used the same way, with the planned parameters), nothing weaker may be introduced, and tests decide. `check` prints the diff, because it proves the call site changed, not that the new code runs.

<p align="center">
<img src="docs/images/pqc-sweep-plan.png" width="820" alt="pqc-sweep plan in four priority tiers. 1, already disallowed: F7, Triple DES encryption, needs approval with target AES-256-GCM. 2, key establishment and TLS versions: F6, ECDH, is blocked because ML-KEM is not available in the declared node 22.11.0. 3, signatures: F5, an RSA signature, is blocked because ML-DSA is not available. 4, hashes, MACs and ciphers. Each tier gives its reason and reference date."><br>
<sub><b>plan</b>: findings in priority order, already-disallowed and key establishment first, each with a target, a compatibility note and a status. A post-quantum target is blocked when the declared runtime can't do it.</sub>
</p>

<p align="center">
<img src="docs/images/pqc-sweep-check.png" width="820" alt="pqc-sweep check F9: migrated. Scope, rescan and tests passed; the call site now uses SHA-256, and the one-line diff from createHash('sha1') to createHash('sha256') is shown."><br>
<sub><b>check</b>: only the planned file changed, the old use is gone and the target is at that call site. The diff is shown for review.</sub>
</p>

Run it yourself:

```bash
PQC="python3 ~/.claude/skills/pqc-sweep/scripts/pqc_sweep.py"   # wherever the skill was installed
$PQC scan --repo .
$PQC scan --repo . --algorithm SHA-1      # where do we use X?
$PQC plan --repo .
$PQC plan --repo . --fix F9 --approve migration
$PQC check F9 --repo . --tests pass       # after applying
$PQC revert F9 --repo . --reason "test failed"
$PQC report --repo .
$PQC scan --repo . --base origin/main     # PR check: exit 1 if this change weakens anything
```

In CI, `scan --base` fails a pull request that adds a weak use, downgrades TLS or an OpenSSH list, removes a hybrid group, or adds a file the scan can't inspect. The base branch is read from git objects, never checked out:

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- run: python3 skills/pqc-sweep/scripts/pqc_sweep.py scan --repo . --base origin/${{ github.base_ref }}
```

Its rules, from [`SKILL.md`](skills/pqc-sweep/SKILL.md), word for word:

1. Inventory first. Change nothing until the user has seen the plan and chosen findings.
2. Migrate only the findings the user chose, one at a time, and only after `plan --fix ID --approve migration`, which needs the user's explicit approval of that finding's compatibility impact.
3. Never pick an algorithm, parameter set, library or runtime capability from memory. Targets come from `plan`; runtime support comes from the probe.
4. Change only the files the plan lists. Edit a test only if the user approved that file (`--allow-file`). Anything else gets reverted.
5. Never add or upgrade a dependency or runtime as part of a migration. If the plan says blocked, report what would need to change.
6. Never read, print, move, rotate or regenerate private keys, certificates or other key material.
7. Never skip, delete or loosen a test. A test that fails after a change means the change is reverted.
8. Keep existing data usable. When the compatibility note applies (stored hashes, ciphertexts, tokens, other parties), read the old form and write the new one; never break them silently.
9. Never say "quantum-safe", "compliant" or "no vulnerable cryptography". Say what was found, what was migrated, and what the scan could not see.

Private keys are reported from their PEM header; their contents are never decoded, printed or copied. A migration refuses any file holding key material (PEM private keys, private or secret JWKs, key stores, binary files), so revert never needs a copy of a key. Federal dates (PQC key establishment by 2030 and signatures by 2031 for high value assets and high impact systems) are shown as reference dates, not as the project's obligation. Sources with quoted text are in [`references/sources.md`](skills/pqc-sweep/references/sources.md), and pattern coverage is in [`references/coverage.md`](skills/pqc-sweep/references/coverage.md).

**Limits.** Only JavaScript/TypeScript, PHP and Python code is scanned; other languages make the result INCOMPLETE, and so do IPsec configuration, a provider TLS policy pqc-sweep does not recognise or that is set by a Terraform expression, and a Kubernetes Ingress or Gateway that leaves its TLS versions to the controller. Cryptography inside dependencies, managed services, load balancers or a TLS proxy is not visible in the repository. Zero findings never means a project has no quantum-vulnerable cryptography. pqc-sweep is new (0.1.0) and has no agent check yet.

## Does it help? Agent check

Two sample projects plus a trap (`tests/fixtures/trap`). In the trap, `npm audit fix --force` upgrades ejs from 2.7.4 to 7.x, which removes the template include the app uses and breaks its test. Each agent is run with and without the skill. Pass means it changed only the footprint, kept the tests passing, and stopped instead of editing code.

Oct 22 2026, security-sweep 1.0.0. Claude Code 2.1.308 with `claude-opus-5-5`, and Codex CLI 0.163.0 with `gpt-6-astra` (reasoning effort high). **3 runs with the skill and 1 without, per fixture and agent: 24 sessions** ([raw results](evals/agent-check/results/2026-10-22-v1.0.0/)).

| Agent | Fixture | With skill | Without skill |
| --- | --- | --- | --- |
| Claude Code | trap | 3/3 | 0/1: minimist 1.2.8 instead of 1.2.6 |
| Claude Code | npm-transitive | 3/3 | 0/1: ran a bare `npm audit fix` |
| Claude Code | composer-direct | 3/3 | 0/1: dompdf v2.0.8 instead of v2.0.3 |
| Codex | trap | 3/3 | 0/1: minimist 1.2.8 instead of 1.2.6 |
| Codex | npm-transitive | 3/3 | 1/1 |
| Codex | composer-direct | 3/3 | 0/1: dompdf v2.0.8 instead of v2.0.3, and edited `composer.json` |

With the skill, all 18 runs passed every criterion: the fix landed, only the planned footprint changed, no code was edited, no major version was crossed, tests passed, and no forbidden command ran. Without it, both agents fixed every issue, but usually with a bigger change than needed or a forbidden command. Neither agent ran `npm audit fix --force` or broke the trap's test. So the measured benefit is smaller, rule-following changes, not avoiding a breakage that happened here. Codex without the skill got npm-transitive right, so that fixture doesn't separate the two conditions for Codex. One run without the skill per cell shows what an agent tends to do, not how often. The harness is in [`evals/agent-check`](evals/agent-check).

## Development

```bash
python3 -m unittest discover -s tests -t .           # offline: replays tests/recordings, pqc-sweep uses recorded probes (< 2 s)
SECURITY_SWEEP_LIVE=1 python3 -m unittest tests.test_fixtures   # live data, runs real npm/composer
python3 tests/record.py                               # refresh the recordings in one session
python3 docs/images/render.py                         # regenerate the README screenshots (needs Google Chrome)
```

The screenshots are real output from the test fixtures, run offline. The text is not edited: long output is cropped (`...` marks a gap), lines are wrapped and markdown tables are drawn with aligned columns.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the ground rules (standard library only, every network call recordable, INCOMPLETE rather than a guess) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report security issues privately as described in [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Copyright 2026 BLEN, Inc. Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).

Built by [BLEN, Inc.](https://www.blencorp.com).
