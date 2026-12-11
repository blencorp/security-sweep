---
name: pqc-sweep
description: Inventory the cryptography a codebase uses (quantum-vulnerable RSA, ECDSA, EdDSA, ECDH and DH, plus SHA-1, MD5, 3DES, ECB and TLS below 1.3) in JavaScript/TypeScript, PHP and Python code, web server, proxy, Terraform and OpenSSH config, certificates and keys, then migrate the uses the user chooses one approved change at a time. Use when asked about post-quantum (PQC) readiness or migration, a cryptographic inventory or CBOM, EO 14412, NIST IR 8547, a cryptography advisory, or "where do we use RSA / SHA-1 / X". Not for CVEs in dependencies (use security-sweep).
---

# pqc-sweep

Find every place the project uses cryptography, say what NIST says about each, and migrate only what the user picks, one change at a time, proving nothing else changed. If a migration can't be done within these rules, stop and say what would need to change.

## Hard rules

1. Inventory first. Change nothing until the user has seen the plan and chosen findings.
2. Migrate only the findings the user chose, one at a time, and only after `plan --fix ID --approve migration`, which needs the user's explicit approval of that finding's compatibility impact.
3. Never pick an algorithm, parameter set, library or runtime capability from memory. Targets come from `plan`; runtime support comes from the probe.
4. Change only the files the plan lists. Edit a test only if the user approved that file (`--allow-file`). Anything else gets reverted.
5. Never add or upgrade a dependency or runtime as part of a migration. If the plan says blocked, report what would need to change.
6. Never read, print, move, rotate or regenerate private keys, certificates or other key material.
7. Never skip, delete or loosen a test. A test that fails after a change means the change is reverted.
8. Keep existing data usable. When the compatibility note applies (stored hashes, ciphertexts, tokens, other parties), read the old form and write the new one; never break them silently.
9. Never say "quantum-safe", "compliant" or "no vulnerable cryptography". Say what was found, what was migrated, and what the scan could not see.

## Modes

- **Question** ("do we use RSA?", "are we affected by this advisory?", "where is SHA-1 / P-256 / TLS 1.2?"): run `scan` with `--algorithm X` for each algorithm, curve, cipher or TLS version named, and answer from its output, including Not covered. If it says a name is not recognised, say the scan cannot answer for it. Change nothing.
- **Guard** ("does this PR weaken our cryptography?", a CI check): `SWEEP scan --repo <repo> --base <ref>` (for example `origin/main`). Exit 1 means a regression: report each one (new finding, downgrade, post-quantum use removed, file no longer inspectable) and the warnings. Change nothing.
- **Migrate** ("start our PQC migration", "remove SHA-1"): follow the workflow below.

## Setup

`SWEEP` below means `python3 <skill-dir>/scripts/pqc_sweep.py`, where `<skill-dir>` is the directory containing this file. Python 3.9+ only; no network. Use the same absolute project path as `--repo` every time. Output goes to `~/.pqc-sweep/`, never into the project.

## Workflow

1. **Find.** `SWEEP scan --repo <repo>` (add `--exclude '<glob>'` only for paths the user says are not theirs, such as vendored or test fixtures; they are listed under Not covered). Show the status line, the findings table, What NIST says, Reference dates and Not covered. Exit code 2 means INCOMPLETE: name what was not scanned or classified.
   - The federal dates bind federal high value assets and high impact systems. Present them as reference dates unless the user says they apply.
   - If the project declares a runtime version that differs from the local one, ask how production runs it and scan again with `--node-cmd`, `--php-cmd`, `--python-cmd`, `--openssl-cmd` or `--ssh-cmd` (for example `--node-cmd "docker run --rm node:22.11.0 node"`). Web server and SSH config targets need `--openssl-cmd` / `--ssh-cmd` pointing at the server's own OpenSSL or OpenSSH.
2. **Plan.** `SWEEP plan --repo <repo>`. It lists findings in priority order: already disallowed, then key establishment and TLS versions, then signatures, then hashes, MACs and ciphers, each tier with its reason. Keep that order and show each finding with its status, target and compatibility note. For *blocked*, relay what would need to change. For RSA or EC keys whose use is undetermined, ask what the key is for. Then **stop and ask which findings to migrate.**
3. **Baseline.** Before the first change, run the project's tests once and write down which already fail. No test command: say so; never invent one.
4. **For each chosen finding, in the plan's order:**
   1. `SWEEP plan --repo <repo> --fix <ID>` (add `--usage signature|key-establishment` if the user told you). Show the compatibility note and the files it may change. Ask for approval if the user has not approved this exact finding.
   2. `SWEEP plan --repo <repo> --fix <ID> --approve migration` (add `--allow-file <path>` only for a file the user approved, such as a test asserting the old output). It prints the prompt.
   3. Make exactly the change the prompt describes, in the listed files only.
   4. `SWEEP check <ID> --repo <repo>`. It confirms only the listed files changed, the finding is gone, the planned target appears at that call site, and nothing weaker was introduced. It proves the call site changed, not that the new code runs: show the user the diff it prints.
   5. Run the tests and compare with the baseline. Record it: `SWEEP check <ID> --repo <repo> --tests pass` (no new failures), `fail`, or `none` (no tests exist).
   6. **Keep or revert.** If the check or the tests fail: `SWEEP revert <ID> --repo <repo> --reason "<why>"`, undo anything it lists as outside the plan, report why, and move on.
5. **Report.** `SWEEP report --repo <repo>` and relay it, including what the scan could not see and the blocked-findings table (what would unblock each; owner, interim mitigation and recheck date are left for the team).

## Reading the output

| Plan status | Meaning | What to do |
| --- | --- | --- |
| needs your approval | A migration target exists and the runtime supports it; it changes behaviour others may rely on | Show the compatibility note; apply only after explicit approval |
| blocked | Usage or key type unknown, algorithm chosen at run time, or the runtime lacks support (or was not probed) | Report the reason and what would need to change |
| inventory only | Certificates and keys (replaced through the PKI, never edited here), and decryption of data protected earlier | Report it, with the expiry note if any |

| Class | Meaning |
| --- | --- |
| quantum-vulnerable | RSA, ECDSA, EdDSA, ECDH, DH: deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| disallowed / deprecated | NIST status for that algorithm (SP 800-131A Rev. 3 rows are a draft and say so) |
| not-approved | Not listed as NIST-approved in IR 8547 (MD5, DES, RC4, ChaCha20 and others) |
| not-tls13 | Allows TLS below 1.3 |
| legacy-use | Decrypting data protected earlier with TDEA or ECB: allowed until that data is re-encrypted |
| review | No NIST status can be cited (key type set elsewhere, algorithm chosen at run time): a person decides |

`check` statuses: `migrated` requires scope, rescan and `--tests pass`. `awaiting_tests` means record the test result next. `applied_untested` means it passed but the project has no tests; say so. `out_of_scope`, `not_removed`, `exclusions_changed` (an OpenSSH `-` list lost other exclusions), `list_changed` (an OpenSSH list is not the old one minus the one algorithm), `too_broad` (removed more than the one planned use), `no_target` (the target does not appear at that call site, used the same way, with the planned parameters), `rescan_incomplete`, `file_deleted`, `key_material` and `unsafe_path` (a planned file now holds key material or is a symlink; nothing is printed), `introduced` and `tests_failed` mean revert. `not_applied` means no listed file changed yet.

Approved and post-quantum uses (SHA-256, AES, ML-KEM, ML-DSA, hybrid TLS groups) are listed under Inventory so the team can answer "where do we use X" when a new weakness is disclosed.

Sources with quoted text, and what the patterns cover: [references/sources.md](references/sources.md), [references/coverage.md](references/coverage.md).
