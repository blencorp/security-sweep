"""Signing setups: where the project signs artifacts, commits or releases,
and which SSH host keys a server config points at.

Inventory only. The key a signing step uses lives outside the repository
(a KMS, a CI secret, a keyless identity), so its algorithm is not known here
and nothing is classified: each entry says what to check. Private keys are
never opened and no signing tool is run."""

import json
import os
import re

CI_FILES = re.compile(r"(?:^|/)(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|"
                      r"azure-pipelines\.ya?ml|Jenkinsfile|bitbucket-pipelines\.ya?ml|\.buildkite/[^/]+\.ya?ml)$")
RELEASE_FILES = re.compile(r"(?:^|/)\.?goreleaser\.ya?ml$")

# (tool, regex) for a signing step in a CI or release file.
_CI = [
    ("cosign", re.compile(r"\bcosign\s+(?:sign|sign-blob|attest)\b|sigstore/cosign-installer")),
    ("sigstore", re.compile(r"sigstore/gh-action-sigstore-python|actions/attest-build-provenance|\bslsa-github-generator\b")),
    # The evidence is only the tool, never the arguments around it (a literal
    # --passphrase or token): the flag that makes it a signing step is looked
    # at ahead, not matched.
    ("gpg", re.compile(r"\bgpg2?\b(?=[^\n]*--(?:detach-sign|clearsign|sign)\b)|crazy-max/ghaction-import-gpg")),
    ("codesign", re.compile(r"\bcodesign\b(?=[^\n]*(?:--sign|-s)\b)")),
    ("signtool", re.compile(r"\bsigntool(?:\.exe)?\s+sign\b")),
    ("jarsigner", re.compile(r"\bjarsigner\b")),
    ("npm provenance", re.compile(r"\bnpm\s+publish\b(?=[^\n]*--provenance\b)")),
    ("notation", re.compile(r"\bnotation\s+sign\b")),
    ("git signing", re.compile(r"\bgit\b(?=[^\n]*\scommit\b[^\n]*\s(?:-S|--gpg-sign))|"
                               r"\bgit\b(?=[^\n]*\stag\b[^\n]*\s(?:-[sS]|--sign|--local-user)\b)|"
                               r"\b(?:commit|tag)\.gpg[Ss]ign\b|\bgpg\.format\b|\buser\.signingkey\b")),
]
# A git config kept in the repository.
GIT_CONFIGS = (".gitconfig", ".git-config", "gitconfig")
_RELEASE = [("goreleaser signs", re.compile(r"^\s*(?:signs|docker_signs)\s*:", re.M))]
_HOSTKEY = re.compile(r"^[ \t]*HostKey(?:[ \t]*=[ \t]*|[ \t]+)(\S+)", re.M | re.I)
_HOSTCERT = re.compile(r"^[ \t]*HostCertificate(?:[ \t]*=[ \t]*|[ \t]+)(\S+)", re.M | re.I)

NOTE = ("The signing key is set outside the repository, so its algorithm is not known here. Check whether it can move "
        "to ML-DSA or SLH-DSA, and plan the rollover with every verifier.")
HOSTKEY_NOTE = ("A host key the server signs with. The key file is not read; its type decides what HostKeyAlgorithms can "
                "offer. OpenSSH has no post-quantum host key type yet.")


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_text(rel, text, ssh_server=False):
    """-> [{"tool", "file", "line", "evidence", "note"}]"""
    out = []
    if CI_FILES.search(rel):
        for tool, rx in _CI:
            seen = set()  # one entry per tool and line, however many times the tool is named on it
            for m in rx.finditer(text):
                line = _line(text, m.start())
                if (line, m.group(0)) in seen:
                    continue
                seen.add((line, m.group(0)))
                out.append({"tool": tool, "file": rel, "line": line,
                            "evidence": m.group(0).strip()[:80], "note": NOTE})
    if RELEASE_FILES.search(rel):
        for tool, rx in _RELEASE:
            for m in rx.finditer(text):
                out.append({"tool": tool, "file": rel, "line": _line(text, m.start()),
                            "evidence": m.group(0).strip()[:80], "note": NOTE})
    if os.path.basename(rel).lower() in GIT_CONFIGS:
        # [commit]/[tag] gpgsign = true, [gpg] format, [user] signingkey.
        section = ""
        for i, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].split(";", 1)[0].strip()
            sm = re.match(r"^\[\s*([\w.-]+)", line)
            if sm:
                section = sm.group(1).lower()
                continue
            km = re.match(r"^([\w.-]+)\s*=\s*(.*)$", line)
            if not km:
                continue
            key, val = km.group(1).lower(), km.group(2).strip().strip('"').lower()
            if (section in ("commit", "tag") and key == "gpgsign" and val in ("true", "yes", "on", "1")) or \
                    (section == "gpg" and key == "format" and val in ("openpgp", "ssh", "x509")) or \
                    (section == "user" and key == "signingkey"):
                out.append({"tool": "git signing", "file": rel, "line": i, "evidence": ("[%s] %s" % (section, raw.strip()))[:80],
                            "note": NOTE})
    if os.path.basename(rel) == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        pc = data.get("publishConfig") if isinstance(data, dict) else None
        if isinstance(pc, dict) and pc.get("provenance") is True:
            m = re.search(r'"provenance"\s*:\s*true', text)
            out.append({"tool": "npm provenance", "file": rel, "line": _line(text, m.start()) if m else 1,
                        "evidence": "publishConfig.provenance: true", "note": NOTE})
    if os.path.basename(rel) == ".npmrc":
        for m in re.finditer(r"^\s*provenance\s*=\s*true\b", text, re.M):
            out.append({"tool": "npm provenance", "file": rel, "line": _line(text, m.start()),
                        "evidence": m.group(0).strip(), "note": NOTE})
    if ssh_server:
        for rx, what in ((_HOSTKEY, "HostKey"), (_HOSTCERT, "HostCertificate")):
            for m in rx.finditer(text):
                out.append({"tool": "sshd " + what, "file": rel, "line": _line(text, m.start()),
                            "evidence": "%s %s (path only, not read)" % (what, m.group(1)), "note": HOSTKEY_NOTE})
    out.sort(key=lambda x: (x["file"], x["line"], x["tool"]))
    return out
