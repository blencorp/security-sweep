"""scan --base REF: what a change does to the project's cryptography,
compared with a git revision (for a pull request check in CI).

The base revision is read straight from git objects (`git ls-tree`,
`git cat-file --batch`), in memory: nothing is checked out, written to disk
or run from that revision. Both sides are scanned by this same code with the
same rules.json, so a difference is a difference in the project.

A regression is:
- a new finding that needs attention (including a downgrade, such as TLS 1.3
  only becoming TLS 1.2, and a new use the scan cannot classify);
- a post-quantum or hybrid use that is gone and not replaced by another one
  in the same file and the same kind of call or setting;
- a file the scan can no longer inspect (a new symlink, binary key store,
  oversized or binary file where code or config is expected).
New files in a language the scan does not support are a warning (a
regression with --strict-incomplete). A finding that only moved, to another
line or another file, is not new."""

import re
import shutil
import subprocess
from collections import Counter

from . import inventory, lockfiles, rules

PQ_CLASSES = ("hybrid", "post-quantum")
LOCKFILE_NAMES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock")


class GitSource:
    """A git revision of the project, read from git objects in memory."""

    def __init__(self, repo, ref):
        if not shutil.which("git"):
            raise ValueError("--base needs git on PATH")
        self.repo = repo
        r = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "--quiet", ref + "^{commit}"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode != 0:
            raise ValueError("--base %s is not a commit in %s" % (ref, repo))
        self.commit = r.stdout.decode().strip()
        # The project may be a subdirectory of the repository: paths are
        # relative to it, as in the working-tree scan.
        pr = subprocess.run(["git", "-C", repo, "rev-parse", "--show-prefix"], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
        prefix = pr.stdout.decode("utf-8", "replace").strip() if pr.returncode == 0 else ""
        lt = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "-z", "-l", "--full-tree", self.commit],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if lt.returncode != 0:
            raise ValueError("--base %s: git could not list the files: %s" % (
                ref, lt.stderr.decode("utf-8", "replace").strip() or "exit %d" % lt.returncode))
        self.entries = {}
        for rec in lt.stdout.decode("utf-8", "replace").split("\0"):
            if not rec:
                continue
            meta, path = rec.split("\t", 1)
            if not path.startswith(prefix):
                continue
            mode, typ, sha, size = meta.split()
            self.entries[path[len(prefix):]] = (mode, typ, sha, int(size) if size.isdigit() else 0)
        self._batch = None

    def files(self, exclude=()):
        """Tracked files at the revision, with the scan's own exclusions
        (dependency directories, --exclude globs). Tracked files are scanned
        even when .gitignore matches them, as in the working-tree scan."""
        return [p for p in sorted(self.entries)
                if not any(part in lockfiles.SKIP_DIRS for part in p.split("/")[:-1])
                and not inventory.excluded(p, exclude)]

    def blob(self, rel):
        e = self.entries.get(rel)
        return e[2] if e else None

    def islink(self, rel):
        return self.entries.get(rel, ("",))[0] == "120000"

    def isfile(self, rel):
        e = self.entries.get(rel)
        return bool(e) and e[1] == "blob" and e[0] != "120000"

    def read(self, rel):
        mode, typ, sha, size = self.entries[rel]
        if size > inventory.MAX_BYTES:
            return None, "larger than 2 MB"
        if self._batch is None:
            self._batch = subprocess.Popen(["git", "-C", self.repo, "cat-file", "--batch"], stdin=subprocess.PIPE,
                                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._batch.stdin.write(sha.encode() + b"\n")
        self._batch.stdin.flush()
        header = self._batch.stdout.readline().split()
        if len(header) < 3 or header[1] != b"blob":
            return None, "could not be read from git"
        data = self._batch.stdout.read(int(header[2]))
        self._batch.stdout.read(1)  # trailing newline
        if b"\0" in data[:8192]:
            return None, "binary"
        return data.decode("utf-8", "replace"), None

    def close(self):
        if self._batch:
            self._batch.stdin.close()
            self._batch.wait()
            self._batch.stdout.close()
            self._batch = None


def scan_base(repo, ref, exclude=()):
    src = GitSource(repo, ref)
    try:
        findings, warnings, _, scanned, not_scanned, skipped = inventory.scan_files(src, src.files(exclude))
    finally:
        src.close()
    return {"ref": ref, "commit": src.commit, "records": findings, "not_scanned": not_scanned, "skipped": skipped,
            "blobs": {rel: e[2] for rel, e in src.entries.items()}, "repo": repo}


def _changed(base, rel):
    """Did this change touch rel (new, or different from the base revision)?"""
    if rel not in base.get("blobs", {}):
        return True
    r = subprocess.run(["git", "-C", base["repo"], "hash-object", "--", rel], stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL)
    return r.returncode != 0 or r.stdout.decode().strip() != base["blobs"][rel]


def _brief(f):
    return {"algorithm": f["algorithm"], "class": f["class"], "usage": f["usage"], "file": f["file"],
            "line": f["line"], "evidence": f["evidence"], "pattern": f["pattern"]}


def _gkey(f):
    """A finding's key for comparison. A certificate's evidence carries its
    expiry date, so renewing one (same key, new dates) must not look like a
    new finding."""
    return re.sub(r", expires [^,)]*", "", f["key"])


def _fileless(key):
    pid, _, algo, ev = key.split("|", 3)
    return (pid, algo, ev)


def compare(base, head, strict_incomplete=False):
    """-> {"regressions": [...], "warnings": [...], "moved": n}"""
    head_records = head["findings"] + head["inventory"]
    by_key_head = {}
    for f in head_records:
        by_key_head.setdefault(_gkey(f), f)
    by_key_base = {}
    for f in base["records"]:
        by_key_base.setdefault(_gkey(f), f)
    new = Counter(_gkey(f) for f in head_records) - Counter(_gkey(f) for f in base["records"])
    gone = Counter(_gkey(f) for f in base["records"]) - Counter(_gkey(f) for f in head_records)

    # A record that only moved to another file is not new, as long as it is
    # classified the same there (sshd_config and ssh_config class SHA-1
    # differently).
    moved = 0
    for k in list(new):
        for g in list(gone):
            same = (by_key_head[k]["class"], by_key_head[k]["usage"]) == (by_key_base[g]["class"], by_key_base[g]["usage"])
            if new[k] and gone[g] and same and _fileless(k) == _fileless(g):
                n = min(new[k], gone[g])
                new[k] -= n
                gone[g] -= n
                moved += n
    new, gone = +new, +gone

    regressions, warnings = [], []
    for k in sorted(new):
        f = by_key_head[k]
        if not rules.needs_attention(f["class"]):
            continue
        downgrade = any(by_key_base[g]["file"] == f["file"] and by_key_base[g]["pattern"] == f["pattern"]
                        and not rules.needs_attention(by_key_base[g]["class"]) for g in gone)
        regressions.append(dict(_brief(f), kind="downgrade" if downgrade else "new finding", count=new[k]))
    # Each removed post-quantum use needs its own replacement: one new hybrid
    # group does not excuse two removed ones.
    spare = Counter()
    for k, n in new.items():
        if by_key_head[k]["class"] in PQ_CLASSES:
            spare[(by_key_head[k]["file"], by_key_head[k]["pattern"])] += n
    for g in sorted(gone):
        b = by_key_base[g]
        if b["class"] not in PQ_CLASSES:
            continue
        slot = (b["file"], b["pattern"])
        covered = min(spare[slot], gone[g])
        spare[slot] -= covered
        if gone[g] > covered:
            regressions.append(dict(_brief(b), kind="post-quantum use removed", count=gone[g] - covered))

    # OpenSSH lists: a fallback added behind the same preferred algorithm
    # leaves the directive's finding as it was, so compare members too.
    for k, f in by_key_head.items():
        b = by_key_base.get(k)
        if not b or not f.get("members"):
            continue
        before = {m["name"] for m in b.get("members") or []}
        for m in f["members"]:
            if m["name"] not in before and m["class"] not in PQ_CLASSES + ("approved",):
                warnings.append("%s:%d: %s added to %s as %s" % (f["file"], f["line"], m["name"],
                                                                  f["evidence"].split()[0], m["class"]))

    # A skipped entry may carry a line number ("main.tf:3"): an edit above it
    # moves it, which is not a new file the scan cannot inspect.
    def _skip_key(s):
        return (re.sub(r":\d+$", "", s["path"]), s["reason"])
    base_skipped = Counter(_skip_key(s) for s in base["skipped"])
    for s in head["coverage"]["skipped"]:
        if base_skipped[_skip_key(s)] > 0:
            base_skipped[_skip_key(s)] -= 1
        else:
            regressions.append({"kind": "not inspected", "file": s["path"], "evidence": s["reason"], "line": 0,
                                "algorithm": "-", "class": "-", "usage": "-", "pattern": "-", "count": 1})
    # A lockfile or source file this change touched that can no longer be
    # read fully is a coverage regression; one that was already like that is not.
    for problem in head["coverage"].get("lockfile_problems", []):
        rel = problem.split(":", 1)[0]
        if "no lockfile" in problem:
            # A manifest without a lockfile is a regression only when it is new,
            # or when its lockfile was there at the base revision.
            folder = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
            had_lock = any(folder + n in base.get("blobs", {}) for n in LOCKFILE_NAMES)
            if rel in base.get("blobs", {}) and not had_lock:
                continue
        elif not _changed(base, rel):
            continue
        regressions.append({"kind": "not inspected", "file": rel, "evidence": problem.split(": ", 1)[-1], "line": 0,
                            "algorithm": "-", "class": "-", "usage": "-", "pattern": "-", "count": 1})
    for w in head["coverage"].get("warnings", []):
        if _changed(base, w.split(":", 1)[0]):
            warnings.append(w)
    for lang, n in sorted(head["coverage"]["not_scanned"].items()):
        before = base["not_scanned"].get(lang, 0)
        if n > before:
            msg = "%d more %s file(s) that pqc-sweep does not scan" % (n - before, lang)
            if strict_incomplete:
                regressions.append({"kind": "not scanned", "file": "-", "evidence": msg, "line": 0, "algorithm": "-",
                                    "class": "-", "usage": "-", "pattern": "-", "count": n - before})
            else:
                warnings.append(msg)
    return {"base": base["ref"], "base_commit": base["commit"], "regressions": regressions, "warnings": warnings,
            "moved": moved}


def markdown(cmp):
    out = ["## Compared with %s (%s)" % (cmp["base"], cmp["base_commit"][:12]), ""]
    if not cmp["regressions"]:
        out.append("No regression: nothing new needs attention, no post-quantum use was removed, and nothing became "
                   "uninspectable.")
    else:
        out += ["%d regression(s):" % len(cmp["regressions"]), "", "| Kind | Algorithm | Class | Where | Matched |",
                "| --- | --- | --- | --- | --- |"]
        for r in cmp["regressions"]:
            where = r["file"] + (":%d" % r["line"] if r.get("line") else "")
            out.append("| %s | %s | %s | %s | `%s` |" % (r["kind"], r["algorithm"], r["class"], where,
                                                         r["evidence"].replace("|", "\\|")))
    if cmp["warnings"]:
        out += ["", "Warnings:", ""] + ["- %s" % w for w in cmp["warnings"]]
    if cmp["moved"]:
        out += ["", "%d use(s) only moved to another file." % cmp["moved"]]
    return "\n".join(out) + "\n"
