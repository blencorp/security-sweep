"""pqc-sweep check / revert.

check: since plan --fix, the project may have changed only in the planned
files; the targeted finding must be gone from them, and no new finding that
needs attention may appear in them. 'migrated' needs all of that plus a
recorded passing test run.

revert: restore the planned files to their plan-time content. Refused when
a fix kept later changed the same files, because restoring would undo it."""

import os
import re
import shutil
import tempfile
from collections import Counter

from . import inventory, plan, rules, snapshot, state


def _load(run_dir, scan, fid):
    f = plan.find(scan, fid)
    d = plan.fix_dir(run_dir, f)
    path = os.path.join(d, "plan.json")
    if not os.path.exists(path):
        raise ValueError("no approved plan for %s; run plan --fix %s --approve migration first" % (fid, fid))
    return d, state.read_json(path)


def _results(d):
    path = os.path.join(d, "result.json")
    return state.read_json(path) if os.path.exists(path) else {}


def all_fixes(run_dir):
    base = os.path.join(run_dir, "fixes")
    out = []
    if not os.path.isdir(base):
        return out
    for name in sorted(os.listdir(base)):
        d = os.path.join(base, name)
        if os.path.exists(os.path.join(d, "plan.json")):
            out.append((d, state.read_json(os.path.join(d, "plan.json")), _results(d)))
    return out


def _kept_after(run_dir, rec):
    """{path: hash} of files left by fixes kept after this plan was made, as
    their checks recorded them (latest check wins)."""
    out = {}
    if not run_dir:
        return out
    for _, orec, ores in sorted(all_fixes(run_dir), key=lambda t: t[2].get("seq", 0)):
        if ores.get("kept") and ores.get("seq", 0) > rec["seq"] and ores.get("checked_snapshot"):
            for rel in orec["plan"]["footprint"]:
                out[rel] = ores["checked_snapshot"].get(rel)
    return out


def scope(repo, rec, run_dir=None):
    """Changes since plan time inside and outside the plan. A file that a fix
    kept after this plan left exactly as its check recorded is not counted
    as outside: approving two plans before applying either is allowed."""
    allowed = set(rec["plan"]["footprint"])
    now = snapshot.take(repo)
    changes = snapshot.compare(rec["snapshot"], now)
    later = _kept_after(run_dir, rec)
    inside = [c for c in changes if c["path"] in allowed]
    outside = [c for c in changes if c["path"] not in allowed
               and not (c["path"] in later and now.get(c["path"]) == later[c["path"]])]
    return inside, outside


def _later_kept(run_dir, d, rec):
    """Kept fixes checked after this one was planned that changed the same files."""
    mine = set(rec["plan"]["footprint"])
    return [(od, orec, ores) for od, orec, ores in all_fixes(run_dir)
            if od != d and ores.get("kept") and ores.get("seq", 0) > rec["seq"]
            and mine & set(orec["plan"]["footprint"])]


def check(repo, run_dir, scan, fid, tests=None):
    d, rec = _load(run_dir, scan, fid)
    p = rec["plan"]
    prior = _results(d)
    later = _later_kept(run_dir, d, rec)
    current = {od: ores for od, _, ores in with_staleness(repo, all_fixes(run_dir))}.get(d, {})
    if not prior.get("kept") and later:
        raise ValueError("%s changed %s after this plan for %s was made. Undo your edits for %s, run plan --fix %s "
                         "--approve migration again, and re-apply." % (later[0][1]["plan"]["id"],
                         ", ".join(sorted(set(p["footprint"]) & set(later[0][1]["plan"]["footprint"]))),
                         p["id"], p["id"], p["id"]))
    if prior.get("kept") and later and not current.get("stale"):
        raise ValueError("%s was kept, and %s changed the same file(s) after it. Re-checking %s now would count that "
                         "change against it; its recorded result stands." % (p["id"], later[0][1]["plan"]["id"], p["id"]))
    unsafe = _unsafe_paths(repo, p["footprint"])
    keyed = unsafe or _keyed(repo, p["footprint"])
    if keyed:
        res = {"id": p["id"], "key": p["key"], "status": "unsafe_path" if unsafe else "key_material", "tests": tests,
               "changed": [], "outside": [], "introduced": [], "now_uses": [], "key_material": keyed,
               "seq": state.next_seq(run_dir), "kept": False}
        state.write_json(os.path.join(d, "result.json"), res)
        return res
    inside, outside = scope(repo, rec, run_dir)
    deleted = [c["path"] for c in inside if c["change"] == "deleted"]
    after, rescan_warnings = inventory.rescan_files(repo, p["footprint"], with_warnings=True)
    before = Counter(rec["before_counts"])
    now = Counter(x["key"] for x in after)
    target_delta = before[p["key"]] - now[p["key"]]
    others_gone = sorted(k for k in before if k != p["key"] and now[k] < before[k])
    attention = {x["key"]: x for x in after if rules.needs_attention(x["class"])}
    # Reading old data with the old algorithm (legacy use) is part of a
    # read-old / write-new migration, not a new weakness.
    introduced = [attention[k] for k in (now - before) if k in attention
                  and not (attention[k]["class"] == "legacy-use" and attention[k]["algorithm"] == p["algorithm"])]
    added_inventory = [x for x in after if not rules.needs_attention(x["class"]) and (now - before)[x["key"]] > 0]
    if rec["finding"].get("pattern") in ("ssh-member", "ssh-sha1"):
        others_gone, introduced = _repreferred(rec, after, others_gone, introduced)
    if rec["finding"].get("source") == "ssh-config":
        # Reordering a list can turn the old preferred entry into a fallback
        # that is a finding of its own: it was already there, so not new.
        f0 = rec["finding"]
        listed = {n.lower() for n in (f0.get("list") or [m["name"] for m in f0.get("members") or []])}
        introduced = [x for x in introduced if not (x["pattern"] in ("ssh-member", "ssh-sha1") and _near(rec, x, repo)
                                                    and (x.get("member") or "").lower() in listed)]
    exclusions_ok = rec["finding"].get("pattern") != "ssh-kex-removed" or _exclusions_kept(repo, rec, d)
    list_ok = rec["finding"].get("pattern") not in ("ssh-member", "ssh-sha1") or _member_removed(repo, rec, d)

    if tests is None:
        tests = prior.get("tests") if prior.get("checked_snapshot") == snapshot.take(repo) else None

    gained = now - before
    target_seen = sorted({x["algorithm"] for x in _targets_at_site(repo, rec, after, gained)})
    if outside:
        status = "out_of_scope"
    elif not inside:
        status = "not_applied"
    elif deleted:
        status = "file_deleted"
    elif rescan_warnings:
        status = "rescan_incomplete"
    elif target_delta < 1:
        status = "not_removed"
    elif target_delta > 1 or others_gone:
        status = "too_broad"
    elif introduced:
        status = "introduced"
    elif not exclusions_ok:
        status = "exclusions_changed"
    elif not list_ok:
        status = "list_changed"
    elif p.get("target_algorithms") and not target_seen:
        status = "no_target"
    elif tests is None:
        status = "awaiting_tests"
    elif tests == "fail":
        status = "tests_failed"
    elif tests == "none":
        status = "applied_untested"
    else:
        status = "migrated"
    res = {"id": p["id"], "key": p["key"], "status": status, "tests": tests,
           "changed": [c["path"] for c in inside], "outside": outside,
           "introduced": [{"algorithm": x["algorithm"], "file": x["file"], "line": x["line"], "evidence": x["evidence"]}
                          for x in introduced],
           "now_uses": sorted({x["algorithm"] for x in added_inventory}),
           "rescan_warnings": rescan_warnings, "target_seen": target_seen,
           "also_removed": others_gone + ([p["key"]] * (target_delta - 1) if target_delta > 1 else []),
           "seq": state.next_seq(run_dir), "checked_snapshot": snapshot.take(repo),
           "kept": status in ("migrated", "applied_untested")}
    state.write_json(os.path.join(d, "result.json"), res)
    return res


def _targets_at_site(repo, rec, after, gained):
    """Gained uses of the planned target at the changed call site: same file,
    same usage, a compatible call pattern, within a few lines of the original
    (allowing for lines the change added), with the target's parameters.
    This proves the call site changed, not that the new code runs: the tests
    and the diff decide that."""
    p, f = rec["plan"], rec["finding"]
    want = set(p.get("target_algorithms") or [])
    tok_re = re.compile(p["target_token"]) if p.get("target_token") else None
    group = next((g for g in plan.SITE_GROUPS if f["pattern"] in g), {f["pattern"]})
    any_pattern = p["usage"] in ("key-establishment", "signature")
    path = os.path.join(repo, f["file"])
    try:
        with open(path, "rb") as fh:
            grown = max(0, fh.read().count(b"\n") - (rec.get("line_counts") or {}).get(f["file"], 0))
    except OSError:
        grown = 0
    out = []
    for x in after:
        if x["algorithm"] not in want or gained[x["key"]] <= 0 or x["file"] != f["file"]:
            continue
        if x["usage"] != p["usage"]:
            continue
        if not any_pattern and x["pattern"] not in group:
            continue
        if not (f["line"] - 3 <= x["line"] <= f["line"] + 3 + grown):
            continue
        if tok_re and not (x.get("token") and tok_re.search(x["token"])):
            # node-forge takes the AES key size from the key: 'AES-GCM'.
            # These APIs take the AES size from the key, so the token is 'aes-gcm'.
            if not (x["pattern"] in ("forge-cipher", "py-cipher", "py-aead", "pycryptodome-cipher")
                    and re.match(r"(?i)^aes-gcm$", x.get("token") or "")):
                continue
        out.append(x)
    return out


_SSH_DIRECTIVES = ("ssh-kex", "ssh-sig", "ssh-cipher", "ssh-mac", "ssh-kex-added", "ssh-sig-added", "ssh-cipher-added",
                   "ssh-mac-added")


def _near(rec, x, repo):
    f = rec["finding"]
    try:
        with open(os.path.join(repo, f["file"]), "rb") as fh:
            grown = max(0, fh.read().count(b"\n") - (rec.get("line_counts") or {}).get(f["file"], 0))
    except OSError:
        grown = 0
    return x["file"] == f["file"] and f["line"] - 3 <= x["line"] <= f["line"] + 3 + grown


def _repreferred(rec, after, others_gone, introduced):
    """Removing one member of an OpenSSH list can change which member is
    preferred, which changes that directive's finding. That is part of the
    planned change when the newly preferred algorithm was already in the list;
    anything else still counts."""
    f = rec["finding"]
    listed = {n.lower() for n in f.get("list") or []} - {(f.get("member") or "").lower()}
    kw = (f.get("keyword") or "").lower()
    now_dirs = [x for x in after if x["pattern"] in _SSH_DIRECTIVES and x["file"] == f["file"]
                and (x.get("preferred") or "").lower() in listed and x["evidence"].lower().startswith(kw + " ")]
    member = (f.get("member") or "").lower()
    # Only this directive's own finding may go (its preferred entry changed,
    # or it held only this member); _member_removed checks the list itself.
    d = f.get("directive") or [None, None, None]
    own = "|".join((d[0] or "", f["file"], d[1] or "", d[2] or ""))

    def same_member(k):
        # The member's other finding (its own class, or its SHA-1) goes with it.
        pid, rel, _, ev = k.split("|", 3)
        ev = ev.lower()
        return pid in ("ssh-member", "ssh-sha1") and rel == f["file"] and \
            (ev.endswith(" ... " + member) or ev.endswith(" ... " + member + " (sha-1)"))
    gone = [k for k in others_gone if k != own and not same_member(k)]
    keep = [x for x in introduced if not (x["pattern"] in _SSH_DIRECTIVES and x in now_dirs)]
    return gone, keep


def _line_edit(d, repo, rec):
    """How the planned file changed against its plan-time copy, when the
    change is confined to the finding's line: ("deleted", None) or
    ("replaced", new_line). None when any other line changed (added, removed
    or edited), however harmless it looks."""
    import difflib
    f = rec["finding"]
    try:
        with open(os.path.join(d, "before", f["file"]), encoding="utf-8", errors="replace") as fh:
            old = fh.read().splitlines()
        with open(os.path.join(repo, f["file"]), encoding="utf-8", errors="replace") as fh:
            new = fh.read().splitlines()
    except OSError:
        return None
    i = f["line"] - 1
    ops = [op for op in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes() if op[0] != "equal"]
    if len(ops) != 1:
        return None
    tag, i1, i2, j1, j2 = ops[0]
    if tag == "delete" and (i1, i2) == (i, i + 1):
        return "deleted", None
    if tag == "replace" and (i1, i2) == (i, i + 1) and j2 - j1 == 1:
        return "replaced", new[j1]
    return None


def _parse_directive(line):
    from . import configs
    m = configs._SSH_LIST.match(line + "\n")
    return (m.group(1).lower(), m.group(2).strip('"')) if m else None


def _member_removed(repo, rec, d):
    """Removing one member of an OpenSSH list must change only that line, to
    exactly the other members in order with the same operator; with no
    members left, the directive line goes (OpenSSH's default applies)."""
    f = rec["finding"]
    member = (f.get("member") or "").lower()
    rest = [n for n in f.get("list") or [] if n.lower() != member]
    edit = _line_edit(d, repo, rec)
    if not edit:
        return False
    if not rest:
        return edit[0] == "deleted"
    return edit[0] == "replaced" and _parse_directive(edit[1]) == (
        (f.get("keyword") or "").lower(), (f.get("operator") or "") + ",".join(rest))


def _exclusions_kept(repo, rec, d):
    """Taking mlkem* out of a KexAlgorithms '-' list must change only that
    line, keeping every other exclusion; with nothing else excluded, the
    line goes (an empty list, or a new exclusion, is not the planned fix)."""
    f = rec["finding"]
    kept = [n.lower() for n in f.get("kept_exclusions") or []]
    edit = _line_edit(d, repo, rec)
    if not edit:
        return False
    if not kept:
        return edit[0] == "deleted"
    parsed = edit[0] == "replaced" and _parse_directive(edit[1])
    return bool(parsed) and parsed[0] == "kexalgorithms" and parsed[1].startswith("-") and \
        sorted(n.lower() for n in parsed[1][1:].split(",") if n) == sorted(kept)


def _unsafe_paths(repo, rels):
    """Planned files that are now a symlink, or sit under one: check must not
    follow them to content outside the plan."""
    out = []
    for rel in rels:
        cur = repo
        for part in rel.split("/"):
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                out.append("%s is or passes through a symlink" % rel)
                break
    return out


def _keyed(repo, rels):
    out = []
    for rel in rels:
        path = os.path.join(repo, rel)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        r = plan.key_material_reason(path)
        if r:
            out.append("%s %s" % (rel, r))
    return out


def diff(repo, run_dir, scan, fid):
    """Unified diff of the planned files against their plan-time copies.
    Never prints a file that now holds key material or binary content."""
    import difflib
    d, rec = _load(run_dir, scan, fid)
    if _unsafe_paths(repo, rec["plan"]["footprint"]) or _keyed(repo, rec["plan"]["footprint"]):
        return "  (diff withheld: a planned file is now a symlink, or holds key material or binary content)"
    chunks = []
    for rel in rec["plan"]["footprint"]:
        old_p, new_p = os.path.join(d, "before", rel), os.path.join(repo, rel)
        old = open(old_p, encoding="utf-8", errors="replace").read().splitlines(True) if os.path.exists(old_p) else []
        new = open(new_p, encoding="utf-8", errors="replace").read().splitlines(True) \
            if os.path.isfile(new_p) and not os.path.islink(new_p) else []
        chunks.extend(difflib.unified_diff(old, new, "a/" + rel, "b/" + rel))
    return "".join(chunks)


def _check_inside(repo, rel):
    """Refuse to write through a directory that is now a symlink, wherever it
    points: a substituted directory would redirect the write to another file.
    Returns parent directories that are missing (removed since planning)."""
    cur, missing = repo, []
    for part in os.path.dirname(rel).split("/") if os.path.dirname(rel) else []:
        cur = os.path.join(cur, part)
        if os.path.islink(cur) or (os.path.lexists(cur) and not os.path.isdir(cur)):
            raise ValueError("%s: %s is now a symlink or not a directory; nothing was restored. Restore by hand"
                             % (rel, os.path.relpath(cur, repo)))
        if not os.path.lexists(cur):
            missing.append(cur)
    return missing


def _restore(repo, d, rec, restored, removed):
    p = rec["plan"]
    for rel in p["footprint"]:
        src = os.path.join(d, "before", rel)
        dst = os.path.join(repo, rel)
        if os.path.exists(src):
            # Write a new, exclusively created temporary file in the same
            # directory and rename it over the entry: a symlink put in place
            # since planning is replaced, never followed, and no existing file
            # is reused. The plan-time permissions are restored.
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dst), prefix=".pqc-sweep-")
            try:
                with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
                    shutil.copyfileobj(inp, out)
                mode = (rec.get("modes") or {}).get(rel)
                if mode is not None:
                    os.chmod(tmp, mode)
                os.replace(tmp, dst)
            except BaseException:
                if os.path.lexists(tmp):
                    os.unlink(tmp)
                raise
            restored.append(rel)
        elif os.path.lexists(dst):
            os.unlink(dst)
            removed.append(rel)


def revert(repo, run_dir, scan, fid, reason=""):
    d, rec = _load(run_dir, scan, fid)
    p = rec["plan"]
    mine = set(p["footprint"])
    for od, orec, ores in all_fixes(run_dir):
        if od == d or not ores.get("kept"):
            continue
        if ores.get("seq", 0) > rec["seq"] and mine & set(orec["plan"]["footprint"]):
            raise ValueError("%s was kept after %s was planned and changed the same file(s); restoring would undo it. "
                             "Undo %s by hand (for example with git) instead." % (orec["plan"]["id"], p["id"], p["id"]))
    missing = []
    for rel in p["footprint"]:
        missing += _check_inside(repo, rel)   # all paths first: refuse before writing anything
    for dpath in sorted(set(missing)):
        os.makedirs(dpath, exist_ok=True)     # recreate directories removed since planning
    restored, removed = [], []
    try:
        _restore(repo, d, rec, restored, removed)
    except OSError as e:
        res = dict(_results(d))
        res.update({"id": p["id"], "key": p["key"], "status": "revert_partial", "kept": False, "restored": restored,
                    "removed": removed, "error": str(e), "seq": state.next_seq(run_dir)})
        state.write_json(os.path.join(d, "result.json"), res)
        raise ValueError("revert stopped: %s. Restored so far: %s. The plan-time copies are in %s"
                         % (e, ", ".join(restored) or "nothing", os.path.join(d, "before")))
    _, outside = scope(repo, rec, run_dir)
    manual = []
    for c in outside:
        if c["change"] == "added":
            manual.append({"path": c["path"], "how": "delete it (it did not exist at plan time)"})
        elif snapshot.git_tracked(repo, c["path"]):
            manual.append({"path": c["path"], "how": "git checkout -- %s   (if it had no uncommitted changes before)" % c["path"]})
        else:
            manual.append({"path": c["path"], "how": "restore it by hand"})
    res = dict(_results(d))
    res.update({"id": p["id"], "key": p["key"], "status": "reverted", "reason": reason, "kept": False,
                "restored": restored, "removed": removed, "manual": manual, "seq": state.next_seq(run_dir)})
    state.write_json(os.path.join(d, "result.json"), res)
    return res


def with_staleness(repo, fixes):
    """Mark a kept result stale when its planned files changed after the
    check, except by later kept fixes in a clean chain (each one planned from
    the content the previous check left): a past 'migrated' must not describe
    the project as it is now, but migrating two findings in one file is
    normal."""
    kept = sorted(((r.get("seq", 0), rec, r) for _, rec, r in fixes if r.get("kept") and r.get("checked_snapshot")),
                  key=lambda t: t[0])
    out = []
    for d, rec, res in fixes:
        res = dict(res)
        snap = res.get("checked_snapshot")
        if res.get("kept") and snap is not None:
            for rel in rec["plan"]["footprint"]:
                expect = snap.get(rel)
                for seq, orec, ores in kept:
                    if seq <= res.get("seq", 0) or rel not in orec["plan"]["footprint"]:
                        continue
                    if orec["snapshot"].get(rel) != expect:
                        break
                    expect = ores["checked_snapshot"].get(rel)
                path = os.path.join(repo, rel)
                now = snapshot.sha256(path) if os.path.isfile(path) and not os.path.islink(path) else None
                if now != expect:
                    res["stale"] = True
                    break
        out.append((d, rec, res))
    return out
