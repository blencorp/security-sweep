"""Command implementations behind pqc_sweep.py."""

import json
import os
import shlex
import sys

from . import fix, guard, inventory, plan, report, state

SCRIPT = "pqc_sweep.py"


def _print(text):
    sys.stdout.write(text if text.endswith("\n") else text + "\n")


def dispatch(args):
    try:
        return globals()["cmd_" + args.command](args)
    except (ValueError, OSError) as e:
        sys.stderr.write("error: %s\n" % e)
        return 3


def _repo(args):
    repo = os.path.realpath(args.repo)
    if not os.path.isdir(repo):
        raise ValueError("not a directory: %s" % args.repo)
    return repo


def _load_scan(repo, out):
    path = os.path.join(out, "scan.json")
    if not os.path.exists(path):
        raise ValueError("no scan for %s; run scan first" % repo)
    return state.read_json(path)


def cmd_scan(args):
    repo = _repo(args)
    if args.strict_incomplete and not args.base:
        raise ValueError("--strict-incomplete only applies with --base")
    out = state.run_dir(repo, args.out)
    state.check_outside(repo, out)
    result = inventory.run(repo, args.node_cmd, args.php_cmd, args.openssl_cmd, args.exclude, ssh_cmd=args.ssh_cmd,
                           python_cmd=args.python_cmd)
    state.write_json(os.path.join(out, "scan.json"), result)
    shown = inventory.select(result, args.algorithm)
    md = report.scan_markdown(shown)
    state.write_text(os.path.join(out, "inventory.md"), report.scan_markdown(result))
    cmp = None
    if args.base:
        cmp = guard.compare(guard.scan_base(repo, args.base, args.exclude), result, args.strict_incomplete)
        shown = dict(shown, comparison=cmp)
        md = md.rstrip("\n") + "\n\n" + guard.markdown(cmp)
    if args.json:
        _print(json.dumps(shown, indent=2))
    else:
        _print(md)
        _print("Run directory: %s" % out)
    if cmp is not None:
        return 1 if cmp["regressions"] else 0
    return 2 if result["status"] == "INCOMPLETE" else 0


def cmd_plan(args):
    repo = _repo(args)
    out = state.run_dir(repo, args.out)
    scan = _load_scan(repo, out)
    if not args.fix:
        plans = plan.plan_all(inventory.select(scan, args.algorithm))
        if args.json:
            _print(json.dumps(plans, indent=2))
        else:
            _print(report.plan_markdown(plans))
        return 0
    p, d = plan.prepare(repo, out, scan, args.fix, usage=args.usage, approve=args.approve == "migration",
                        allow_files=args.allow_file)
    if args.json:
        _print(json.dumps(p, indent=2))
        return 0
    if d:
        _print(plan.prompt(repo, p, SCRIPT))
        return 0
    _print(report.plan_markdown([p]))
    if p["status"] != "needs your approval":
        return 0
    if not d:
        _print("Ask the user. If they approve this migration, run:\n  %s plan --repo %s --fix %s --approve migration%s%s"
               % (SCRIPT, shlex.quote(repo), p["id"], (" --usage " + args.usage) if args.usage else "",
                  "".join(" --allow-file " + shlex.quote(a) for a in args.allow_file)))
    return 0


def cmd_check(args):
    repo = _repo(args)
    out = state.run_dir(repo, args.out)
    res = fix.check(repo, out, _load_scan(repo, out), args.fix, args.tests)
    if args.json:
        _print(json.dumps({k: v for k, v in res.items() if k != "checked_snapshot"}, indent=2))
    else:
        msg = {
            "migrated": "migrated: scope, rescan and tests passed",
            "applied_untested": "applied, untested: scope and rescan passed; the project has no tests",
            "awaiting_tests": "scope and rescan passed; run the tests, then: check %s --tests pass|fail|none" % res["id"],
            "tests_failed": "tests failed: revert this change",
            "out_of_scope": "files outside the plan changed: revert",
            "not_applied": "no planned file changed yet",
            "not_removed": "the finding is still there: the change did not remove it",
            "introduced": "the change added a use that needs attention: revert",
            "too_broad": "the change removed more than this one use: revert and change only the planned use",
            "no_target": "the old use is gone but the planned target does not appear at that call site, used the same way, "
                         "with the planned parameters: revert (removing or moving code is not a migration)",
            "file_deleted": "a planned file was deleted: removing code is not a migration; revert",
            "unsafe_path": "a planned file is now a symlink or under one: revert; nothing was rescanned or printed",
            "key_material": "a planned file now holds key material or binary content: revert; nothing was rescanned or printed",
            "list_changed": "the OpenSSH list is not the old list minus that one algorithm: revert and remove only it",
            "exclusions_changed": "the '-' list lost or changed other exclusions besides mlkem*: revert and remove only mlkem*",
            "rescan_incomplete": "a planned file could not be fully rescanned, so removal is not proven: revert or fix the file",
        }[res["status"]]
        _print("%s: %s" % (res["id"], msg))
        for c in res.get("outside") or []:
            _print("  outside the plan: %s (%s)" % (c["path"], c["change"]))
        for x in res["introduced"]:
            _print("  introduced: %s at %s:%d `%s`" % (x["algorithm"], x["file"], x["line"], x["evidence"]))
        for w in res.get("key_material") or []:
            _print("  %s" % w)
        for w in res.get("rescan_warnings") or []:
            _print("  rescan: %s" % w)
        for k in res.get("also_removed") or []:
            _print("  also removed: %s" % k.split("|", 3)[3])
        if res["now_uses"]:
            _print("  now uses: %s" % ", ".join(res["now_uses"]))
        if res["status"] in ("migrated", "applied_untested", "awaiting_tests"):
            _print("  This proves the call site changed, not that the new code runs. Show the user this diff:\n")
            _print(fix.diff(repo, out, _load_scan(repo, out), args.fix) or "  (no textual change)")
    return 0 if res["status"] in ("migrated", "applied_untested", "awaiting_tests") else 1


def cmd_revert(args):
    repo = _repo(args)
    out = state.run_dir(repo, args.out)
    res = fix.revert(repo, out, _load_scan(repo, out), args.fix, args.reason)
    _print("%s: reverted. Restored: %s%s" % (res["id"], ", ".join(res["restored"]) or "nothing",
                                             ("; removed: " + ", ".join(res["removed"])) if res["removed"] else ""))
    for m in res["manual"]:
        _print("  also undo by hand: %s -> %s" % (m["path"], m["how"]))
    return 0


def cmd_report(args):
    repo = _repo(args)
    out = state.run_dir(repo, args.out)
    scan = _load_scan(repo, out)
    fixes = fix.with_staleness(repo, fix.all_fixes(out))
    plans = plan.plan_all(scan)
    if args.json:
        _print(json.dumps({"scan_status": scan["status"], "fixes": [r for _, _, r in fixes],
                           "blocked": report.blocked_rows(plans)}, indent=2))
    else:
        _print(report.final_markdown(scan, fixes, plans))
    return 2 if scan["status"] == "INCOMPLETE" else 0
