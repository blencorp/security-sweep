"""Markdown for scan, plan and report."""

import os

from . import rules


def _md(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def _status_line(scan):
    f, inv = scan["findings"], scan["inventory"]
    by = {}
    for x in f:
        by[x["class"]] = by.get(x["class"], 0) + 1
    parts = ", ".join("%d %s" % (by[c], c) for c in rules.ATTENTION if c in by) or "none"
    line = "%d finding(s) need attention (%s); %d approved or post-quantum use(s) inventoried." % (len(f), parts, len(inv))
    if scan["status"] == "INCOMPLETE":
        return "Status: INCOMPLETE. " + line + " Not everything could be checked (see 'Not covered')."
    return "Status: COMPLETE for what this tool covers. " + line


def _where(x):
    return "%s:%d" % (x["file"], x["line"])


def scan_markdown(scan):
    name = os.path.basename(scan["repo"].rstrip("/"))
    out = ["# pqc-sweep inventory: %s" % name, "", _status_line(scan), ""]
    if scan.get("filter"):
        out += ["Filtered to: %s" % ", ".join(scan["filter"]), ""]
        for t in scan.get("filter_unknown") or []:
            out += ["**'%s' is not a name pqc-sweep recognises.** No result for it means nothing: check the spelling "
                    "or search the code by hand." % t, ""]
        for t in scan.get("filter_absent") or []:
            out += ["'%s': no use found in what was scanned. See 'Not covered' for what the scan cannot see." % t, ""]
    f = scan["findings"]
    if f:
        out += ["## Needs attention", "",
                "| ID | Algorithm | Use | Class | Where | Matched |", "| --- | --- | --- | --- | --- | --- |"]
        for x in f:
            out.append("| %s | %s | %s | %s | %s | `%s` |" % (x["id"], _md(x["algorithm"]), x["usage"], x["class"],
                                                             _md(_where(x)), _md(x["evidence"])))
        out.append("")
        algos = {}
        for x in f:
            algos.setdefault(x["algorithm"], x)
        out += ["### What NIST says", "", "| Algorithm | Status | Source |", "| --- | --- | --- |"]
        for a, x in sorted(algos.items()):
            out.append("| %s | %s | %s |" % (_md(a), _md(x["status"]), _md(x["ref"] or "-")))
        out.append("")
        dl = []
        for x in f:
            for d in x.get("deadlines") or []:
                if d not in dl:
                    dl.append(d)
        if dl:
            out += ["### Reference dates", "",
                    "The federal dates bind federal high value assets and high impact systems; they are shown for planning, "
                    "not as this project's obligation.", ""]
            out += ["- %s" % d for d in dl]
            out.append("")
        notes = [x for x in f if x.get("note")]
        for x in notes:
            out.append("- **%s**: %s at %s" % (x["id"], x["note"], _where(x)))
        if notes:
            out.append("")
    if scan["inventory"]:
        out += ["## Inventory: approved and post-quantum", "", "| ID | Algorithm | Use | Where | Matched |",
                "| --- | --- | --- | --- | --- |"]
        for x in scan["inventory"]:
            out.append("| %s | %s | %s | %s | `%s` |" % (x["id"], _md(x["algorithm"]), x["usage"], _md(_where(x)), _md(x["evidence"])))
        out.append("")
    if scan.get("signing"):
        out += ["## Signing setups and host keys (inventory, not findings)", "",
                "Their keys live outside the repository, so their algorithms are not known here: check each one.", "",
                "| Tool | Where | Matched |", "| --- | --- | --- |"]
        for x in scan["signing"]:
            out.append("| %s | %s:%d | `%s` |" % (_md(x["tool"]), _md(x["file"]), x["line"], _md(x["evidence"])))
        out.append("")
    if scan["dependencies"]:
        out += ["## Cryptography libraries in lockfiles (context, not findings)", "", "| Package | Version | Direct | Provides | Lockfile |",
                "| --- | --- | --- | --- | --- |"]
        for d in scan["dependencies"]:
            out.append("| %s | %s | %s | %s | %s |" % (d["name"], d["version"], "yes" if d["direct"] else "unknown" if d["direct"] is None else "no",
                                                       _md(d["provides"]), d["lockfile"]))
        out.append("")
    out += ["## Runtimes", ""]
    decl = scan["runtimes"]["declared"]
    for rt in ("node", "php", "python"):
        for d in decl.get(rt, []):
            out.append("- Declared %s %s in %s%s" % (rt, d["version"], d["source"], "" if d["pinned"] else " (not an exact version)"))
    for rt, pr in sorted((scan["runtimes"]["probes"] or {}).items()):
        if not pr:
            out.append("- %s: not found, not probed" % rt)
        elif pr.get("error"):
            out.append("- %s: probe failed (%s)" % (rt, pr["error"]))
        else:
            caps = ", ".join("%s %s" % (k, "yes" if v else "no") for k, v in sorted((pr.get("caps") or {}).items()))
            where = "local" if pr.get("local", True) else "probed with: " + pr["command"]
            ossl = str(pr.get("openssl") or "")
            ossl = ossl[len("OpenSSL "):] if ossl.startswith("OpenSSL ") else ossl
            extra = (", OpenSSL %s" % ossl) if ossl and rt != "openssl" else ""
            ver = str(pr.get("version") or "").replace("OpenSSL ", "").split(" (")[0]
            out.append("- %s %s (%s%s): %s" % (rt, ver, where, extra, caps))
    out += ["", "## Not covered", ""]
    for r in scan["incomplete"]:
        out.append("- %s" % r)
    for b in scan["blind_spots"]:
        out.append("- %s" % b)
    out += ["", "## Sources", ""]
    for k, s in sorted(scan["sources"].items()):
        out.append("- %s: %s (%s, %s) %s" % (k, s["title"], s["status"], s["date"], s["url"]))
    return "\n".join(out) + "\n"


def plan_markdown(plans):
    out = []
    tiers = rules.load()["priorities"]
    tier = None
    for p in plans:
        if p.get("priority") and p["priority"] != tier and len(plans) > 1:
            tier = p["priority"]
            t = tiers[tier - 1]
            out += ["## %d. %s" % (tier, t["title"]), "", t["why"], ""]
        out.append("%s: %s (%s) at %s:%d [%s]" % (p["id"], p["algorithm"], p["usage"], p["file"], p["line"], p["status"]))
        out.append("  Matched:       %s" % p["evidence"])
        if p.get("target"):
            out.append("  Target:        %s" % p["target"])
        if p.get("readiness") and p["status"] != "blocked":
            out.append("  Runtime:       %s" % p["readiness"]["detail"])
        if p.get("compatibility"):
            out.append("  Compatibility: %s" % p["compatibility"])
        if p.get("why"):
            out.append("  Why:           %s" % p["why"])
        if p.get("footprint") and p["status"] == "needs your approval":
            out.append("  Changes:       %s" % ", ".join(p["footprint"]))
        out.append("")
    if not plans:
        out.append("Nothing to plan: no findings need attention.")
    return "\n".join(out).rstrip() + "\n"


def blocked_rows(plans):
    """Blocked findings with what would unblock each, and empty columns for
    the team to fill in (owner, interim mitigation, recheck date). Nothing
    is stored: the table is regenerated from the scan each time."""
    return [{"id": p["id"], "algorithm": p["algorithm"], "file": p["file"], "line": p["line"], "why": p.get("why", ""),
             "unblock": p.get("unblock", ""), "owner": None, "mitigation": None, "recheck": None}
            for p in plans if p["status"] == "blocked"]


def final_markdown(scan, fixes, plans=()):
    out = ["# pqc-sweep report: %s" % os.path.basename(scan["repo"].rstrip("/")), "", _status_line(scan), ""]
    records = {(rec["plan"]["id"], rec["plan"]["key"]): (rec, res) for _, rec, res in fixes}
    current = {(x["id"], x["key"]) for x in scan["findings"]}
    # IDs are renumbered by every scan. A record belongs to a finding of this
    # scan only when it was planned from this scan; otherwise an identical use
    # left in the same file (same ID and key) would inherit an earlier
    # migration's outcome.
    mine = {k: v for k, v in records.items() if v[0].get("scan_at") == scan.get("generated_at")}

    def outcome(res):
        st = (res or {}).get("status") or "planned, not checked"
        if (res or {}).get("stale"):
            return "%s earlier, but the planned files changed after that check: re-check" % st
        if st == "reverted" and res.get("reason"):
            st += " (%s)" % res["reason"]
        return st

    rows = []
    for x in scan["findings"]:
        rec_res = mine.get((x["id"], x["key"]))
        st = outcome(rec_res[1]) if rec_res else "not attempted"
        rows.append("| %s | %s | %s | %s | %s |" % (x["id"], _md(x["algorithm"]), x["usage"], _md(_where(x)), _md(st)))
    if rows:
        out += ["| ID | Algorithm | Use | Where | Outcome |", "| --- | --- | --- | --- | --- |"] + rows + [""]
    earlier = [(rec, res) for k, (rec, res) in sorted(records.items()) if k not in current or k not in mine]
    if earlier:
        out += ["Changes planned from an earlier scan (IDs are from that scan):", "",
                "| ID | Algorithm | Where | Outcome |", "| --- | --- | --- | --- |"]
        for rec, res in earlier:
            p = rec["plan"]
            out.append("| %s | %s | %s:%d | %s |" % (p["id"], _md(p["algorithm"]), _md(p["file"]), p["line"], _md(outcome(res))))
        out.append("")
    blocked = blocked_rows(plans)
    if blocked:
        out += ["## Blocked: what would unblock each", "",
                "Owner, interim mitigation and recheck date are for you to fill in; pqc-sweep stores nothing.", "",
                "| ID | Algorithm | Where | To unblock | Owner | Interim mitigation | Recheck |",
                "| --- | --- | --- | --- | --- | --- | --- |"]
        for b in blocked:
            out.append("| %s | %s | %s:%d | %s |  |  |  |" % (b["id"], _md(b["algorithm"]), _md(b["file"]), b["line"],
                                                            _md(b["unblock"])))
        out.append("")
    migrated = [r for _, _, r in fixes if r.get("status") == "migrated" and not r.get("stale")]
    untested = [r for _, _, r in fixes if r.get("status") == "applied_untested" and not r.get("stale")]
    out.append("Migrated (scope check, rescan and tests passed): %d. Applied without tests: %d." % (len(migrated), len(untested)))
    out.append("This report lists what was found and changed. It does not mean the project is quantum-safe or compliant.")
    if scan["status"] == "INCOMPLETE":
        out.append("The inventory was INCOMPLETE: %s." % "; ".join(scan["incomplete"][:5]))
    return "\n".join(out) + "\n"
