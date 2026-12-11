"""Regenerate the README screenshots from real runs on the test fixtures.

Every image shows the output of a real command, run offline: security-sweep replays
tests/recordings, and pqc-sweep uses the test suite's recorded runtime probe (node 22.11.0
without ML-KEM or ML-DSA). The text is not edited. Long output is cropped ("..." marks a gap),
lines are wrapped, markdown tables are drawn with aligned columns, code fences and the
run-directory line (a temporary path) are dropped.

    python3 docs/images/render.py            # needs Google Chrome (or set CHROME=/path/to/chrome)
"""
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.dirname(os.path.abspath(__file__))
SECURITY = os.path.join(ROOT, "skills", "security-sweep", "scripts", "security_sweep.py")
PQC = os.path.join(ROOT, "skills", "pqc-sweep", "scripts", "pqc_sweep.py")
COLS = 100
LINE = 20  # px, fixed so the window height can be computed

sys.path.insert(0, ROOT)
from tests import helpers  # noqa: E402
from tests.test_pqc_sweep import PROBE_NODE22_NO_PQC  # noqa: E402


def chrome():
    for c in (os.environ.get("CHROME"), "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              shutil.which("google-chrome"), shutil.which("chromium")):
        if c and os.path.exists(c):
            return c
    raise SystemExit("Google Chrome not found; set CHROME=/path/to/chrome")


def run(cmd, cwd, env):
    p = subprocess.run([sys.executable] + cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return p.stdout + p.stderr


# --- cropping -------------------------------------------------------------------------

def blocks(text, keep):
    """Keep the blank-line-separated blocks whose first line starts with one of `keep`."""
    out = []
    for b in text.strip().split("\n\n"):
        if any(b.startswith(k) for k in keep):
            out.append(b)
    return out


def gaps(text, keep):
    """Like blocks(), joined with "..." wherever blocks were left out."""
    out, skipped = [], False
    for b in text.strip().split("\n\n"):
        if any(b.startswith(k) for k in keep):
            if skipped:
                out.append("...")
            out.append(b)
            skipped = False
        else:
            skipped = True
    return "\n\n".join(out + (["..."] if skipped else []))


def drop_paths(text, tmp):
    # The run directory and absolute temp paths say nothing about the tool; crop those lines.
    return "\n".join(l for l in text.splitlines() if tmp not in l)


# --- layout ---------------------------------------------------------------------------

def wrap_line(line):
    if len(line) <= COLS:
        return [line]
    m = re.match(r"^(\s*(?:[A-Z][\w ]*?:\s+|- ))", line)
    indent = " " * (len(m.group(1)) if m else len(line) - len(line.lstrip()))
    return textwrap.wrap(line, COLS, subsequent_indent=indent, break_on_hyphens=False) or [line]


def table(rows):
    cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows if not re.match(r"^\|[\s|-]+\|$", r)]
    n = len(cells[0])
    width = [max(len(r[i]) for r in cells) for i in range(n)]
    while sum(width) + 3 * (n - 1) > COLS:
        i = width.index(max(width))
        width[i] -= 1
    out = []
    for k, r in enumerate(cells):
        parts = [textwrap.wrap(c, width[i], break_on_hyphens=False) or [""] for i, c in enumerate(r)]
        for j in range(max(len(p) for p in parts)):
            out.append(" | ".join((p[j] if j < len(p) else "").ljust(width[i]) for i, p in enumerate(parts)).rstrip())
        if k == 0:
            out.append("-+-".join("-" * w for w in width))
    return out


def layout(text):
    lines, src = [], text.splitlines()
    i = 0
    while i < len(src):
        if src[i].startswith("|"):
            j = i
            while j < len(src) and src[j].startswith("|"):
                j += 1
            lines += table(src[i:j])
            i = j
            continue
        lines += wrap_line(src[i])
        i += 1
    return lines


# --- colour ---------------------------------------------------------------------------

RULES = [
    (r"\[ready to apply\]|\bmigrated\b|COMPLETE\b(?<!INCOMPLETE)|\bpost-quantum\b", "ok"),
    (r"\[needs your approval\]|INCOMPLETE|\bdeprecated\b|\bnot-tls13\b", "warn"),
    (r"\[blocked\]|critical \d+\.\d|\bdisallowed\b|\bnot-approved\b|\bquantum-vulnerable\b", "bad"),
    (r"\[inventory only\]|\breview\b", "info"),
    (r"(?:GHSA|CVE)-[\w-]+", "id"),
    (r"`[^`]+`", "code"),
]


def colour(line):
    if line.startswith("$ "):
        return '<span class="prompt">$</span> <span class="cmd">%s</span>' % html.escape(line[2:])
    if re.match(r"^#+ ", line):
        return '<span class="h">%s</span>' % html.escape(line)
    if line.startswith(("+++", "---")) and not line.startswith("---+"):
        return '<span class="dim">%s</span>' % html.escape(line)
    if line.startswith("+"):
        return '<span class="add">%s</span>' % html.escape(line)
    if line.startswith("-") and not re.match(r"^-+(-\+-+)*$", line):
        return '<span class="del">%s</span>' % html.escape(line)
    if line.startswith("@@"):
        return '<span class="hunk">%s</span>' % html.escape(line)
    if re.match(r"^-+(-\+-+)*$", line) or line == "...":
        return '<span class="dim">%s</span>' % html.escape(line)
    spans = []
    for pat, cls in RULES:
        for m in re.finditer(pat, line):
            if not any(a < m.end() and m.start() < b for a, b, _ in spans):
                spans.append((m.start(), m.end(), cls))
    m = re.match(r"^(\s+)([A-Z][\w ]*?:)(\s)", line)
    if m and not any(a < m.end(2) and m.start(2) < b for a, b, _ in spans):
        spans.append((m.start(2), m.end(2), "label"))
    m = re.match(r"^((?:Fix |Migrate )?[CF]\d+)(?=[: ])", line)
    if m:
        spans.append((0, m.end(1), "fid"))
    out, pos = [], 0
    for a, b, cls in sorted(spans):
        out.append(html.escape(line[pos:a]))
        out.append('<span class="%s">%s</span>' % (cls, html.escape(line[a:b])))
        pos = b
    out.append(html.escape(line[pos:]))
    return "".join(out)


PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><style>
html,body{margin:0;background:linear-gradient(135deg,#1f2937,#0f172a);}
.win{margin:28px;border-radius:10px;background:#0d1117;box-shadow:0 10px 30px rgba(0,0,0,.45);border:1px solid #30363d;overflow:hidden}
.bar{height:34px;display:flex;align-items:center;padding:0 14px;border-bottom:1px solid #21262d;background:#161b22}
.dot{width:12px;height:12px;border-radius:50%%;margin-right:8px}
.title{flex:1;text-align:center;margin-right:60px;color:#8b949e;font:12px -apple-system,BlinkMacSystemFont,sans-serif}
pre{margin:0;padding:16px 18px;font:13px/%dpx Menlo,"SF Mono",Consolas,monospace;color:#c9d1d9;white-space:pre}
.prompt{color:#3fb950;font-weight:bold}.cmd{color:#f0f6fc;font-weight:bold}.h{color:#f0f6fc;font-weight:bold}
.ok{color:#3fb950;font-weight:bold}.warn{color:#d29922;font-weight:bold}.bad{color:#f85149;font-weight:bold}
.info{color:#58a6ff;font-weight:bold}.id{color:#d2a8ff}.code{color:#a5d6ff}.label{color:#8b949e}.fid{color:#f0f6fc;font-weight:bold}
.dim{color:#6e7681}.add{color:#3fb950;background:rgba(46,160,67,.15)}.del{color:#f85149;background:rgba(248,81,73,.15)}.hunk{color:#79c0ff}
</style></head><body><div class="win"><div class="bar">
<span class="dot" style="background:#ff5f56"></span><span class="dot" style="background:#ffbd2e"></span><span class="dot" style="background:#27c93f"></span>
<span class="title">%s</span></div><pre>%s</pre></div></body></html>"""


def render(name, title, lines):
    page = PAGE % (LINE, html.escape(title), "\n".join(colour(l) for l in lines))
    tmp = tempfile.mkdtemp()
    src = os.path.join(tmp, name + ".html")
    with open(src, "w") as f:
        f.write(page)
    width = 28 * 2 + 2 + 18 * 2 + int(COLS * 7.83) + 4
    height = 28 * 2 + 2 + 35 + 16 * 2 + LINE * len(lines)
    dest = os.path.join(OUT, name + ".png")
    subprocess.run([chrome(), "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=2",
                    "--window-size=%d,%d" % (width, height), "--screenshot=" + dest, "file://" + src],
                   check=True, capture_output=True)
    shutil.rmtree(tmp)
    print("wrote", os.path.relpath(dest, ROOT), "(%d lines)" % len(lines))


def shot(cmd, text):
    return ["$ " + cmd, ""] + layout(text)


def main():
    tmp = tempfile.mkdtemp(prefix="sweep-shots-")
    try:
        # security-sweep: plan on the trap fixture, replaying recorded registry and OSV data.
        trap = os.path.join(tmp, "trap")
        shutil.copytree(os.path.join(ROOT, "tests", "fixtures", "trap"), trap)
        env = dict(os.environ, SECURITY_SWEEP_REPLAY=helpers.RECORDINGS, SECURITY_SWEEP_NOW=helpers.recorded_at(),
                   SECURITY_SWEEP_HOME=os.path.join(tmp, "home"))
        run([SECURITY, "scan", "."], trap, env)
        out = drop_paths(run([SECURITY, "plan", "--repo", "."], trap, env), tmp).replace("```text\n", "").replace("\n```", "")
        render("security-sweep-plan", "security-sweep plan", shot("security_sweep.py plan --repo .", out.strip()))

        # pqc-sweep: the fixture app, with the test suite's recorded runtime probe.
        app = os.path.join(tmp, "app")
        shutil.copytree(os.path.join(ROOT, "tests", "fixtures", "pqc-sweep", "app"), app)
        probe = os.path.join(tmp, "probe.json")
        with open(probe, "w") as f:
            json.dump(PROBE_NODE22_NO_PQC, f)
        env = dict(os.environ, PQC_SWEEP_HOME=os.path.join(tmp, "chome"), PQC_SWEEP_PROBE=probe,
                   PQC_SWEEP_NOW="2026-12-03T00:00:00Z")

        out = run([PQC, "scan", "--repo", ".", "--algorithm", "SHA-1"], app, env)
        keep = blocks(out, ("# ", "Status:", "Filtered", "## Needs attention", "| ID", "### What NIST", "| Algorithm"))
        render("pqc-sweep-question", "Where do we use SHA-1?",
               shot("pqc_sweep.py scan --repo . --algorithm SHA-1", "\n\n".join(keep + ["..."])))

        scan = json.loads(run([PQC, "scan", "--repo", ".", "--json"], app, env))

        def fid(algorithm, file):
            return next(f["id"] for f in scan["findings"] if f["algorithm"] == algorithm and f["file"] == file)
        tdea, ecdh, rsa, sha1 = (fid("TDEA", "lib/Legacy.php"), fid("ECDH", "src/tokens.js"), fid("RSA", "src/tokens.js"),
                                 fid("SHA-1", "src/tokens.js"))
        out = drop_paths(run([PQC, "plan", "--repo", "."], app, env), tmp)
        keep = gaps(out, ("## 1.", "NIST says these", tdea + ":", "## 2.", "Traffic recorded", ecdh + ":", "## 3.",
                          "Classical signature", rsa + ":", "## 4.", "Symmetric"))
        render("pqc-sweep-plan", "pqc-sweep plan", shot("pqc_sweep.py plan --repo .", keep))

        run([PQC, "plan", "--repo", ".", "--fix", sha1, "--approve", "migration"], app, env)
        path = os.path.join(app, "src", "tokens.js")
        with open(path) as f:
            code = f.read()
        with open(path, "w") as f:
            f.write(code.replace("createHash('sha1')", "createHash('sha256')", 1))
        out = drop_paths(run([PQC, "check", sha1, "--repo", ".", "--tests", "pass"], app, env), tmp)
        render("pqc-sweep-check", "pqc-sweep check", shot("pqc_sweep.py check %s --repo . --tests pass" % sha1, out.strip()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
