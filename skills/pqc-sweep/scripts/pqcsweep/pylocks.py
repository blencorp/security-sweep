"""Python dependency files: requirements*.txt, poetry.lock, Pipfile.lock,
uv.lock and pdm.lock. Kept apart from lockfiles.py, which is shared byte for
byte with security-sweep. Entries have the lockfiles.py shape."""

import json
import re

PY_LOCKFILES = {"poetry.lock": "poetry", "Pipfile.lock": "pipenv", "uv.lock": "uv", "pdm.lock": "pdm"}
MANAGERS = ("pip",) + tuple(PY_LOCKFILES.values())
_REQUIREMENTS = re.compile(r"(?i)^requirements(?:[-_.][\w.-]*)?\.txt$")


class LockfileError(Exception):
    pass


def manager(base):
    """The Python lockfile kind of a file name, or None."""
    if base in PY_LOCKFILES:
        return PY_LOCKFILES[base]
    return "pip" if _REQUIREMENTS.match(base) else None


def discover(files):
    return [{"path": rel, "manager": manager(rel.rsplit("/", 1)[-1]), "manifest": None}
            for rel in files if manager(rel.rsplit("/", 1)[-1])]


def parse(kind, content):
    """-> (entries, includes, unpinned); see parse_requirements."""
    try:
        text = content.decode("utf-8") if isinstance(content, bytes) else content
        if kind == "pip":
            return parse_requirements(text)
        if kind == "pipenv":
            return _parse_pipfile_lock(json.loads(text)), [], 0
        return _parse_toml_packages(text), [], 0
    except (ValueError, KeyError, TypeError, AttributeError) as e:  # UnicodeDecodeError is a ValueError
        raise LockfileError("cannot parse %s file: %s" % (kind, e))


def pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _py_entry(name, version, dev=False):
    n = pep503(name)
    return {"name": n, "version": version, "key": n, "direct": None, "dev": dev, "deps": [], "fingerprint": ""}


_REQ_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")


def parse_requirements(text):
    """-> (entries, includes, unpinned). A pinned line (`name==1.2`) gives its
    version; any other spec is kept as written and counted as unpinned, since
    what it installs (and pulls in) is decided at install time. `-r` files
    are returned as includes for the caller to read; `-c` constraints and
    other options are not installs."""
    entries, includes, unpinned = [], [], 0
    logical = []
    buf = ""
    for raw in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        logical.append(buf + line)
        buf = ""
    if buf:
        logical.append(buf)
    for line in logical:
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^(?:-r|--requirement)(?:\s+|=)(\S+)", line)
        if m:
            includes.append(m.group(1))
            continue
        m = re.match(r"^(?:-e|--editable)(?:\s+|=)(\S+)", line)
        if m:
            egg = re.search(r"#egg=([A-Za-z0-9._-]+)", m.group(1))
            if egg:
                entries.append(_py_entry(egg.group(1), "editable: " + m.group(1)))
            unpinned += 1
            continue
        if line.startswith("-"):
            continue  # -c, --hash on its own line, index options
        line = re.split(r"\s--hash[=\s]", line)[0]
        line = line.split(";", 1)[0].strip()
        m = _REQ_NAME.match(line)
        if not m or re.match(r"^[^\s@;]*/", line) or re.match(r"^[a-z+]+://", line):
            unpinned += 1  # a path or bare URL: what it installs is unknown here
            continue
        spec = m.group(3).strip()
        pin = re.match(r"^===?\s*([^\s,*]+)$", spec)
        if pin:
            version = pin.group(1)
        else:
            version = ("unpinned (%s)" % spec) if spec else "unpinned"
            unpinned += 1
        entries.append(_py_entry(m.group(1), version))
    return entries, includes, unpinned


def _parse_pipfile_lock(data):
    if not isinstance(data, dict) or "_meta" not in data:
        raise ValueError("not a Pipfile.lock (no _meta)")
    out = []
    for section, dev in (("default", False), ("develop", True)):
        for name, info in (data.get(section) or {}).items():
            v = info.get("version", "") if isinstance(info, dict) else ""
            out.append(_py_entry(name, v[2:] if v.startswith("==") else (v or "unknown"), dev))
    return out


def _parse_toml_packages(text):
    """[[package]] tables of poetry.lock, uv.lock and pdm.lock: only the
    top-level `name` and `version` keys of each table are read."""
    out, cur, saw = [], None, False
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("["):
            if cur is not None:
                out.append(cur)
            cur = None
            if line.strip() == "[[package]]":
                cur, saw = {}, True
            continue
        if cur is None:
            continue
        m = re.match(r'^(name|version)\s*=\s*"([^"]*)"\s*$', line)
        if m:
            cur[m.group(1)] = m.group(2)
    if cur is not None:
        out.append(cur)
    if not saw and text.strip() and "package" in text:
        raise ValueError("no [[package]] tables found")
    entries = []
    for p in out:
        if "name" not in p:
            raise ValueError("a [[package]] table without a name")
        entries.append(_py_entry(p["name"], p.get("version") or "unknown"))
    return entries
