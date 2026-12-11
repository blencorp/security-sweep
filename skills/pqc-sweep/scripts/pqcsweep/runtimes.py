"""Which runtime the project declares, and what a runtime can actually do.

Capabilities are never looked up from a table of versions: they are probed by
running the runtime (`node -e`, `php -r`, `openssl list`, `ssh -Q kex`). A probe of the
local machine only says something about production when the local version
matches the declared one, so every verdict carries that match level. To
probe the runtime production uses, pass a command such as
`--node-cmd "docker run --rm node:22.11.0 node"`.

PQC_SWEEP_PROBE=<file.json> replaces probing with recorded results (tests)."""

import json
import os
import re
import shlex
import shutil
import subprocess

NODE_PROBE = r"""
const c=require('crypto');let tls;try{tls=require('tls')}catch(e){}
const r={runtime:'node',version:process.version.replace(/^v/,''),openssl:process.versions.openssl||null,caps:{}};
for(const [k,a] of [['ml-kem','ml-kem-768'],['ml-dsa','ml-dsa-65']]){try{c.generateKeyPairSync(a);r.caps[k]=true}catch(e){r.caps[k]=false}}
try{tls.createSecureContext({ecdhCurve:'X25519MLKEM768'});r.caps['tls-hybrid']=true}catch(e){r.caps['tls-hybrid']=false}
console.log(JSON.stringify(r));
"""

PY_PROBE = r"""
import json, ssl, sys
r = {"runtime": "python", "version": "%d.%d.%d" % sys.version_info[:3], "openssl": ssl.OPENSSL_VERSION, "caps": {}}
try:
    ctx = ssl.create_default_context()
    # set_groups takes TLS group names; set_ecdh_curve only takes curve names.
    (getattr(ctx, "set_groups", None) or ctx.set_ecdh_curve)("X25519MLKEM768")
    r["caps"]["tls-hybrid"] = True
except Exception:
    r["caps"]["tls-hybrid"] = False
for cap, mod in (("ml-kem", "mlkem"), ("ml-dsa", "mldsa")):
    try:
        __import__("cryptography.hazmat.primitives.asymmetric." + mod)
        r["caps"][cap] = True
    except Exception:
        r["caps"][cap] = False
print(json.dumps(r))
"""

PHP_PROBE = r"""
$c=array_keys(get_defined_constants());$fs=get_defined_functions();$f=$fs['internal'];
$pq=array_values(preg_grep('/ML_?KEM|ML_?DSA|SLH_?DSA/i',array_merge($c,$f)));
echo json_encode(['runtime'=>'php','version'=>PHP_VERSION,
 'openssl'=>defined('OPENSSL_VERSION_TEXT')?OPENSSL_VERSION_TEXT:null,
 'keytypes'=>array_values(preg_grep('/^OPENSSL_KEYTYPE_/',$c)),'pq_names'=>$pq,
 'caps'=>['ml-kem'=>count(preg_grep('/ML_?KEM/i',$pq))>0,'ml-dsa'=>count(preg_grep('/ML_?DSA/i',$pq))>0]]),"\n";
"""


# ----------------------------------------------------------------- declared

_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.M | re.I)
_VERSION = re.compile(r"^v?(\d+(?:\.\d+){0,2})")


def _image(ref):
    """'node:22.11.0-alpine' -> ('node', '22.11.0'); 'php:8.3-fpm' -> ('php', '8.3')."""
    name, _, tag = ref.partition("@")[0].partition(":")
    base = name.rsplit("/", 1)[-1]
    if base not in ("node", "php", "python"):
        return None, None
    m = _VERSION.match(tag or "")
    return base, (m.group(1) if m else (tag or "latest"))


def _read(repo, rel):
    try:
        with open(os.path.join(repo, rel), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def declared(repo, files):
    """-> {"node": [{"source", "version", "pinned"}], "php": [...]}"""
    out = {"node": [], "php": [], "python": []}

    def add(rt, src, v):
        m = _VERSION.match(v or "")
        # Exact means the whole value is x.y.z: '22.11.0-24.0.0' (a range) and
        # '22.0.0-rc.1' (a prerelease) are not. Docker tag suffixes are
        # already removed by _image().
        exact = bool(m and m.group(1).count(".") == 2 and m.group(1) == (v or "").strip().lstrip("v"))
        out[rt].append({"source": src, "version": v, "pinned": exact})

    for rel in files:
        base = os.path.basename(rel)
        if base.startswith("Dockerfile") or base.endswith(".Dockerfile"):
            text = _read(repo, rel) or ""
            for m in _FROM.finditer(text):
                rt, v = _image(m.group(1))
                if rt:
                    add(rt, "%s (FROM %s)" % (rel, m.group(1)), v)
        elif base in (".nvmrc", ".node-version"):
            add("node", rel, (_read(repo, rel) or "").strip().split()[0] if (_read(repo, rel) or "").strip() else "")
        elif base == ".php-version":
            add("php", rel, (_read(repo, rel) or "").strip())
        elif base == ".python-version":
            add("python", rel, (_read(repo, rel) or "").strip().split()[0] if (_read(repo, rel) or "").strip() else "")
        elif base == "runtime.txt":
            m = re.match(r"\s*python-(\S+)", _read(repo, rel) or "")
            if m:
                add("python", rel, m.group(1))
        elif base == "pyproject.toml":
            m = re.search(r'^\s*requires-python\s*=\s*["\']([^"\']+)["\']', _read(repo, rel) or "", re.M)
            if m:
                add("python", rel + " (requires-python)", m.group(1))
        elif base == ".tool-versions":
            for line in (_read(repo, rel) or "").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ("nodejs", "node", "php", "python"):
                    add({"nodejs": "node", "node": "node"}.get(parts[0], parts[0]), rel, parts[1])
        elif base == "package.json":
            try:
                data = json.loads(_read(repo, rel) or "{}")
            except ValueError:
                data = {}
            eng = data.get("engines") if isinstance(data, dict) else None
            eng = eng.get("node") if isinstance(eng, dict) else None
            if isinstance(eng, str) and eng:
                add("node", rel + " (engines.node)", eng)
        elif base == "composer.json":
            try:
                data = json.loads(_read(repo, rel) or "{}")
            except ValueError:
                data = {}
            if not isinstance(data, dict):
                continue

            def sub(obj, key):
                v = obj.get(key) if isinstance(obj, dict) else None
                return v if isinstance(v, dict) else {}
            plat = sub(sub(data, "config"), "platform").get("php")
            if isinstance(plat, str):
                add("php", rel + " (config.platform.php)", plat)
            req = sub(data, "require").get("php")
            if isinstance(req, str):
                add("php", rel + " (require.php)", req)
    return out


# ------------------------------------------------------------------- probes

def _run(cmd, timeout):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        return None, str(e)
    if r.returncode != 0:
        return None, (r.stderr.decode("utf-8", "replace").strip().splitlines() or ["exit %d" % r.returncode])[-1]
    return r.stdout.decode("utf-8", "replace"), None


def _probe_json(cmd, flag, script, label, timeout):
    out, err = _run(cmd + flag.split() + [script], timeout)
    if err:
        return {"runtime": label, "error": err, "command": " ".join(cmd)}
    try:
        data = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"runtime": label, "error": "unreadable probe output", "command": " ".join(cmd)}
    data["command"] = " ".join(cmd)
    return data


def probe_openssl(cmd):
    ver, err = _run(cmd + ["version"], 30)
    if err:
        return {"runtime": "openssl", "error": err, "command": " ".join(cmd)}
    kem, _ = _run(cmd + ["list", "-kem-algorithms"], 30)
    sig, _ = _run(cmd + ["list", "-signature-algorithms"], 30)
    kem, sig = kem or "", sig or ""
    return {"runtime": "openssl", "version": ver.strip(), "command": " ".join(cmd),
            "caps": {"ml-kem": "ML-KEM" in kem, "ml-dsa": "ML-DSA" in sig,
                     "tls-hybrid": "X25519MLKEM768" in kem}}


def probe_ssh(cmd):
    """OpenSSH prints its version on stderr (`ssh -V`) and lists the key
    exchanges it was built with (`ssh -Q kex`)."""
    try:
        r = subprocess.run(cmd + ["-V"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return {"runtime": "ssh", "error": str(e), "command": " ".join(cmd)}
    ver = (r.stderr or r.stdout).decode("utf-8", "replace").strip().splitlines()
    kex, err = _run(cmd + ["-Q", "kex"], 30)
    if err:
        return {"runtime": "ssh", "error": err, "command": " ".join(cmd)}
    names = kex.split()
    return {"runtime": "ssh", "version": ver[0] if ver else None, "command": " ".join(cmd),
            "caps": {"ssh-mlkem": "mlkem768x25519-sha256" in names}}


def probe(node_cmd=None, php_cmd=None, openssl_cmd=None, ssh_cmd=None, python_cmd=None):
    """-> {"node": result|None, "php": ..., "openssl": ...}. A result is None
    when the runtime is not available to probe."""
    fake = os.environ.get("PQC_SWEEP_PROBE")
    if fake:
        with open(fake) as f:
            return json.load(f)
    res = {}
    for key, cmd, flag, script, default in (("node", node_cmd, "-e", NODE_PROBE, "node"),
                                            ("php", php_cmd, "-r", PHP_PROBE, "php"),
                                            ("python", python_cmd, "-c", PY_PROBE, "python3")):
        # Python gets -I (isolated): without it the current directory, which is
        # usually the scanned project, is first on sys.path, and a json.py or
        # ssl.py in the project would run during the scan.
        if key == "python":
            flag = "-I -c"
        if cmd:
            res[key] = _probe_json(shlex.split(cmd), flag, script, key, 600)
            res[key]["local"] = False
        elif shutil.which(default):
            res[key] = _probe_json([default], flag, script, key, 60)
            res[key]["local"] = True
        else:
            res[key] = None
    if openssl_cmd:
        res["openssl"] = probe_openssl(shlex.split(openssl_cmd))
        res["openssl"]["local"] = False
    elif shutil.which("openssl"):
        res["openssl"] = probe_openssl(["openssl"])
        res["openssl"]["local"] = True
    else:
        res["openssl"] = None
    if ssh_cmd:
        res["ssh"] = probe_ssh(shlex.split(ssh_cmd))
        res["ssh"]["local"] = False
    elif shutil.which("ssh"):
        res["ssh"] = probe_ssh(["ssh"])
        res["ssh"]["local"] = True
    else:
        res["ssh"] = None
    return res


# ---------------------------------------------------------------- readiness

def match(rt, decl, pr):
    """How far a probe result speaks for the declared runtime:
    'probed' (a command the user gave for production), 'exact' (the local
    runtime is exactly a pinned declared version), or why it does not:
    'different', 'unpinned', 'undeclared' or 'not probed'. Support for new
    algorithms can arrive in a patch release, so the same major or minor
    line is not enough."""
    if not pr or pr.get("error"):
        return "not probed"
    if not pr.get("local", True):
        return "probed"
    vers = decl.get(rt, [])
    if not vers:
        return "undeclared"
    pinned = [d for d in vers if d.get("pinned")]
    if not pinned or len(pinned) < len(vers):
        return "unpinned"
    pv = pr.get("version") or ""
    if all(_VERSION.match(d["version"]).group(1) == pv for d in pinned):
        return "exact"
    return "different"


def readiness(rt, cap, decl, probes):
    """-> {"state": available|missing|unknown, "detail"}"""
    if not cap:
        return {"state": "available", "detail": "no new runtime capability needed"}
    pr = (probes or {}).get(rt)
    m = match(rt, decl, pr)
    flag = "--%s-cmd" % rt
    if m in ("not probed", "undeclared", "unpinned", "different"):
        why = {"not probed": "%s was not probed%s" % (rt, (": " + pr["error"]) if pr and pr.get("error") else ""),
               "undeclared": "the project does not declare its %s version" % rt,
               "unpinned": "the project declares %s as a range or line (or not everywhere as an exact version)" % rt,
               "different": "the local %s %s differs from the declared version" % (rt, (pr or {}).get("version"))}[m]
        return {"state": "unknown",
                "detail": "%s; probe the production runtime: scan --repo . %s \"<command that runs %s there>\"" % (why, flag, rt)}
    has = bool((pr.get("caps") or {}).get(cap))
    where = "%s %s (%s)" % (rt, pr.get("version"), "probed with: " + pr["command"] if m == "probed" else
                            "local, exactly the declared version")
    if has:
        return {"state": "available", "detail": "%s works in %s" % (cap, where)}
    return {"state": "missing", "detail": "%s is not available in %s" % (cap, where)}
