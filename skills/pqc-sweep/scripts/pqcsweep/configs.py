"""TLS settings in web server configuration (nginx, Apache httpd, Caddy), and
key exchange and signature algorithm lists in OpenSSH configuration."""

import fnmatch
import os
import re

from . import rules

CONF_EXT = (".conf", ".conf.template", ".conf.j2", ".conf.tmpl", ".vhost")


def is_config(path):
    p = path.lower()
    base = os.path.basename(p)
    if p.endswith(CONF_EXT) or base in ("caddyfile", "nginx.conf", "httpd.conf", "apache2.conf", "ssl.conf"):
        return True
    # Anything under a web server's config directory (sites-available/example.com
    # is common); the patterns only match TLS directives, so other files are harmless.
    parts = p.split("/")
    return any(d in ("sites-available", "sites-enabled", "conf.d", "nginx", "apache2", "httpd") for d in parts[:-1])


_NGINX_PROTO = re.compile(r"^[ \t]*ssl_protocols[ \t]+([^;#\n]+);", re.M)
_NGINX_GROUPS = re.compile(r"^[ \t]*(?:ssl_ecdh_curve[ \t]+|ssl_conf_command[ \t]+(?:Groups|Curves)[ \t]+)([^;#\n]+);", re.M)
_APACHE_PROTO = re.compile(r"^[ \t]*SSLProtocol[ \t]+([^#\n]+)", re.M | re.I)
_APACHE_GROUPS = re.compile(r"^[ \t]*SSLOpenSSLConfCmd[ \t]+(?:Groups|Curves)[ \t]+(\"[^\"\n]*\"|'[^'\n]*'|\S+)", re.M | re.I)
_CADDY_PROTO = re.compile(r"^[ \t]*protocols[ \t]+(tls1\.[0-3])(?:[ \t]+(tls1\.[0-3]))?", re.M)
_CADDY_CURVES = re.compile(r"^[ \t]*curves[ \t]+([^\n#]+)", re.M)


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def _apache_enabled(spec):
    allv = ["sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"]
    on = set()
    for tok in spec.split():
        t = tok.lower()
        sign = "+"
        if t[0] in "+-":
            sign, t = t[0], t[1:]
        vals = allv if t == "all" else [t]
        for v in vals:
            (on.add if sign == "+" else on.discard)(v)
    return on


def _groups(spec, sep):
    """-> (the key exchange a group list prefers, unknown names). The first
    recognised group decides (a hybrid group listed after a classical one is
    not preferred). A name that is not a known group is returned, never
    dropped."""
    names = [x.strip("'\"") for x in re.split(sep, spec.strip().strip("'\"")) if x.strip("'\"")]
    algos = [a for a in (rules.group_algo(x) for x in names) if a]
    return (algos[0] if algos else None), [x for x in names if rules.group_algo(x) is None]


def _group_hits(pid, text, m, spec, sep):
    a, unknown = _groups(spec, sep)
    ev = m.group(0).strip()[:80]
    out = [(pid, _line(text, m.start()), "unrecognized:" + n, "key-establishment", ev, n) for n in unknown]
    if a:
        out.append((pid, _line(text, m.start()), a, "key-establishment", ev, spec.strip()))
    return out


def scan_text(text):
    """-> [(pattern_id, line, algo, usage, evidence, token)]"""
    out = []
    for m in _NGINX_PROTO.finditer(text):
        ranks = [rules.tls_version(v) for v in m.group(1).split()]
        ranks = [r for r in ranks if r is not None]
        if ranks:
            out.append(("nginx-ssl-protocols", _line(text, m.start()), rules.tls_rule(min(ranks)), "protocol",
                        m.group(0).strip()[:80], " ".join(m.group(1).split())))
    for m in _NGINX_GROUPS.finditer(text):
        out.extend(_group_hits("nginx-groups", text, m, m.group(1), r"[:\s]+"))
    for m in _APACHE_PROTO.finditer(text):
        on = _apache_enabled(m.group(1))
        ranks = [rules.tls_version(v) for v in on]
        ranks = [r for r in ranks if r is not None]
        if ranks:
            out.append(("apache-sslprotocol", _line(text, m.start()), rules.tls_rule(min(ranks)), "protocol",
                        m.group(0).strip()[:80], " ".join(sorted(on))))
    for m in _APACHE_GROUPS.finditer(text):
        out.extend(_group_hits("apache-groups", text, m, m.group(1), r"[:\s]+"))
    return out


def scan_caddy(text):
    out = []
    for m in _CADDY_PROTO.finditer(text):
        r = rules.tls_version(m.group(1))
        hi = rules.tls_version(m.group(2)) if m.group(2) else 5
        enabled = " ".join(v for v in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
                           if r is not None and r <= rules.tls_version(v) <= hi)
        out.append(("caddy-protocols", _line(text, m.start()), rules.tls_rule(r), "protocol", m.group(0).strip()[:80], enabled))
    for m in _CADDY_CURVES.finditer(text):
        out.extend(_group_hits("caddy-curves", text, m, m.group(1), r"\s+"))
    return out


# ------------------------------------------------------------------ OpenSSH

SSH_BASENAMES = ("sshd_config", "ssh_config")
# sshd_config.example, sshd_config.j2 and the like; not sshd_config.md.
SSH_SUFFIXES = ("conf", "bak", "orig", "example", "dist", "default", "j2", "tmpl", "template", "in")
# '-' lists may hold wildcards: these are matched against the patterns.
_MLKEM_KEX = tuple(n for n, (a, _) in rules.SSH_KEX.items() if a == "HYBRID-KEM")
_NTRU_KEX = tuple(n for n, (a, _) in rules.SSH_KEX.items() if a == "SNTRUP761-HYBRID")


def is_ssh_config(path):
    """sshd_config, ssh_config, a file in sshd_config.d/ or ssh_config.d/, and
    a user's ~/.ssh/config kept in the repository as .ssh/config."""
    p = path.lower().replace("\\", "/")
    parts = p.split("/")
    base = parts[-1]
    if base in SSH_BASENAMES:
        return True
    stem, dot, suffix = base.partition(".")
    if stem in SSH_BASENAMES and dot and suffix in SSH_SUFFIXES:
        return True
    if len(parts) > 1 and parts[-2] in ("sshd_config.d", "ssh_config.d") and base.endswith(".conf"):
        return True
    return base == "config" and len(parts) > 1 and parts[-2] == ".ssh"


def is_ssh_server_config(path):
    p = path.lower().replace("\\", "/").split("/")
    return p[-1].startswith("sshd_config") or (len(p) > 1 and p[-2] == "sshd_config.d")


# Keyword, then whitespace and/or one '=', then the comma-separated list.
_SSH_LIST = re.compile(r"^[ \t]*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|"
                       r"CASignatureAlgorithms|HostbasedAcceptedAlgorithms|HostbasedAcceptedKeyTypes|Ciphers|MACs)"
                       r"(?:[ \t]*=[ \t]*|[ \t]+)(\"[^\"\n]*\"|[^\s#]+)", re.M | re.I)

# keyword -> (kind, pattern prefix, usage)
_SSH_KIND = {"kexalgorithms": ("kex", "ssh-kex", "key-establishment"), "ciphers": ("cipher", "ssh-cipher", "encryption"),
             "macs": ("mac", "ssh-mac", "mac")}
# Who signs with a signature list: the side that offers the algorithm
# generates signatures, the side that accepts it verifies them.
_SSH_SIGNS = {"hostkeyalgorithms": (True, False), "pubkeyacceptedalgorithms": (False, True),
              "pubkeyacceptedkeytypes": (False, True), "casignaturealgorithms": (False, False),
              "hostbasedacceptedalgorithms": (False, True), "hostbasedacceptedkeytypes": (False, True)}
# A list member that is a finding on its own even when it is not preferred.
MEMBER_CLASSES = ("disallowed", "deprecated", "not-approved")


def _ssh_names(spec):
    return [x for x in spec.strip('"').split(",") if x]


def _member_algo(kind, name):
    return {"kex": rules.ssh_kex_algo, "sig": rules.ssh_sig_algo, "cipher": rules.ssh_cipher_algo,
            "mac": rules.ssh_mac_algo}[kind](name)


def _cls(algo, usage):
    r = rules.algo(algo)
    if not r:
        return "review"
    sub = r.get(usage)
    return sub["class"] if isinstance(sub, dict) else r["class"]


def scan_ssh(text, server=True):
    """-> [(pattern_id, line, algo, usage, evidence, token, extra)]

    One finding per directive, for its preferred algorithm: the first entry of
    a plain or '^' list, or for a '+' list (appended to the OpenSSH version's
    default list, which stays preferred) the first appended entry that needs
    attention. The directive records every member ('members'). A member that
    is disallowed, deprecated or not approved is also a finding of its own,
    and so is every SHA-1 inside a key exchange or signature name, classed by
    role: signing (generation) or accepting (verification). A '-' list is a
    finding only when it removes a post-quantum key exchange. Unknown names
    are reported as unrecognised, never dropped. Evidence names the directive
    and the algorithm, not the whole line, so changing one member leaves the
    other findings on the line as they were."""
    out = []
    for m in _SSH_LIST.finditer(text):
        kw_raw = m.group(1)
        kw = kw_raw.lower()
        kind, pid, usage = _SSH_KIND.get(kw, ("sig", "ssh-sig", "signature"))
        role = None
        if kind == "sig":
            gen, gen_client = _SSH_SIGNS[kw]
            role = "signs" if (gen if server else gen_client) else "verifies"
            usage = "signature" if role == "signs" else "signature-verification"
        spec = m.group(2).strip('"')
        line = _line(text, m.start())
        mode = spec[0] if spec and spec[0] in "+-^" else ""
        names = _ssh_names(spec[1:] if mode else spec)
        token = mode + ",".join(names)
        if mode == "-":
            if kind != "kex":
                continue
            low = [n.lower() for n in names]
            hits = lambda pool: [n for n in low if any(fnmatch.fnmatchcase(x, n) for x in pool)]  # noqa: E731
            if hits(_MLKEM_KEX):
                kept = [n for n in names if n.lower() not in hits(_MLKEM_KEX)]
                out.append(("ssh-kex-removed", line, "SSH-PQ-KEX-REMOVED", usage, "%s %s" % (kw_raw, token), token,
                            {"kept_exclusions": kept}))
            elif hits(_NTRU_KEX):
                out.append(("ssh-kex-removed-ntru", line, "SSH-NTRU-KEX-REMOVED", usage, "%s %s" % (kw_raw, token),
                            token, {}))
            continue
        members, unknown = [], []
        for i, n in enumerate(names):
            a = _member_algo(kind, n)
            if a is None:
                unknown.append(n)
            elif a:
                members.append({"name": n, "algorithm": a, "class": _cls(a, usage), "position": i + 1})
        for n in unknown:
            out.append((pid, line, "unrecognized:" + n, usage, "%s %s" % (kw_raw, n), n, {}))
        if not members:
            continue
        if mode == "+":
            pref = next((x for x in members if rules.needs_attention(x["class"])), members[0])
            ev = "%s +%s (appended)" % (kw_raw, pref["name"])
        else:
            pref = members[0]
            ev = "%s %s%s (preferred)" % (kw_raw, mode, pref["name"])
        extra = {"members": members, "operator": mode or None, "preferred": pref["name"]}
        if role:
            extra["role"] = role
        out.append((pid + ("-added" if mode == "+" else ""), line, pref["algorithm"], usage, ev, token, extra))
        listed = {"list": names, "keyword": kw_raw}
        for x in members:
            if x is not pref and x["class"] in MEMBER_CLASSES:
                out.append(("ssh-member", line, x["algorithm"], usage, "%s ... %s" % (kw_raw, x["name"]), x["name"],
                            dict(listed, member=x["name"])))
            if kind in ("kex", "sig") and rules.ssh_uses_sha1(x["name"]):
                if kind == "kex":
                    u = "hash"
                else:
                    u = usage
                out.append(("ssh-sha1", line, "SHA-1", u, "%s ... %s (SHA-1)" % (kw_raw, x["name"]), x["name"],
                            dict(listed, member=x["name"])))
    return out
