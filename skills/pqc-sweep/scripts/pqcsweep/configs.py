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
    """The key exchange a group list prefers: the first recognised group
    decides (a hybrid group listed after a classical one is not preferred)."""
    names = [x.strip("'\"") for x in re.split(sep, spec.strip().strip("'\"")) if x.strip("'\"")]
    algos = [a for a in (rules.group_algo(x) for x in names) if a]
    return algos[0] if algos else None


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
        a = _groups(m.group(1), r"[:\s]+")
        if a:
            out.append(("nginx-groups", _line(text, m.start()), a, "key-establishment", m.group(0).strip()[:80], m.group(1).strip()))
    for m in _APACHE_PROTO.finditer(text):
        on = _apache_enabled(m.group(1))
        ranks = [rules.tls_version(v) for v in on]
        ranks = [r for r in ranks if r is not None]
        if ranks:
            out.append(("apache-sslprotocol", _line(text, m.start()), rules.tls_rule(min(ranks)), "protocol",
                        m.group(0).strip()[:80], " ".join(sorted(on))))
    for m in _APACHE_GROUPS.finditer(text):
        a = _groups(m.group(1), r"[:\s]+")
        if a:
            out.append(("apache-groups", _line(text, m.start()), a, "key-establishment", m.group(0).strip()[:80], m.group(1).strip()))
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
        a = _groups(m.group(1), r"\s+")
        if a:
            out.append(("caddy-curves", _line(text, m.start()), a, "key-establishment", m.group(0).strip()[:80], m.group(1).strip()))
    return out


# ------------------------------------------------------------------ OpenSSH

SSH_BASENAMES = ("sshd_config", "ssh_config")
# sshd_config.example, sshd_config.j2 and the like; not sshd_config.md.
SSH_SUFFIXES = ("conf", "bak", "orig", "example", "dist", "default", "j2", "tmpl", "template", "in")
# Post-quantum key exchanges, for '-' lists that may use wildcards.
_PQ_KEX = ("mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
           "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")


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


# Keyword, then whitespace and/or one '=', then the comma-separated list.
_SSH_LIST = re.compile(r"^[ \t]*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|"
                       r"CASignatureAlgorithms|HostbasedAcceptedAlgorithms|HostbasedAcceptedKeyTypes)"
                       r"(?:[ \t]*=[ \t]*|[ \t]+)(\"[^\"\n]*\"|[^\s#]+)", re.M | re.I)


def _ssh_names(spec):
    return [x for x in spec.strip('"').split(",") if x]


def scan_ssh(text):
    """-> [(pattern_id, line, algo, usage, evidence, token)]

    A plain list (or one starting with '^', which puts it first) is in order of
    preference, so its first entry decides, as for TLS groups. '+' appends to
    the OpenSSH version's default list, so the default stays preferred and the
    finding is for what was added. '-' removes from the default: it is a
    finding only when it removes a post-quantum key exchange. An unknown name
    is reported as unrecognised, never dropped."""
    out = []
    for m in _SSH_LIST.finditer(text):
        kw = m.group(1).lower()
        spec = m.group(2).strip('"')
        line = _line(text, m.start())
        ev = m.group(0).strip()[:80]
        kex = kw == "kexalgorithms"
        mode = spec[0] if spec and spec[0] in "+-^" else ""
        names = _ssh_names(spec[1:] if mode else spec)
        fn = rules.ssh_kex_algo if kex else rules.ssh_sig_algo
        pid = "ssh-kex" if kex else "ssh-sig"
        usage = "key-establishment" if kex else "signature"
        if mode == "-":
            # Removing a classical algorithm is never a finding, and '-' lists
            # may hold wildcards: only a removed post-quantum exchange counts.
            if kex and any(fnmatch.fnmatchcase(pq, n.lower()) for n in names for pq in _PQ_KEX):
                out.append(("ssh-kex-removed", line, "SSH-PQ-KEX-REMOVED", usage, ev, ",".join(names)))
            continue
        known, unknown = [], []
        for n in names:
            a = fn(n)
            if a is None:
                unknown.append(n)
            elif a:
                known.append(a)
        for n in unknown:
            out.append((pid, line, "unrecognized:" + n, usage, ev, n))
        if known:
            out.append((pid + ("-added" if mode == "+" else ""), line, known[0], usage, ev, ",".join(names)))
    return out
