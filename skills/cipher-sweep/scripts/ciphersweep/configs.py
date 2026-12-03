"""TLS settings in web server configuration: nginx, Apache httpd, Caddy."""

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
