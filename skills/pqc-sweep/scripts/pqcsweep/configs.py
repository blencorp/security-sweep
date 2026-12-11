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
    ev = m.group(0).strip()
    out = [(pid, _line(text, m.start()), "unrecognized:" + n, "key-establishment", ev, n) for n in unknown]
    if a:
        names = [x.strip("'\"") for x in re.split(sep, spec.strip().strip("'\"")) if x.strip("'\"")]
        members = []
        for i, n in enumerate(names):
            g = rules.group_algo(n)
            if g:
                r = rules.algo(g)
                members.append({"name": n, "algorithm": g, "class": r["class"] if r else "review", "position": i + 1})
        extra = {"members": members, "preferred": members[0]["name"] if members else None}
        out.append((pid, _line(text, m.start()), a, "key-establishment", ev, spec.strip(), extra))
    return out


def scan_text(text):
    """-> [(pattern_id, line, algo, usage, evidence, token)]"""
    out = []
    for m in _NGINX_PROTO.finditer(text):
        ranks = [rules.tls_version(v) for v in m.group(1).split()]
        ranks = [r for r in ranks if r is not None]
        if ranks:
            out.append(("nginx-ssl-protocols", _line(text, m.start()), rules.tls_rule(min(ranks)), "protocol",
                        m.group(0).strip(), " ".join(m.group(1).split())))
    for m in _NGINX_GROUPS.finditer(text):
        out.extend(_group_hits("nginx-groups", text, m, m.group(1), r"[:\s]+"))
    for m in _APACHE_PROTO.finditer(text):
        on = _apache_enabled(m.group(1))
        ranks = [rules.tls_version(v) for v in on]
        ranks = [r for r in ranks if r is not None]
        if ranks:
            out.append(("apache-sslprotocol", _line(text, m.start()), rules.tls_rule(min(ranks)), "protocol",
                        m.group(0).strip(), " ".join(sorted(on))))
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
        out.append(("caddy-protocols", _line(text, m.start()), rules.tls_rule(r), "protocol", m.group(0).strip(), enabled))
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
            hits = lambda pool: [n for n in names if any(fnmatch.fnmatchcase(x, n.lower()) for x in pool)]  # noqa: E731
            # Evidence names only what each finding is about, so taking mlkem*
            # out of the list leaves the sntrup761 note as it was.
            ml, ntru = hits(_MLKEM_KEX), hits(_NTRU_KEX)
            if ml:
                kept = [n for n in names if n not in ml]
                out.append(("ssh-kex-removed", line, "SSH-PQ-KEX-REMOVED", usage,
                            "%s -... %s (removed)" % (kw_raw, ",".join(ml)), token, {"kept_exclusions": kept}))
            ntru_only = [n for n in ntru if n not in ml]
            if ntru_only:
                out.append(("ssh-kex-removed-ntru", line, "SSH-NTRU-KEX-REMOVED", usage,
                            "%s -... %s (removed)" % (kw_raw, ",".join(ntru_only)), token, {}))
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
        dpid = pid + ("-added" if mode == "+" else "")
        out.append((dpid, line, pref["algorithm"], usage, ev, token, extra))
        listed = {"list": names, "keyword": kw_raw, "operator": mode or None, "directive": [dpid, pref["algorithm"], ev]}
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


# ------------------------------------------------- other TLS configuration
# HAProxy, Envoy, ingress-nginx (ConfigMap keys) and Terraform. Each reads only
# a minimum TLS version and a key-exchange group list; a setting this does not
# read is listed in coverage.md, and a named provider policy (whose versions
# are not in the repository) makes the scan INCOMPLETE.

def is_haproxy(path):
    p = path.lower().replace("\\", "/")
    return p.endswith("haproxy.cfg") or ("haproxy/" in p and p.endswith(".cfg"))


_HAPROXY_LINE = re.compile(r"^[ \t]*(bind|server|default-server|ssl-default-bind-options|ssl-default-server-options|"
                           r"ssl-default-bind-curves|ssl-default-server-curves)\b([^\n#]*)", re.M)


def _tls_token(lo, hi=5):
    return " ".join(v for v in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3") if lo <= rules.tls_version(v) <= hi)


def scan_haproxy(text):
    out = []
    for m in _HAPROXY_LINE.finditer(text):
        kw, rest = m.group(1), m.group(2)
        line = _line(text, m.start())
        ev = (kw + rest).strip()
        if kw.endswith("-curves"):
            out.extend(_group_hits("haproxy-curves", text, m, rest.strip(), r"[:\s]+"))
            continue
        cm = re.search(r"\bcurves\s+(\S+)", rest)
        if cm:
            out.extend(_group_hits("haproxy-curves", text, m, cm.group(1), r":"))
        lo = re.search(r"\bssl-min-ver\s+(\S+)", rest)
        hi = re.search(r"\bssl-max-ver\s+(\S+)", rest)
        force = re.search(r"\bforce-(sslv3|tlsv1[0-3])\b", rest)
        off = re.findall(r"\bno-(sslv3|tlsv1[0-3])\b", rest)
        names = {"sslv3": "SSLv3", "tlsv10": "TLSv1", "tlsv11": "TLSv1.1", "tlsv12": "TLSv1.2", "tlsv13": "TLSv1.3"}
        if not lo and not force and (off or hi):
            # Versions turned off one by one, or only a maximum, with no
            # minimum: HAProxy's own default minimum applies and is not in the
            # repository, so only TLS 1.2 and 1.3 are counted as known to be on.
            h = rules.tls_version(hi.group(1)) if hi else 5
            left = [v for v in ("TLSv1.2", "TLSv1.3")
                    if v not in {names[x] for x in off} and (h is None or rules.tls_version(v) <= h)]
            if left:
                r = min(rules.tls_version(v) for v in left)
                out.append(("haproxy-tls", line, rules.tls_rule(r) if "TLSv1.3" in left else "TLS<1.3", "protocol",
                            ev, " ".join(left)))
            continue
        if force:
            v = {"sslv3": "SSLv3", "tlsv10": "TLSv1", "tlsv11": "TLSv1.1", "tlsv12": "TLSv1.2", "tlsv13": "TLSv1.3"}[force.group(1)]
            r = rules.tls_version(v)
            out.append(("haproxy-tls", line, rules.tls_rule(r), "protocol", ev, v))
        elif lo:
            r = rules.tls_version(lo.group(1))
            h = rules.tls_version(hi.group(1)) if hi else 5
            if r is None:
                out.append(("haproxy-tls", line, "unrecognized:" + lo.group(1), "protocol", ev, lo.group(1)))
            else:
                out.append(("haproxy-tls", line, rules.tls_rule(r) if (h or 5) >= 5 else "TLS<1.3", "protocol", ev,
                            _tls_token(r, h if h is not None else 5)))
    return out


_ENVOY_MIN = re.compile(r"['\"]?tls_minimum_protocol_version['\"]?\s*:\s*['\"]?(TLSv1_[0-3]|TLS_AUTO)\b")
_ENVOY_MAX = re.compile(r"['\"]?tls_maximum_protocol_version['\"]?\s*:\s*['\"]?(TLSv1_[0-3]|TLS_AUTO)\b")
_ENVOY_CURVES_INLINE = re.compile(r"['\"]?ecdh_curves['\"]?\s*:\s*\[([^\]]*)\]")
_ENVOY_CURVES_BLOCK = re.compile(r"^([ \t]*)ecdh_curves\s*:\s*\n((?:\1[ \t]*-[^\n]*\n?)+)", re.M)


def is_envoy(text):
    return "_protocol_version" in text or "ecdh_curves" in text


def _commented(text, pos):
    """Is pos after a '#' on its own line (a YAML comment)?"""
    return "#" in text[text.rfind("\n", 0, pos) + 1:pos]


def scan_envoy(text):
    out = []
    # A tls_params block sets min and max together; a max below TLS 1.3
    # also counts on its own. Each max pairs with the nearest min, and each
    # min takes at most one, so a neighbouring filter chain's max is not borrowed.
    mins = [m for m in _ENVOY_MIN.finditer(text) if not _commented(text, m.start())]
    maxes = [m for m in _ENVOY_MAX.finditer(text) if m.group(1) != "TLS_AUTO" and not _commented(text, m.start())]
    # Only within one tls_params block: another "tls_params" between them
    # means a different listener or cluster.
    pairs = sorted((abs(mx.start() - mn.start()), i, j) for i, mn in enumerate(mins) for j, mx in enumerate(maxes)
                   if abs(mx.start() - mn.start()) < 300
                   and "tls_params" not in text[min(mx.start(), mn.start()) + 1:max(mx.start(), mn.start())])
    paired, taken = {}, set()
    for _, i, j in pairs:
        if i not in paired and j not in taken:
            paired[i] = j
            taken.add(j)
    for i, m in enumerate(mins):
        if m.group(1) == "TLS_AUTO":
            continue  # Envoy's own default: not in the repository
        r = rules.tls_version(m.group(1).replace("_", "."))
        hi = maxes[paired[i]] if i in paired else None
        h = rules.tls_version(hi.group(1).replace("_", ".")) if hi else 5
        out.append(("envoy-tls-min", _line(text, m.start()), rules.tls_rule(r) if h >= 5 else "TLS<1.3", "protocol",
                    m.group(0).strip(), _tls_token(r, h)))
    for j, m in enumerate(maxes):
        h = rules.tls_version(m.group(1).replace("_", "."))
        if j not in taken and h < 5:
            out.append(("envoy-tls-max", _line(text, m.start()), "TLS<1.3", "protocol", m.group(0).strip(), _tls_token(0, h)))
    for m in _ENVOY_CURVES_INLINE.finditer(text):
        if _commented(text, m.start()):
            continue
        spec = ",".join(x.strip().strip("'\"") for x in m.group(1).split(",") if x.strip())
        out.extend(_group_hits("envoy-curves", text, m, spec, r","))
    for m in _ENVOY_CURVES_BLOCK.finditer(text):
        names = [re.sub(r"^\s*-\s*", "", x).strip().strip("'\"") for x in m.group(2).splitlines() if x.strip()]
        out.extend(_group_hits("envoy-curves", text, m, ",".join(names), r","))
    return out


# ingress-nginx ConfigMap keys (the controller passes them to nginx's
# ssl_protocols and ssl_ecdh_curve).
_K8S_NGINX = re.compile(r"^[ \t]*['\"]?(ssl-protocols|ssl-ecdh-curve)['\"]?\s*:\s*['\"]?([^'\"\n#]+)['\"]?", re.M)


def is_k8s_tls_manifest(text):
    """An Ingress or Gateway that terminates TLS: its versions and groups
    come from the controller's configuration, which may not be here."""
    return bool(re.search(r"^\s*kind\s*:\s*(Ingress|Gateway)\b", text, re.M)) and \
        bool(re.search(r"^\s*tls\s*:|^\s*protocol\s*:\s*HTTPS|^\s*mode\s*:\s*Terminate", text, re.M))


def is_ingress_nginx(text):
    return bool(re.search(r"^\s*kind\s*:\s*ConfigMap\b", text, re.M)) and bool(_K8S_NGINX.search(text))


def scan_ingress_nginx(text):
    out = []
    for m in _K8S_NGINX.finditer(text):
        line, ev, val = _line(text, m.start()), m.group(0).strip(), m.group(2).strip()
        if m.group(1) == "ssl-protocols":
            ranks = [r for r in (rules.tls_version(v) for v in val.split()) if r is not None]
            if ranks:
                out.append(("k8s-nginx-protocols", line, rules.tls_rule(min(ranks)), "protocol", ev, val))
        else:
            out.extend(_group_hits("k8s-nginx-curves", text, m, val, r"[:\s]+"))
    return out


_TF_TLS = re.compile(r"^[ \t]*(min_tls_version|minimum_tls_version|tls_min_version|min_tls|minimum_protocol_version|"
                     r"tls_minimum_version)\s*=\s*\"([^\"]+)\"", re.M)
_TF_POLICY = re.compile(r"^[ \t]*(ssl_policy|security_policy|tls_policy|ssl_profile|policy_name)\s*=\s*"
                        r"(?:\"([^\"]+)\"|([^\s\"#{][^\n#]*))", re.M)
_TF_RESOURCE = re.compile(r"^[ \t]*(resource|data|module|variable|locals|output)\b[ \t]*(?:\"([^\"]*)\")?(?:[ \t]+\"([^\"]*)\")?", re.M)
# Which policy table a resource's attribute names. Attributes on other
# resources are looked up in every table (a listed name is unambiguous).
_TF_POLICY_FAMILY = {"aws_lb_listener": "aws-elb", "aws_alb_listener": "aws-elb",
                     "aws_api_gateway_domain_name": "aws-apigw", "aws_apigatewayv2_domain_name": "aws-apigw",
                     "azurerm_application_gateway": "azure-appgw"}
_GCP_SSL_POLICY_REF = re.compile(r"^google_compute_(?:region_)?ssl_policy\.([\w-]+)\.(?:id|self_link|name)$")


def _tf_resource_at(text, pos):
    last = None
    for m in _TF_RESOURCE.finditer(text, 0, pos):
        last = m
    return last.group(2) or "" if last and last.group(1) in ("resource", "data") else ""


def policy(name, family=None):
    """-> (family, entry) for an exact listed provider policy name, else (None, None)."""
    tables = rules.load()["tls_policies"]
    for fam in ([family] if family in tables else [f for f in tables if not f.startswith("_")]):
        entry = tables[fam]["policies"].get(name)
        if entry:
            return fam, entry
    return None, None


def policy_hits(name, line, ev, family=None, via=None):
    """Findings for a listed provider TLS policy: its lowest TLS version, and
    whether it offers hybrid ML-KEM key exchange. None for an unlisted name."""
    fam, entry = policy(name, family)
    if not entry:
        return None
    t = rules.load()["tls_policies"][fam]
    ranks = [rules.tls_version("TLSv" + v) for v in entry["versions"]]
    extra = {"policy": name, "provider": t["provider"], "policy_source": t["source"]}
    if via:
        extra["policy_from"] = via
    kex = dict(extra, hybrid_example=t["hybrid_example"])
    return [("tls-policy", line, rules.tls_rule(min(ranks)), "protocol", ev, _tls_token(min(ranks), max(ranks)), extra),
            ("tls-policy-kex", line, "HYBRID-KEM" if entry["hybrid"] else "ECDH", "key-establishment", ev, name, kex)]

_TF_KMS = re.compile(r"^[ \t]*(customer_master_key_spec|key_spec|algorithm|key_type)\s*=\s*\"([^\"]+)\"", re.M)


def _tf_tls_rank(value):
    """'TLS1_2', 'TLS_1_2', '1.2', 'TLSv1.2', 'TLSv1.2_2021' -> rank or None."""
    v = re.sub(r"_\d{4}$", "", value.strip())
    m = re.match(r"(?i)^(?:tls)?[_v]?\s*1[._]([0-3])$", v)
    return rules.tls_version("TLSv1.%s" % m.group(1)) if m else None


# Exact key spec names: AWS KMS key specs, Google Cloud KMS algorithms, Azure
# Key Vault key types, and hashicorp/tls tls_private_key algorithms. A name
# shaped like a public-key spec that is not listed is unrecognised, never
# matched by prefix.
_KMS_EXACT = {
    "RSA_2048": ("RSA", "undetermined"), "RSA_3072": ("RSA", "undetermined"), "RSA_4096": ("RSA", "undetermined"),
    "ECC_NIST_P256": ("EC", "undetermined"), "ECC_NIST_P384": ("EC", "undetermined"),
    "ECC_NIST_P521": ("EC", "undetermined"), "ECC_SECG_P256K1": ("EC", "undetermined"),
    "ML_DSA_44": ("ML-DSA", "signature"), "ML_DSA_65": ("ML-DSA", "signature"), "ML_DSA_87": ("ML-DSA", "signature"),
    "EC_SIGN_P256_SHA256": ("ECDSA", "signature"), "EC_SIGN_P384_SHA384": ("ECDSA", "signature"),
    "EC_SIGN_SECP256K1_SHA256": ("ECDSA", "signature"), "EC_SIGN_ED25519": ("EdDSA", "signature"),
    "ECC_NIST_EDWARDS25519": ("EdDSA", "signature"),
    "ML_KEM_768": ("ML-KEM", "key-establishment"), "ML_KEM_1024": ("ML-KEM", "key-establishment"),
    "PQ_SIGN_ML_DSA_44": ("ML-DSA", "signature"), "PQ_SIGN_ML_DSA_65": ("ML-DSA", "signature"),
    "PQ_SIGN_ML_DSA_87": ("ML-DSA", "signature"),
    "RSA": ("RSA", "undetermined"), "RSA-HSM": ("RSA", "undetermined"), "EC": ("EC", "undetermined"),
    "EC-HSM": ("EC", "undetermined"), "ECDSA": ("ECDSA", "signature"), "ED25519": ("EdDSA", "signature"),
}
_KMS_RSA = re.compile(r"^RSA_(SIGN_(PSS|PKCS1)_(2048|3072|4096)_SHA(1|256|512)|SIGN_RAW_PKCS1_(2048|3072|4096)|"
                      r"DECRYPT_OAEP_(2048|3072|4096)_SHA(1|256|512))$")
_KMS_SHAPED = re.compile(r"^(RSA|ECC?|EC_SIGN|ML_?DSA|ML_?KEM|SLH_?DSA|PQ)[_-]")


def _kms_algo(name):
    n = name.upper()
    if n in _KMS_EXACT:
        return _KMS_EXACT[n]
    m = _KMS_RSA.match(n)
    if m:
        return "RSA", ("signature" if m.group(1).startswith("SIGN") else "key-establishment")
    if _KMS_SHAPED.match(n):
        return "unrecognized:" + name, "undetermined"
    return None, None


def scan_terraform(text):
    """-> (hits, unresolved, deferred). unresolved lists named policies this
    tool cannot resolve; deferred lists (line, evidence, family, reference)
    for a policy given by a variable or a resource reference, resolved
    across the project's Terraform files by resolve_terraform."""
    out, unresolved, deferred = [], [], []
    for m in _TF_TLS.finditer(text):
        r = _tf_tls_rank(m.group(2))
        line, ev = _line(text, m.start()), m.group(0).strip()
        if r is None:
            out.append(("tf-tls-min", line, "unrecognized:" + m.group(2), "protocol", ev, m.group(2)))
        else:
            out.append(("tf-tls-min", line, rules.tls_rule(r), "protocol", ev, _tls_token(r)))
    for m in _TF_POLICY.finditer(text):
        if _commented(text, m.start()):
            continue
        attr, lit, ref = m.group(1), m.group(2), m.group(3)
        res = _tf_resource_at(text, m.start())
        if attr == "policy_name" and res != "azurerm_application_gateway":
            continue  # IAM and other policy names, not TLS
        if res.startswith("google_") and attr == "security_policy" or res.startswith("aws_ses_"):
            continue  # Cloud Armor; SES STARTTLS enforcement (Require/Optional)
        line, ev = _line(text, m.start()), m.group(0).strip()
        fam = _TF_POLICY_FAMILY.get(res)
        if lit is not None:
            hits = policy_hits(lit, line, ev, fam)
            if hits:
                out.extend(hits)
            else:
                unresolved.append((line, lit))
        elif ref.strip().rstrip(",") != "null":
            deferred.append((line, ev, fam, ref.strip().rstrip(",")))
    for m in _TF_KMS.finditer(text):
        a, u = _kms_algo(m.group(2))
        if a:
            out.append(("tf-kms-key", _line(text, m.start()), a, u, m.group(0).strip(), m.group(2)))
    return out, unresolved, deferred


def terraform_index(text, index):
    """Collect variable defaults and Google SSL policy resources from one
    Terraform file into index = {"vars": {name: value}, "gcp_ssl": set()}."""
    for m in re.finditer(r"^\s*variable\s+\"([\w-]+)\"\s*\{(.*?)^\}", text, re.M | re.S):
        d = re.search(r"^\s*default\s*=\s*\"([^\"]*)\"", m.group(2), re.M)
        if d:
            index["vars"].setdefault(m.group(1), set()).add(d.group(1))
    blocks = list(_TF_RESOURCE.finditer(text))
    for i, m in enumerate(blocks):
        if m.group(1) == "resource" and m.group(3) and m.group(2) in ("google_compute_ssl_policy", "google_compute_region_ssl_policy"):
            index["gcp_ssl"].add(m.group(3))
            body = text[m.end():blocks[i + 1].start() if i + 1 < len(blocks) else len(text)]
            n = re.search(r"^[ \t]*name[ \t]*=[ \t]*\"([^\"]+)\"", body, re.M)
            if n:
                index["gcp_names"].add(n.group(1))
    return index


def tfvars_index(text, index):
    """Values a .tfvars file gives variables: each one is a value the
    variable may take, alongside its default."""
    for m in re.finditer(r"^[ \t]*([\w-]+)[ \t]*=[ \t]*\"([^\"]*)\"", text, re.M):
        index["vars"].setdefault(m.group(1), set()).add(m.group(2))
    return index


def resolve_terraform(deferred, index):
    """-> (hits, unresolved_name) for one deferred policy reference."""
    line, ev, fam, ref = deferred
    m = _GCP_SSL_POLICY_REF.match(ref)
    if m:
        # The policy's own settings (min_tls_version, profile) are read where
        # it is defined; a policy outside this project is not.
        return ([], None) if m.group(1) in index["gcp_ssl"] else ([], ref)
    m = re.match(r"^var\.([\w-]+)$", ref)
    values = index["vars"].get(m.group(1), set()) if m else set()
    if len(values) == 1:
        value = next(iter(values))
        hits = policy_hits(value, line, ev, fam, via="variable %s (its value in this repository; one set with -var or "
                                                     "TF_VAR_ is not seen)" % m.group(1))
        return (hits, None) if hits else ([], value)
    if len(values) > 1:
        return [], "%s (set to %s in different places)" % (ref, ", ".join(sorted(values)))
    return [], ref


IPSEC_NAMES = ("ipsec.conf", "swanctl.conf", "strongswan.conf", "ipsec.secrets")


def is_ipsec(path):
    p = path.lower().replace("\\", "/")
    base = p.split("/")[-1]
    return base in IPSEC_NAMES or "/ipsec.d/" in "/" + p or "/swanctl/" in "/" + p
