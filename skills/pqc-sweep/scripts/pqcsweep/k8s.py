"""Kubernetes TLS settings: Traefik TLSOption, Envoy Gateway
ClientTrafficPolicy, Istio Gateway and AWS Load Balancer Controller
ssl-policy annotations are read. An Ingress or Gateway that terminates TLS
without setting its versions itself is listed as not covered: they come from
its controller, and which controller settings apply is not worked out.
"""

import re

from . import configs, rules

_DOC_SPLIT = re.compile(r"^---(?:[ \t]+#.*|[ \t]*)$", re.M)
_TOP = r"^%s[ \t]*:[ \t]*['\"]?([^'\"\s#]+)"

# Traefik takes Go's crypto/tls curve names.
_GO_CURVES = {"curvep256": "secp256r1", "curvep384": "secp384r1", "curvep521": "secp521r1"}

_ALB_POLICY = re.compile(r"^[ \t]*['\"]?(alb\.ingress\.kubernetes\.io/ssl-policy|"
                         r"service\.beta\.kubernetes\.io/aws-load-balancer-ssl-negotiation-policy)['\"]?[ \t]*:[ \t]*"
                         r"['\"]?([^'\"\s#]+)", re.M)


class _At:
    """A stand-in for a regex match: evidence text and its offset."""

    def __init__(self, text, start):
        self._text, self._start = text, start

    def group(self, _):
        return self._text

    def start(self):
        return self._start


def documents(text):
    """-> [(offset, document)] for each YAML document in a file. text uses
    "\\n" line ends (scan() converts CRLF), and a document's offset is where
    its first line starts, so a line number points into the document."""
    out, pos = [], 0
    for m in _DOC_SPLIT.finditer(text):
        out.append((pos, text[pos:m.start()]))
        pos = min(m.end() + 1, len(text))
    out.append((pos, text[pos:]))
    return [(o, d) for o, d in out if d.strip()]


def _top(doc, key):
    m = re.search(_TOP % re.escape(key), doc, re.M)
    return m.group(1) if m else None


def _field(doc, key):
    """-> (value, offset) of the first `key: value` at any depth, not commented."""
    for m in re.finditer(r"^[ \t]*-?[ \t]*['\"]?%s['\"]?[ \t]*:[ \t]*['\"]?([^'\"\n#]*?)['\"]?[ \t]*(?:#.*)?$" % re.escape(key), doc, re.M):
        if m.group(1).strip():
            return m.group(1).strip(), m.start()
    return None, None


def _list(doc, key):
    """-> (names, offset, evidence) for `key: [a, b]` or a block list under key."""
    m = re.search(r"^([ \t]*)%s[ \t]*:[ \t]*(\[[^\]]*\])?[ \t]*$" % re.escape(key), doc, re.M)
    if not m:
        return None, None, None
    if m.group(2):
        names = [x.strip().strip("'\"") for x in m.group(2)[1:-1].split(",") if x.strip()]
        return names, m.start(), m.group(0).strip()
    names, ev = [], [m.group(0).strip()]
    for line in doc[m.end():].split("\n")[1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue  # a comment or blank line between items does not end the list
        item = re.match(r"^[ \t]*-[ \t]*['\"]?([^'\"\s#]+)", line)
        if not item:
            break
        names.append(item.group(1))
        ev.append(item.group(1))
    return names, m.start(), " ".join(ev)


def _version_rank(value):
    """'VersionTLS12' / '1.2' / 'TLSV1_2' / 'TLSv1.2' -> rank or None."""
    v = value.strip()
    m = re.match(r"(?i)^VersionTLS1(\d)$", v)
    if m:
        v = "TLSv1.%s" % m.group(1)
    elif re.match(r"^1\.\d$", v):
        v = "TLSv" + v
    return rules.tls_version(v)


def _versions(pid, doc, off, text, lo_key, hi_key):
    lo, lo_at = _field(doc, lo_key)
    if lo is None or lo.lower() in ("auto", "tls_auto"):
        return []  # not set, or the controller's own default (Envoy's TLS_AUTO, Envoy Gateway's Auto): not in the repository
    hi, _ = _field(doc, hi_key)
    line = configs._line(text, off + lo_at)
    ev = "%s: %s" % (lo_key, lo)
    r = _version_rank(lo)
    if r is None:
        return [(pid, line, "unrecognized:" + lo, "protocol", ev, lo)]
    top = _version_rank(hi) if hi else None
    return [(pid, line, rules.tls_rule(r), "protocol", ev, configs._tls_token(r, top if top is not None else 5))]


def _curves(pid, doc, off, text, key, rename=None):
    names, at, ev = _list(doc, key)
    if not names:
        return []
    spec = " ".join((rename or {}).get(n.lower(), n) for n in names)
    return configs._group_hits(pid, text, _At(ev, off + at), spec, r"\s+")


_NOT_HERE = ("TLS versions and groups are set by its controller, not here. pqc-sweep reads ingress-nginx ConfigMaps, "
             "Traefik TLSOptions and Envoy Gateway ClientTrafficPolicies where the project has them, but does not work "
             "out which one applies to this object")


def scan(text):
    """-> (hits, uncovered) for one YAML file. uncovered lists (line, reason)
    for each Ingress or Gateway that terminates TLS without setting its TLS
    versions itself (an ALB ssl-policy annotation, or an Istio Gateway's
    minProtocolVersion)."""
    hits, uncovered = [], []
    text = text.replace("\r\n", "\n")  # a CRLF file: '---' and block lists must still be seen; line numbers are unchanged
    for off, doc in documents(text):
        kind, api = _top(doc, "kind") or "", _top(doc, "apiVersion") or ""
        line = configs._line(text, off)
        for m in _ALB_POLICY.finditer(doc):
            at, ev = configs._line(text, off + m.start()), m.group(0).strip()
            got = configs.policy_hits(m.group(2), at, ev, "aws-elb")
            hits.extend(got or [("tls-policy", at, "unrecognized:" + m.group(2), "protocol", ev, m.group(2))])
        if kind == "TLSOption" and "traefik" in api:
            hits += _versions("traefik-tls-version", doc, off, text, "minVersion", "maxVersion")
            hits += _curves("traefik-curves", doc, off, text, "curvePreferences", _GO_CURVES)
        elif kind == "ClientTrafficPolicy" and "envoyproxy" in api:
            hits += _versions("envoy-gw-tls-version", doc, off, text, "minVersion", "maxVersion")
            hits += _curves("envoy-gw-curves", doc, off, text, "ecdhCurves")
        elif kind == "Gateway" and "istio.io" in api and "gateway.networking.k8s.io" not in api:
            # Each server of the Gateway has its own tls block: read them one by one,
            # so a weak server is not hidden by another one that sets TLS 1.3.
            starts = [m.start() for m in re.finditer(r"^[ \t]*(?:-[ \t]*)?tls[ \t]*:", doc, re.M)]
            for i, st in enumerate(starts):
                seg = doc[st:starts[i + 1] if i + 1 < len(starts) else len(doc)]
                got = _versions("envoy-istio-tls-version", seg, off + st, text, "minProtocolVersion", "maxProtocolVersion")
                hits += got
                if not got and re.search(r"^[ \t]*(?:-[ \t]*)?(?:tls[ \t]*:[ \t]*\{[^}\n]*)?\bmode[ \t]*:[ \t]*['\"]?(SIMPLE|MUTUAL)\b",
                                         seg, re.M):
                    uncovered.append((configs._line(text, off + st),
                                      "Istio Gateway: TLS versions are not set on its servers (minProtocolVersion)"))
        elif kind in ("Ingress", "Gateway") and configs.is_k8s_tls_manifest(doc) and not _ALB_POLICY.search(doc):
            uncovered.append((line, "Kubernetes %s: %s" % (kind, _NOT_HERE)))
    return hits, uncovered
