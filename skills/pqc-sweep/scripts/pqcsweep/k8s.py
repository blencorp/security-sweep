"""Kubernetes TLS settings: the controller resources that set TLS versions
and groups (Traefik TLSOption, Envoy Gateway ClientTrafficPolicy, Istio
Gateway, AWS Load Balancer Controller annotations, GKE FrontendConfig), and
the Ingress and Gateway objects that terminate TLS through them.

An Ingress or Gateway sets no TLS versions itself: they come from its
controller. It counts as covered when the project holds that controller's
TLS settings; otherwise it is listed as not covered, saying what to add.
"""

import re

from . import configs, rules

_DOC_SPLIT = re.compile(r"^---[ \t]*$", re.M)
_TOP = r"^%s[ \t]*:[ \t]*['\"]?([^'\"\s#]+)"

# Controller names in IngressClass.spec.controller / GatewayClass.spec.controllerName.
_CONTROLLERS = {"k8s.io/ingress-nginx": "nginx", "traefik.io/ingress-controller": "traefik",
                "ingress.k8s.aws/alb": "alb", "gateway.envoyproxy.io/gatewayclass-controller": "envoy-gateway",
                "istio.io/gateway-controller": "istio"}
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


def scan(text):
    """-> (hits, objects, settings) for one YAML file.
    objects: TLS-terminating Ingress/Gateway objects, as dicts.
    settings: what this file holds that covers a controller:
      {"controllers": set(), "frontendconfigs": {name: sslPolicy}, "classes": {name: controller}}"""
    hits, objects = [], []
    settings = {"controllers": set(), "frontendconfigs": {}, "classes": {}}
    text = text.replace("\r\n", "\n")  # a CRLF file: '---' and block lists must still be seen; line numbers are unchanged
    for off, doc in documents(text):
        kind, api = _top(doc, "kind") or "", _top(doc, "apiVersion") or ""
        for m in _ALB_POLICY.finditer(doc):
            line, ev = configs._line(text, off + m.start()), m.group(0).strip()
            got = configs.policy_hits(m.group(2), line, ev, "aws-elb")
            hits.extend(got or [("tls-policy", line, "unrecognized:" + m.group(2), "protocol", ev, m.group(2))])
        if kind == "TLSOption" and "traefik" in api:
            got = _versions("traefik-tls-version", doc, off, text, "minVersion", "maxVersion")
            hits += got + _curves("traefik-curves", doc, off, text, "curvePreferences", _GO_CURVES)
            if got:
                settings["controllers"].add("traefik")
        elif kind == "ClientTrafficPolicy" and "envoyproxy" in api:
            got = _versions("envoy-gw-tls-version", doc, off, text, "minVersion", "maxVersion")
            hits += got + _curves("envoy-gw-curves", doc, off, text, "ecdhCurves")
            if got:
                settings["controllers"].add("envoy-gateway")
        elif kind == "Gateway" and "istio.io" in api and "gateway.networking.k8s.io" not in api:
            got = _versions("envoy-istio-tls-version", doc, off, text, "minProtocolVersion", "maxProtocolVersion")
            hits += got
            if re.search(r"^[ \t]*(?:-[ \t]*)?tls\s*:", doc, re.M) and \
                    re.search(r"^[ \t]*(?:-[ \t]*)?mode\s*:\s*(SIMPLE|MUTUAL)\b", doc, re.M):
                objects.append({"line": configs._line(text, off), "kind": "Istio Gateway", "controller": "istio-gateway",
                                "covered": bool(got)})
        elif kind == "FrontendConfig":
            name, _ = _field(doc, "name")
            pol, _ = _field(doc, "sslPolicy")
            if name and pol:
                settings["frontendconfigs"][name] = pol
        elif kind in ("IngressClass", "GatewayClass"):
            name, _ = _field(doc, "name")
            ctl, _ = _field(doc, "controller" if kind == "IngressClass" else "controllerName")
            if name and ctl:
                settings["classes"][name] = _CONTROLLERS.get(ctl, ctl)
        elif kind == "ConfigMap" and configs.is_ingress_nginx(doc) and "ssl-protocols" in doc:
            settings["controllers"].add("nginx")
        if kind in ("Ingress", "Gateway") and "istio.io" not in api and configs.is_k8s_tls_manifest(doc):
            cls = _field(doc, "ingressClassName" if kind == "Ingress" else "gatewayClassName")[0] or \
                _field(doc, "kubernetes.io/ingress.class")[0]
            objects.append({"line": configs._line(text, off), "kind": kind, "class": cls,
                            "alb_policy": bool(_ALB_POLICY.search(doc)),
                            "frontendconfig": _field(doc, "networking.gke.io/v1beta1.FrontendConfig")[0]})
    return hits, objects, settings


def _guess(cls):
    c = (cls or "").lower()
    for word, ctl in (("nginx", "nginx"), ("traefik", "traefik"), ("alb", "alb"), ("gce", "gce"),
                      ("envoy", "envoy-gateway"), ("istio", "istio")):
        if word in c:
            return ctl
    return None


_NEEDS = {
    "nginx": "an ingress-nginx ConfigMap that sets ssl-protocols",
    "traefik": "a Traefik TLSOption",
    "envoy-gateway": "an Envoy Gateway ClientTrafficPolicy that sets tls.minVersion",
    "alb": "the alb.ingress.kubernetes.io/ssl-policy annotation (the controller's documented default is "
           "ELBSecurityPolicy-2016-08, which allows TLS 1.0)",
    "istio": "the Istio mesh TLS settings, which pqc-sweep does not read",
    "istio-gateway": "minProtocolVersion on its TLS servers",
}


def uncovered(objects, settings, gcp_policy_names):
    """-> [(line, reason)] for objects whose controller's TLS settings are
    not in the project. settings is the union over the project's files."""
    out = []
    for o in objects:
        if o.get("controller") == "istio-gateway":
            if not o["covered"]:
                out.append((o["line"], "Istio Gateway TLS: versions not set here; add " + _NEEDS["istio-gateway"]))
            continue
        ctl = settings["classes"].get(o["class"]) or _guess(o["class"])
        if o["alb_policy"] and ctl in (None, "alb"):
            continue
        if ctl == "gce" or o.get("frontendconfig"):
            pol = settings["frontendconfigs"].get(o.get("frontendconfig") or "")
            if pol and pol in gcp_policy_names:
                continue
            why = ("its FrontendConfig's SSL policy %s is not defined in this project" % pol if pol else
                   "add a FrontendConfig with sslPolicy, and the google_compute_ssl_policy it names")
            out.append((o["line"], "Kubernetes %s (GKE): TLS versions are set in a Google Cloud SSL policy; %s" % (o["kind"], why)))
            continue
        if ctl in settings["controllers"]:
            continue
        what = "Kubernetes %s%s" % (o["kind"], " (class %s)" % o["class"] if o["class"] else "")
        if ctl in _NEEDS:
            out.append((o["line"], "%s: TLS versions and groups are set in the controller; add %s" % (what, _NEEDS[ctl])))
        else:
            out.append((o["line"], "%s: TLS versions and groups are set in a controller pqc-sweep cannot identify" % what))
    return out
