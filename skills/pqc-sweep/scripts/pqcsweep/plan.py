"""pqc-sweep plan: what migrating each finding would take.

Every migration changes behaviour that other code, stored data or other
parties may depend on, so nothing is 'ready to apply': a finding is either
'needs your approval', 'blocked' (with what would have to change first) or
'inventory only' (key material and certificates, which this tool never
changes). Targets come from rules.json; runtime support comes from probes."""

import hashlib
import os
import re
import shutil

from . import inventory, rules, runtimes, snapshot, state

KEY_SOURCES = ("private-key", "certificate", "public-key", "ssh-public-key", "pem", "kms-config")

# Patterns that are the same kind of call site, so a replacement may switch
# between them (md5() -> hash('sha256', ...)). Key establishment and
# signatures change API shape, so for them any pattern at the site counts.
SITE_GROUPS = [
    {"php-hash-fn", "php-hash", "php-digest"}, {"node-tls-min", "node-tls-max", "node-tls-method"},
    {"php-stream-tls", "php-curl-tls"}, {"php-cipher", "php-mcrypt", "sodium-aead-aes", "sodium-secretbox", "sodium-aead-chacha"},
    {"node-cipher", "forge-cipher", "cryptojs", "cryptojs-ecb"}, {"node-hash", "forge-md", "cryptojs"},
    {"node-hmac", "cryptojs"},
    {"py-hashlib", "py-hashlib-new", "py-hashes", "pycryptodome-hash"}, {"py-hmac"},
    {"py-cipher", "py-aead", "pycryptodome-cipher"}, {"py-tls-min", "py-tls-max", "py-tls-protocol"},
]
BINARY_KEYISH = (".p12", ".pfx", ".jks", ".keystore", ".der", ".p7b", ".p7c", ".bks", ".key", ".pem", ".p8", ".pk8")


def _safe_rel(repo, rel):
    """A footprint path must be a plain path inside the project: no '..', no
    absolute path, and no symlink anywhere along it."""
    rel = os.path.normpath(rel).replace(os.sep, "/")
    if os.path.isabs(rel) or rel == ".." or rel.startswith("../"):
        raise ValueError("path is outside the project: %s" % rel)
    cur = repo
    for part in rel.split("/"):
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ValueError("%s is or passes through a symlink; pqc-sweep will not plan changes through it" % rel)
    return rel


_SEP = rb"(?:[ \t]|\\x20|\\u0020|\\040|\\s)"
_KEY_TEXT = re.compile(rb"BEGIN" + _SEP + rb"{1,4}(?:[A-Z0-9]+" + _SEP + rb"{1,4}){0,2}PRIVATE" + _SEP + rb"{1,4}KEY")
_JWK_PRIVATE = re.compile(rb"""(?:\bd|['"]d['"])\s*(?::|=>)\s*['"`][A-Za-z0-9_-]{16,}['"`]""")
_JWK_KTY = re.compile(rb"""(?:\bkty|['"]kty['"])\s*(?::|=>)""")
# Symmetric JWK: kty "oct" with the secret in k.
_JWK_SECRET = re.compile(rb"""(?:\bk|['"]k['"])\s*(?::|=>)\s*['"`][A-Za-z0-9_-]{16,}['"`]""")


def key_material_reason(path):
    """Why this file must never be copied, or None. Fails closed: key-store
    extensions, binary content, PEM private-key markers (also when escaped in
    a string literal) and private JWKs. Other encodings (base64 of a whole
    PEM, keys split across concatenated strings) are not recognised."""
    low = path.lower()
    if low.endswith(BINARY_KEYISH):
        return "is a key or key-store file"
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if b"\0" in data:
        return "is binary"
    if _KEY_TEXT.search(data):
        return "contains private key material"
    if _JWK_KTY.search(data) and (_JWK_PRIVATE.search(data) or _JWK_SECRET.search(data)):
        return "contains a private or secret JWK"
    return None


def fix_dir(run_dir, finding):
    tag = hashlib.sha256(finding["key"].encode("utf-8")).hexdigest()[:8]
    return os.path.join(run_dir, "fixes", "%s-%s" % (finding["id"], tag))


def _runtime_for(f):
    if f["source"] == "config":
        if f["pattern"].startswith("tls-policy"):
            return "provider"
        if f["pattern"].startswith("traefik-"):
            return "traefik"
        return "envoy" if f["pattern"].startswith("envoy-") else "openssl"
    if f["source"] == "ssh-config":
        return "ssh"
    if f["pattern"] == "webcrypto":
        return "browser"
    return {"js": "node", "php": "php", "py": "python"}.get(f["source"])


def _readiness(rt, cap, decl, probes):
    if not cap:
        return {"state": "available", "detail": "no new runtime capability needed"}
    if rt == "envoy":
        return {"state": "unknown",
                "detail": "Envoy uses BoringSSL, which pqc-sweep cannot probe; check that your Envoy build offers the target "
                          "group before changing it"}
    if rt == "traefik":
        return {"state": "unknown",
                "detail": "Traefik uses Go's crypto/tls, which pqc-sweep cannot probe; check that your Traefik release "
                          "offers the target group before changing it"}
    if rt == "browser":
        return {"state": "unknown", "detail": "WebCrypto support depends on the browsers you support; not probed"}
    if rt in ("openssl", "ssh"):
        # The local openssl or ssh says nothing about the server's, so only a
        # command the user gave for the server counts.
        pr = (probes or {}).get(rt)
        if not pr or pr.get("error") or pr.get("local", True):
            what = {"openssl": ("the web server's TLS library", "openssl-cmd", "runs the server's openssl"),
                    "ssh": ("the SSH server's OpenSSH", "ssh-cmd", "runs ssh from the server's OpenSSH")}[rt]
            return {"state": "unknown",
                    "detail": "%s was not probed; scan again with --%s \"<command that %s>\"" % what}
        has = bool((pr.get("caps") or {}).get(cap))
        return {"state": "available" if has else "missing",
                "detail": "%s %s in %s (probed with: %s)" % (cap, "works" if has else "is not available", pr.get("version"), pr["command"])}
    return runtimes.readiness(rt, cap, decl, probes)


def plan_one(f, scan, usage=None):
    """-> plan dict for one finding."""
    if usage and usage != f["usage"] and f["usage"] != "undetermined":
        raise ValueError("--usage is only for findings whose use the code does not show; %s is a %s use" % (f["id"], f["usage"]))
    usage = usage or f["usage"]
    p = {"id": f["id"], "key": f["key"], "file": f["file"], "line": f["line"], "algorithm": f["algorithm"],
         "usage": usage, "class": f["class"], "evidence": f["evidence"], "footprint": [f["file"]]}
    if f["source"] in KEY_SOURCES:
        p["status"] = "inventory only"
        if f["source"] == "kms-config":
            p["why"] = ("A key in a cloud KMS. Its algorithm cannot be changed in place: create a new key with the target "
                        "algorithm in the KMS, move its users over, then retire this one.")
        elif f["source"] == "private-key":
            p["why"] = ("A private key is committed to the repository. pqc-sweep never reads, moves or rotates key "
                        "material: remove it from the repository and rotate it through your key management.")
        else:
            p["why"] = ("Certificates and keys are replaced through your PKI or key management, not by editing this "
                        "file. Plan the replacement there; this entry stays in the inventory.")
        p["footprint"] = []
        return p
    if usage == "decryption":
        p["status"] = "inventory only"
        p["why"] = ("Decryption reads data protected earlier. Keep it until that data is re-encrypted; migrate the "
                    "matching encryption finding instead.")
        p["footprint"] = []
        return p
    if f["algorithm"] == "dynamic" or f["algorithm"].startswith("unrecognized:"):
        p["status"] = "blocked"
        p["why"] = "The algorithm is not known from the code here. Find where it is chosen and classify it first."
        return p
    if usage == "undetermined" or f["algorithm"] == "UNKNOWN-PUBLIC-KEY":
        p["status"] = "blocked"
        if f["algorithm"] == "UNKNOWN-PUBLIC-KEY":
            p["why"] = ("The key type is set where the key is created or loaded, not here. Find and migrate the finding "
                        "that creates or loads the key.")
        else:
            p["why"] = ("%s can sign or establish keys; the code here does not say which. Find out, then re-plan with "
                        "--usage signature or --usage key-establishment." % f["algorithm"])
        return p
    route = usage
    if f["source"] == "ssh-config":
        blocked = _ssh_blocked(f, usage)
        if blocked:
            p["status"] = "blocked"
            p["why"] = blocked
            return p
        if f["pattern"] == "ssh-kex-removed-ntru":
            p["status"] = "inventory only"
            p["why"] = rules.algo(f["algorithm"])["status"] + ". No change is recommended; this is for review."
            p["footprint"] = []
            return p
        route = _ssh_route(f)
    elif f["pattern"] == "tls-policy-kex":
        if not f.get("hybrid_example"):
            p["status"] = "blocked"
            p["why"] = ("%s lists no TLS policy with hybrid ML-KEM key exchange (see %s)."
                        % (f.get("provider", "The provider"), f.get("policy_source", "sources")))
            return p
        route = "tls-policy-key-establishment"
    elif usage == "key-establishment" and (f["source"] == "config" or f["pattern"] in ("node-tls-groups", "py-tls-groups")):
        route = "tls-key-establishment"
    mig = rules.load()["migrations"].get(route)
    if not mig:
        p["status"] = "blocked"
        p["why"] = "No migration rule for usage '%s'." % usage
        return p
    p["target"] = mig["target"]
    p["target_algorithms"] = (mig.get("check") or {}).get("algorithms", [])
    p["target_token"] = (mig.get("check") or {}).get("token")
    p["compatibility"] = mig["interop"]
    if mig.get("note"):
        p["note"] = mig["note"]
    cap = mig["runtime_needs"][0] if mig["runtime_needs"] else None
    if usage == "protocol" and f.get("note", "").startswith("TLS 1.3 is already enabled"):
        p["target"] = "optional: allow only TLS 1.3 (TLS 1.3 is already supported)"
    if f["pattern"] in ("ssh-member", "ssh-sha1"):
        p["target"] = "remove %s from %s, changing nothing else on the line" % (f["member"], f["keyword"])
    if f["pattern"] == "tls-policy-kex":
        p["target"] = "%s, such as %s" % (mig["target"], f["hybrid_example"])
        if f.get("policy_from"):
            p["note"] = "The policy name comes from %s; change it there." % f["policy_from"]
    rt = _runtime_for(f)
    ready = _readiness(rt, cap, scan["runtimes"]["declared"], scan["runtimes"]["probes"])
    p["readiness"] = ready
    if ready["state"] == "available":
        p["status"] = "needs your approval"
        p["why"] = "Changes behaviour other code, stored data or other parties may rely on (see compatibility)."
    else:
        p["status"] = "blocked"
        p["why"] = ready["detail"] + (". Upgrading the runtime or adding a library is a separate change; pqc-sweep "
                                      "does not add dependencies." if ready["state"] == "missing" else "")
    return p


def _ssh_route(f):
    """Which rules.json migration an OpenSSH finding takes."""
    if f["pattern"] == "ssh-kex-removed":
        return "ssh-kex-unremove"
    if f["pattern"] in ("ssh-member", "ssh-sha1"):
        return "ssh-remove-algorithm"
    if f["pattern"].startswith("ssh-cipher"):
        return "ssh-cipher-first"
    if f["pattern"].startswith("ssh-mac"):
        return "ssh-mac-first"
    return "ssh-key-establishment"


def _ssh_blocked(f, usage):
    if f["pattern"] in ("ssh-member", "ssh-sha1", "ssh-kex-removed"):
        return None
    if f["pattern"].endswith("-added"):
        return ("'+' adds %s to the default list of the OpenSSH version in use, so that version's default stays "
                "preferred and the repository does not show what it is. Removing the added algorithm is a decision "
                "about the peers that need it; check which do first." % f["algorithm"])
    if usage in ("signature", "signature-verification"):
        return ("OpenSSH has no post-quantum signature algorithm yet (\"OpenSSH will add support for post-quantum "
                "signature algorithms in the future\", OpenSSH post-quantum page). Host and user keys are replaced "
                "through your key management once it does; pqc-sweep never creates or reads keys.")
    return None


def unblock(f, p):
    """What would have to change for a blocked finding to be migrated: one
    line for the blocked-findings table. Derived from why it is blocked."""
    if p.get("status") != "blocked":
        return None
    why = p.get("why", "")
    ready = (p.get("readiness") or {}).get("state")
    if "key material" in why or "binary" in why and "never copies" in why:
        return "move the key out of the planned file (and rotate it), then plan again"
    if f["algorithm"] == "dynamic" or f["algorithm"].startswith("unrecognized:"):
        return "find where the algorithm is chosen, or what this name is, and classify it"
    if f["algorithm"] == "UNKNOWN-PUBLIC-KEY":
        return "find where the key is created or loaded and migrate that finding"
    if p["usage"] == "undetermined":
        return "find out whether the key signs or establishes keys, then plan with --usage"
    if f.get("source") == "ssh-config" and f["pattern"].endswith("-added"):
        return "find out which peers need the appended algorithm; remove it once none do"
    if f.get("source") == "ssh-config" and p["usage"] in ("signature", "signature-verification"):
        return "an OpenSSH release with a post-quantum signature algorithm, then new host and user keys"
    if ready == "unknown" and why.startswith("Envoy"):
        return "confirm that your Envoy build offers the hybrid group, outside pqc-sweep"
    if ready == "unknown" and why.startswith("Traefik"):
        return "confirm that your Traefik release offers the hybrid group, outside pqc-sweep"
    if f.get("pattern") == "tls-policy-kex":
        return "a %s TLS policy with hybrid ML-KEM key exchange, when the provider offers one" % f.get("provider", "provider")
    if ready == "unknown":
        m = re.search(r"--[\w-]+-cmd", why)
        return "probe the runtime production uses: scan again with %s" % (m.group(0) if m else "the matching --*-cmd")
    if ready == "missing":
        m = re.match(r"(\S+) is not available in (.+?) \(", p["readiness"].get("detail", ""))
        if m:
            return "%s in %s: upgrade it or add a library, as a separate change" % (m.group(1), m.group(2))
        return "a runtime or library that supports the target, as a separate change"
    return "see why"


def priority(p):
    """1-based tier from rules.json 'priorities': a tier naming the finding's
    class wins (already disallowed comes first), then one naming its usage;
    the last tier takes the rest."""
    tiers = rules.load()["priorities"]
    for i, t in enumerate(tiers, 1):
        if p["class"] in t.get("classes", []):
            return i
    for i, t in enumerate(tiers, 1):
        if p["usage"] in t["usages"]:
            return i
    return len(tiers)


def plan_all(scan):
    """Plans in priority order (already disallowed, key establishment,
    signatures, the rest), keeping the scan's order, and so its IDs, within a
    tier."""
    plans = [plan_one(f, scan) for f in scan["findings"]]
    roles = {f["id"]: f.get("role") for f in scan["findings"]}
    by_id = {f["id"]: f for f in scan["findings"]}
    for p in plans:
        p["priority"] = priority(p)
        u = unblock(by_id[p["id"]], p)
        if u:
            p["unblock"] = u
        if roles.get(p["id"]):
            p["role"] = roles[p["id"]]
    # Within a tier, CA certificates first: everything they issued depends on them.
    rank = {"possible root": 0, "CA": 1}
    return sorted(plans, key=lambda p: (p["priority"], rank.get(p.get("role"), 2)))


def find(scan, fid):
    for f in scan["findings"] + scan["inventory"]:
        if f["id"].lower() == fid.lower():
            return f
    raise ValueError("no finding %s in the scan; run scan again if the project changed" % fid)


def prepare(repo, run_dir, scan, fid, usage=None, approve=False, allow_files=()):
    """plan --fix: re-check the finding is still there, and when approved,
    snapshot the project and save the footprint files for revert."""
    f = find(scan, fid)
    if f["id"].startswith("I"):
        raise ValueError("%s is an inventory item (%s), not a finding to migrate" % (f["id"], f["class"]))
    now = [x["key"] for x in inventory.rescan_files(repo, [f["file"]])]
    if f["key"] not in now:
        raise ValueError("%s (%s at %s) is no longer in the project; run scan again" % (f["id"], f["evidence"], f["file"]))
    p = plan_one(f, scan, usage)
    if p["status"] != "needs your approval":
        return p, None
    allowed = [_safe_rel(repo, a) for a in allow_files]
    p["footprint"] = sorted({_safe_rel(repo, x) for x in p["footprint"]} | set(allowed))
    p["allowed_files"] = sorted(allowed)
    keyed = [(x, key_material_reason(os.path.join(repo, x))) for x in p["footprint"]]
    keyed = [(x, r) for x, r in keyed if r]
    if keyed:
        p["status"] = "blocked"
        p["why"] = ("%s. pqc-sweep never copies key material or binary files, and revert needs a copy of every planned "
                    "file. Move any key out of the file first (and rotate it), then plan again."
                    % "; ".join("%s %s" % (x, r) for x, r in keyed))
        return p, None
    if not approve:
        return p, None
    d = fix_dir(run_dir, f)
    if os.path.exists(d):
        shutil.rmtree(d)
    before = os.path.join(d, "before")
    for rel in p["footprint"]:
        src = os.path.join(repo, rel)
        if os.path.isfile(src):
            os.makedirs(os.path.dirname(os.path.join(before, rel)), exist_ok=True)
            shutil.copyfile(src, os.path.join(before, rel))
    modes, lines = {}, {}
    for rel in p["footprint"]:
        src = os.path.join(repo, rel)
        if os.path.isfile(src):
            modes[rel] = os.stat(src).st_mode & 0o7777
            with open(src, "rb") as fh:
                lines[rel] = fh.read().count(b"\n")
    counts = {}
    for x in inventory.rescan_files(repo, p["footprint"]):
        counts[x["key"]] = counts.get(x["key"], 0) + 1
    rec = {"plan": p, "finding": f, "approved": True, "seq": state.next_seq(run_dir),
           "snapshot": snapshot.take(repo), "before_counts": counts, "created_at": inventory._now(),
           "scan_at": scan.get("generated_at"), "modes": modes, "line_counts": lines}
    state.write_json(os.path.join(d, "plan.json"), rec)
    return p, d


def prompt(repo, p, script):
    lines = [
        "Migrate %s: %s (%s) at %s:%d" % (p["id"], p["algorithm"], p["usage"], p["file"], p["line"]),
        "  Matched:       %s" % p["evidence"],
        "  Target:        %s" % p["target"],
        "  Compatibility: %s" % p["compatibility"],
    ]
    if p.get("note"):
        lines.append("  Note:          %s" % p["note"])
    lines += [
        "  Change only:   %s" % ", ".join(p["footprint"]),
        "",
        "Rules for this change:",
        "  - Change only this one use. Other findings in the same file stay as they are.",
        "  - Use only the runtime's built-in cryptography or libraries already installed. Do not add a dependency.",
        "  - Keep behaviour for existing data where the compatibility note requires it (read old, write new).",
    ]
    if p.get("allowed_files"):
        lines.append("  - You may edit %s only as approved (for example a test that asserts the old output)." %
                     ", ".join(p["allowed_files"]))
    else:
        lines.append("  - Do not edit tests. If a test asserts the old algorithm's output, stop and report it.")
    lines += ["", "Then run: %s check %s --repo %s" % (script, p["id"], repo)]
    return "\n".join(lines)
