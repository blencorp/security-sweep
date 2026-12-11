"""pqc-sweep scan: inventory the cryptography a project uses.

Sources: JavaScript/TypeScript and PHP code, web server TLS configuration,
OpenSSH configuration, PEM/SSH key and certificate files, and cryptography libraries in lockfiles. Every
recognised primitive is recorded, approved ones included, so that when a new
weakness is disclosed the team can ask "where do we use X". The result is
INCOMPLETE when something could not be classified or was not scanned."""

import datetime
import fnmatch
import os
import re
import time

from . import __version__, configs, facets, k8s, keys, lockfiles, patterns, pylocks, rules, runtimes, signing, snapshot

MAX_BYTES = 2 * 1024 * 1024
# scan.json layout version: bump when a field changes meaning or goes away.
SCHEMA = 1

NOT_SCANNED = {
    ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".rb": "Ruby", ".cs": "C#",
    ".rs": "Rust", ".swift": "Swift", ".c": "C/C++", ".h": "C/C++", ".cc": "C/C++", ".cpp": "C/C++",
    ".hpp": "C/C++", ".scala": "Scala", ".ex": "Elixir", ".exs": "Elixir", ".dart": "Dart",
    ".m": "Objective-C", ".pl": "Perl", ".lua": "Lua", ".sh": "shell", ".bash": "shell", ".ps1": "PowerShell",
}

BLIND_SPOTS = (
    "Cryptography inside dependencies, the runtime, managed services, load balancers, CDNs or a TLS proxy in front of the app "
    "is not visible in this repository. Dependencies are listed as context only.",
    "Patterns find the common APIs; cryptography reached through other wrappers is not seen. Zero findings never means "
    "the project has no quantum-vulnerable cryptography.",
)


def _now():
    fixed = os.environ.get("PQC_SWEEP_NOW")
    if fixed:
        return fixed
    return datetime.datetime.fromtimestamp(time.time(), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None, "larger than 2 MB"
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return None, str(e)
    if b"\0" in data[:8192]:
        return None, "binary"
    return data.decode("utf-8", "replace"), None


def classify(algo, usage=None):
    """-> (class, status, ref) for a rule name, 'dynamic' or 'unrecognized:x'.
    A rule may classify a use differently, e.g. TDEA decryption is legacy use."""
    if algo == "dynamic":
        return "review", "Algorithm chosen at run time (a variable); the inventory cannot classify it", None
    if algo.startswith("unrecognized:"):
        return "review", "Unrecognized algorithm name '%s'" % algo.split(":", 1)[1], None
    r = rules.algo(algo)
    if not r:
        return "review", "No rule for %s" % algo, None
    if usage and isinstance(r.get(usage), dict):
        return r[usage]["class"], r[usage]["status"], r["ref"]
    return r["class"], r["status"], r["ref"]


def _finding(rel, line, source, pid, algo, usage, evidence, token=None, **extra):
    cls, status, ref = classify(algo, usage)
    # The key keeps the whole matched text, so two long lines that share
    # their first 80 characters stay two findings; the evidence shown is cut.
    evidence = re.sub(r"\s+", " ", evidence).strip()
    f = {"file": rel, "line": line, "source": source, "pattern": pid, "algorithm": algo, "usage": usage,
         "class": cls, "status": status, "ref": ref, "evidence": evidence[:80], "token": token,
         "key": "|".join((pid, rel, algo, evidence))}
    if cls in ("quantum-vulnerable",) or (cls == "review" and usage in ("signature", "key-establishment", "undetermined")
                                          and algo == "UNKNOWN-PUBLIC-KEY"):
        f["deadlines"] = rules.deadlines(usage)
    elif usage == "protocol" and cls == "not-tls13":
        f["deadlines"] = rules.deadlines("protocol")
    f.update(extra)
    if algo == "TLS<1.3" and "tlsv1.3" in (token or "").lower():
        f["note"] = ("TLS 1.3 is already enabled. The quoted federal requirement is to support TLS 1.3; turning the older "
                     "versions off is a separate compatibility choice")
    f["facets"] = facets.of_finding(f)
    return f


_SIG_BITS = {"digitalSignature", "nonRepudiation", "keyCertSign", "cRLSign"}
_KE_BITS = {"keyEncipherment", "keyAgreement", "dataEncipherment"}


def _cert_key_usage(it, usage):
    """What a certificate's own key is for: a CA key signs certificates;
    otherwise keyUsage decides; without keyUsage it stays what the key type
    says (often undetermined)."""
    ku = set(it.get("key_usage") or [])
    if it.get("role") in ("CA", "possible root") or "keyCertSign" in ku:
        return "signature"
    if ku:
        s, e = bool(ku & _SIG_BITS), bool(ku & _KE_BITS)
        if s != e:
            return "signature" if s else "key-establishment"
        return "undetermined"
    return usage


def _issuer_signature(rel, it):
    """The signature the issuer put on the certificate, classified on its own:
    an ML-DSA key in a certificate signed with RSA still depends on RSA. A weak
    hash in that signature (SHA-1, MD5, SHA-224) sets the class."""
    name = "%s%s" % (it["sig_algo"], ("-" + it["sig_hash"]) if it.get("sig_hash") else "")
    extra = {"sig_algo": it["sig_algo"], "role": it.get("role")}
    if it.get("sig_hash"):
        extra["sig_hash"] = it["sig_hash"]
    if it.get("sig_params"):
        extra["params"] = it["sig_params"]
    f = _finding(rel, it["line"], "certificate", "cert-issuer-signature", it["sig_algo"], "signature",
                 "CERTIFICATE signed by its issuer with %s" % name, name, **extra)
    if it.get("sig_hash") in ("SHA-1", "MD5", "SHA-224"):
        cls, status, ref = classify(it["sig_hash"], "signature")
        f.update({"class": cls, "status": "%s (signature hash %s)" % (status, it["sig_hash"]), "ref": ref})
        f.pop("deadlines", None)
    return f


def _key_findings(rel, items):
    out = []
    for it in items:
        k = it["kind"]
        if k == "private-key":
            t = it["key_type"]
            algo = {"RSA": "RSA", "EC": "EC", "DSA": "DSA"}.get(t, "UNKNOWN-PUBLIC-KEY")
            f = _finding(rel, it["line"], "private-key", "pem-private-key", algo, "undetermined",
                         "%s (contents not read)" % it["label"], t, note="Private key committed to the repository")
            if algo == "UNKNOWN-PUBLIC-KEY":
                f["status"] = "Private key file; its contents are not read, so its type is unknown"
            out.append(f)
        elif k in ("certificate", "public-key", "ssh-public-key"):
            key = it["key"]
            algo, usage = key["algo"], key["usage"]
            if k == "certificate":
                usage = _cert_key_usage(it, usage)
                if algo == "EC" and usage != "undetermined":
                    algo = "ECDSA" if usage == "signature" else "ECDH"
            desc = [algo]
            if key.get("bits"):
                desc.append("%d-bit" % key["bits"])
            if key.get("curve"):
                desc.append(key["curve"])
            extra = {k2: key[k2] for k2 in ("bits", "curve", "type", "params") if key.get(k2)}
            if k == "certificate":
                extra.update({k2: it[k2] for k2 in ("role", "key_usage", "eku", "self_issued") if it.get(k2) is not None})
                extra["not_after"] = it.get("not_after")
                extra["signed_with"] = "%s%s" % (it["sig_algo"], ("-" + it["sig_hash"]) if it.get("sig_hash") else "")
                extra["sig_algo"] = it["sig_algo"]
                if it.get("sig_hash"):
                    extra["sig_hash"] = it["sig_hash"]
                desc.append(it["role"])
                desc.append("signed with " + extra["signed_with"])
                if it.get("not_after"):
                    desc.append("expires " + it["not_after"])
            label = {"certificate": "CERTIFICATE", "public-key": "PUBLIC KEY", "ssh-public-key": "SSH public key"}[k]
            if k == "ssh-public-key" and re.match(r"ssh_host_\w+_key\.pub$", os.path.basename(rel)):
                label = "SSH host key"
                extra["role"] = "SSH host key"
            f = _finding(rel, it["line"], k, "pem-" + k, algo, usage, "%s (%s)" % (label, ", ".join(desc)),
                         key.get("curve") or key.get("type") or key["algo"], **extra)
            na = extra.get("not_after") or ""
            if f["class"] == "quantum-vulnerable" and na[:4].isdigit():
                if int(na[:4]) > 2035:
                    f["note"] = "Valid until %s, after NIST disallows quantum-vulnerable signatures (after 2035, IR 8547 Table 2)" % na
                elif int(na[:4]) > 2030:
                    f["note"] = "Valid until %s, after NIST deprecates quantum-vulnerable signatures (after 2030, IR 8547 Table 2)" % na
            out.append(f)
            if k == "certificate":
                out.append(_issuer_signature(rel, it))
        elif k == "unparsed-pem":
            out.append(_finding(rel, it["line"], "pem", "pem-unparsed", "unrecognized:" + it["label"], "undetermined",
                                "%s (could not be parsed)" % it["label"]))
    return out


def _dependencies(repo, files, exclude=()):
    """Lockfiles among the project's own files: git-ignored directories
    (vendor/, web/core/ in a Composer-built Drupal site) are not the team's
    project, the same rule the code scan uses. -> (deps, problems, notes)."""
    pkgs = rules.load()["packages"]
    own = set(files)
    locks, not_checked = lockfiles.discover(repo)
    locks = [lk for lk in locks + pylocks.discover(files) if lk["path"] in own and not excluded(lk["path"], exclude)]
    not_checked = [nc for nc in not_checked if nc["path"] in own and not excluded(nc["path"], exclude)]
    deps, problems, notes = [], [], []
    listed = {lk["path"] for lk in locks}
    queue = list(locks)
    done = set()
    while queue:
        lk = queue.pop(0)
        if lk["path"] in done:
            continue
        done.add(lk["path"])
        table = pkgs["composer"] if lk["manager"] == "composer" else \
            pkgs["pypi"] if lk["manager"] in pylocks.MANAGERS else pkgs["npm"]
        manifest = None
        if lk["manifest"]:
            try:
                manifest = lockfiles.read_json(os.path.join(repo, lk["manifest"]))
            except (ValueError, OSError):
                manifest = None
        try:
            with open(os.path.join(repo, lk["path"]), "rb") as f:
                content = f.read()
            if lk["manager"] in pylocks.MANAGERS:
                entries, includes, unpinned = pylocks.parse(lk["manager"], content)
            else:
                entries, includes, unpinned = lockfiles.parse(lk["manager"], content, manifest), [], 0
        except (lockfiles.LockfileError, pylocks.LockfileError, OSError) as e:
            problems.append("%s: %s" % (lk["path"], e))
            continue
        for inc in includes:
            target = os.path.normpath(os.path.join(os.path.dirname(lk["path"]), inc)).replace(os.sep, "/")
            if target.startswith("../") or os.path.isabs(inc) or target not in own:
                problems.append("%s: includes %s, which is not a file of this project" % (lk["path"], inc))
            elif excluded(target, exclude):
                continue  # skipped at the user's request, like a lockfile matching --exclude
            elif target not in listed:
                queue.append({"path": target, "manager": "pip", "manifest": None})
        if unpinned:
            notes.append("%s: %d requirement(s) without an exact version: what they install, and the libraries they "
                         "pull in, are decided at install time and are not listed here" % (lk["path"], unpinned))
        seen = set()
        for e in entries:
            if e["name"] in table and (e["name"], e["version"]) not in seen:
                seen.add((e["name"], e["version"]))
                deps.append({"name": e["name"], "version": e["version"], "lockfile": lk["path"],
                             "direct": e["direct"], "dev": e["dev"], "provides": table[e["name"]]})
    for nc in not_checked:
        problems.append("%s: no lockfile, so the cryptography libraries it pulls in are unknown" % nc["path"])
    deps.sort(key=lambda d: (d["lockfile"], not d["direct"], d["name"]))
    return deps, problems, notes


def excluded(rel, patterns_):
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*") for p in patterns_)


class DiskSource:
    """The project as it is on disk."""

    def __init__(self, repo):
        self.repo = repo

    def islink(self, rel):
        return os.path.islink(os.path.join(self.repo, rel))

    def isfile(self, rel):
        return os.path.isfile(os.path.join(self.repo, rel))

    def read(self, rel):
        return _read(os.path.join(self.repo, rel))


def _seven(hit):
    """Config scanners return (pid, line, algo, usage, evidence, token[, extra])."""
    return hit if len(hit) == 7 else tuple(hit) + ({},)


def _new_project():
    return {"k8s_objects": [], "k8s": {"controllers": set(), "frontendconfigs": {}, "classes": {}},
            "tf_deferred": [], "tf_index": {"vars": {}, "gcp_ssl": set(), "gcp_names": set()}}


def _other_configs(rel, ext, text, is_haproxy, is_tf, unresolved, project):
    """HAProxy, Envoy, Kubernetes and Terraform TLS settings, and KMS key specs.
    project collects what the cross-file pass in scan_files needs."""
    hits = []
    if is_haproxy:
        hits += configs.scan_haproxy(text)
    if ext in (".yml", ".yaml", ".json"):
        if configs.is_envoy(text):
            hits += configs.scan_envoy(text)
        if configs.is_ingress_nginx(text):
            hits += configs.scan_ingress_nginx(text)
        if ext != ".json" and re.search(r"^kind[ \t]*:", text, re.M):
            k_hits, objects, settings = k8s.scan(text)
            hits += k_hits
            project["k8s_objects"].extend(dict(o, file=rel) for o in objects)
            for k in ("controllers",):
                project["k8s"][k] |= settings[k]
            for k in ("frontendconfigs", "classes"):
                project["k8s"][k].update(settings[k])
    if is_tf:
        tf, names, deferred = configs.scan_terraform(text)
        hits += tf
        unresolved.extend((rel, line, name) for line, name in names)
        project["tf_deferred"].extend((rel, d) for d in deferred)
        configs.terraform_index(text, project["tf_index"])
    return hits


def scan_files(source, files):
    """The per-file part of a scan, over any source of files (the working
    tree, or a git revision for `scan --base`)."""
    findings, warnings, signing_items, unresolved = [], [], [], []
    project = _new_project()
    scanned = {"js": 0, "php": 0, "py": 0, "config": 0, "keys": 0}
    not_scanned, skipped = {}, []
    for rel in files:
        low = rel.lower()
        if source.islink(rel):
            if patterns.lang_of(rel) or configs.is_config(rel) or configs.is_ssh_config(rel) or configs.is_haproxy(rel) or \
                    low.endswith((".pem", ".crt", ".cer", ".key", ".pub", ".tf", ".yml", ".yaml", ".json")):
                skipped.append({"path": rel, "reason": "symlink, not followed"})
            continue
        if not source.isfile(rel):
            continue
        ext = os.path.splitext(low)[1]
        if low.endswith(keys.BINARY_STORES):
            skipped.append({"path": rel, "reason": "binary key store, not inspected"})
            continue
        if ext in NOT_SCANNED:
            not_scanned[NOT_SCANNED[ext]] = not_scanned.get(NOT_SCANNED[ext], 0) + 1
            continue
        if low.endswith(".min.js"):
            skipped.append({"path": rel, "reason": "minified bundle, not scanned"})
            continue
        lang = patterns.lang_of(rel)
        is_conf = configs.is_config(rel)
        is_caddy = os.path.basename(low) == "caddyfile"
        is_ssh = configs.is_ssh_config(rel)
        if pylocks.manager(os.path.basename(rel)):
            continue  # read as a lockfile (see _dependencies)
        if configs.is_ipsec(rel):
            # Never read: ipsec.secrets holds keys, and IPsec proposals are not parsed.
            skipped.append({"path": rel, "reason": "IPsec configuration, not scanned"})
            continue
        is_haproxy = configs.is_haproxy(rel)
        is_tf = ext == ".tf"
        might_key = ext in (".pem", ".crt", ".cer", ".key", ".pub", ".cert", ".csr") or lang or is_conf or \
            os.path.basename(low) in ("authorized_keys", "authorized_keys2")
        if not (lang or is_conf or is_caddy or is_ssh or is_haproxy or is_tf or might_key or
                ext in ("", ".txt", ".env", ".yml", ".yaml", ".json")):
            continue
        text, err = source.read(rel)
        if text is None:
            if lang or is_conf or is_caddy or is_ssh or is_haproxy or is_tf or ext in (".pem", ".crt", ".cer", ".key", ".pub"):
                skipped.append({"path": rel, "reason": "binary content, not scanned" if err == "binary" else err})
            continue
        signing_items.extend(signing.scan_text(rel, text, is_ssh and configs.is_ssh_server_config(rel)))
        if lang:
            scanned[lang] += 1
            hits, warning = patterns.scan_text(text, lang)
            if warning:
                warnings.append("%s: %s" % (rel, warning))
            for pid, line, algo, usage, ev, tok in hits:
                findings.append(_finding(rel, line, lang, pid, algo, usage, ev, tok))
        if is_conf or is_caddy:
            scanned["config"] += 1
            hits = configs.scan_caddy(text) if is_caddy else configs.scan_text(text)
            for pid, line, algo, usage, ev, tok, extra in map(_seven, hits):
                findings.append(_finding(rel, line, "config", pid, algo, usage, ev, tok, **extra))
        for pid, line, algo, usage, ev, tok, extra in map(_seven, _other_configs(rel, ext, text, is_haproxy, is_tf, unresolved,
                                                                                 project)):
            findings.append(_finding(rel, line, "kms-config" if pid == "tf-kms-key" else "config", pid, algo, usage, ev, tok,
                                     **extra))
        if is_ssh:
            scanned["config"] += 0 if (is_conf or is_caddy) else 1
            for pid, line, algo, usage, ev, tok, extra in configs.scan_ssh(text, configs.is_ssh_server_config(rel)):
                findings.append(_finding(rel, line, "ssh-config", pid, algo, usage, ev, tok, **extra))
        if "-----BEGIN " in text or ext == ".pub" or os.path.basename(low) in ("authorized_keys", "authorized_keys2"):
            items = keys.scan_text(text)
            if items:
                scanned["keys"] += 1
                findings.extend(_key_findings(rel, items))

    # Cross-file: Terraform variables and policy references, and which
    # Kubernetes controllers have their TLS settings in the project.
    for rel in files:
        if rel.lower().endswith((".tfvars",)) and not source.islink(rel) and source.isfile(rel):
            text, _ = source.read(rel)
            if text is not None:
                configs.tfvars_index(text, project["tf_index"])
    for rel, d in project["tf_deferred"]:
        hits, name = configs.resolve_terraform(d, project["tf_index"])
        for pid, line, algo, usage, ev, tok, extra in map(_seven, hits):
            findings.append(_finding(rel, line, "config", pid, algo, usage, ev, tok, **extra))
        if name:
            unresolved.append((rel, d[0], name))
    for o in project["k8s_objects"]:
        for line, reason in k8s.uncovered([o], project["k8s"], project["tf_index"]["gcp_names"]):
            skipped.append({"path": "%s:%d" % (o["file"], line), "reason": reason})
    for rel, line, name in unresolved:
        skipped.append({"path": "%s:%d" % (rel, line),
                        "reason": "TLS policy \"%s\" is not a policy pqc-sweep lists, or is not set in this project: its "
                                  "versions and groups are unknown" % name})
    return findings, warnings, signing_items, scanned, not_scanned, skipped


def run(repo, node_cmd=None, php_cmd=None, openssl_cmd=None, exclude=(), ssh_cmd=None, python_cmd=None):
    all_files = snapshot.project_files(repo)
    files = [f for f in all_files if not excluded(f, exclude)]
    n_excluded = len(all_files) - len(files)
    incomplete = []
    findings, warnings, signing_items, scanned, not_scanned, skipped = scan_files(DiskSource(repo), files)

    deps, dep_problems, dep_notes = _dependencies(repo, files, exclude)
    decl = runtimes.declared(repo, files)
    probes = runtimes.probe(node_cmd, php_cmd, openssl_cmd, ssh_cmd, python_cmd)

    dynamic = [f for f in findings if f["algorithm"] == "dynamic"]
    if dynamic:
        incomplete.append("%d call(s) choose the algorithm at run time and could not be classified" % len(dynamic))
    keyless = [f for f in findings if f["algorithm"] == "UNKNOWN-PUBLIC-KEY" and f["source"] != "private-key"]
    if keyless:
        incomplete.append("%d public-key operation(s) whose key type is set elsewhere could not be classified" % len(keyless))
    unread = [f for f in findings if f["algorithm"] == "UNKNOWN-PUBLIC-KEY" and f["source"] == "private-key"]
    if unread:
        incomplete.append("%d private key file(s) of unknown type (contents are never read)" % len(unread))
    unknown = [f for f in findings if f["algorithm"].startswith("unrecognized:")]
    if unknown:
        incomplete.append("%d use(s) name an algorithm or file format this tool does not recognise: %s" % (
            len(unknown), ", ".join(sorted({f["algorithm"].split(":", 1)[1] for f in unknown}))))
    for lang_name, n in sorted(not_scanned.items()):
        incomplete.append("%d %s file(s) not scanned (language not supported)" % (n, lang_name))
    for s in skipped:
        incomplete.append("%s: %s" % (s["path"], s["reason"]))
    incomplete.extend(dep_problems)
    incomplete.extend(warnings)

    findings.sort(key=lambda f: (rules.CLASS_ORDER.get(f["class"], 99), f["file"], f["line"], f["pattern"]))
    attention = [f for f in findings if rules.needs_attention(f["class"])]
    inventory = [f for f in findings if not rules.needs_attention(f["class"])]
    for i, f in enumerate(attention, 1):
        f["id"] = "F%d" % i
    for i, f in enumerate(inventory, 1):
        f["id"] = "I%d" % i

    return {
        "tool": "pqc-sweep", "version": __version__, "schema": SCHEMA, "repo": repo, "generated_at": _now(),
        "status": "INCOMPLETE" if incomplete else "COMPLETE", "incomplete": incomplete,
        "coverage": {"scanned": scanned, "not_scanned": not_scanned, "skipped": skipped, "excluded": list(exclude),
                     "lockfile_problems": dep_problems, "warnings": warnings},
        "findings": attention, "inventory": inventory, "dependencies": deps, "signing": signing_items,
        "runtimes": {"declared": decl, "probes": probes},
        "blind_spots": list(BLIND_SPOTS) + dep_notes + (["%d file(s) skipped at your request (--exclude %s)" % (n_excluded, " ".join(exclude))]
                                            if n_excluded else []),
        "sources": rules.load()["sources"],
    }


def _tf_index(repo):
    """Terraform variables and Google SSL policies across the project, so a
    rescan of one file resolves its references the way the scan did."""
    index = _new_project()["tf_index"]
    for rel in snapshot.project_files(repo):
        low = rel.lower()
        if low.endswith((".tf", ".tfvars")) and not os.path.islink(os.path.join(repo, rel)):
            text, _ = _read(os.path.join(repo, rel))
            if text is not None:
                (configs.terraform_index if low.endswith(".tf") else configs.tfvars_index)(text, index)
    return index


def rescan_files(repo, rels, with_warnings=False):
    """Findings (attention and inventory) in just these files, for check.
    With with_warnings, also returns why a file could not be fully read."""
    out, warnings = [], []
    index = None
    for rel in rels:
        path = os.path.join(repo, rel)
        if not os.path.isfile(path):
            continue
        text, err = _read(path)
        if text is None:
            warnings.append("%s: %s" % (rel, err))
            continue
        lang = patterns.lang_of(rel)
        if lang:
            hits, warning = patterns.scan_text(text, lang)
            if warning:
                warnings.append("%s: %s" % (rel, warning))
            for pid, line, algo, usage, ev, tok in hits:
                out.append(_finding(rel, line, lang, pid, algo, usage, ev, tok))
        if configs.is_config(rel) and os.path.basename(rel.lower()) != "caddyfile":
            for pid, line, algo, usage, ev, tok, extra in map(_seven, configs.scan_text(text)):
                out.append(_finding(rel, line, "config", pid, algo, usage, ev, tok, **extra))
        if os.path.basename(rel.lower()) == "caddyfile":
            for pid, line, algo, usage, ev, tok, extra in map(_seven, configs.scan_caddy(text)):
                out.append(_finding(rel, line, "config", pid, algo, usage, ev, tok, **extra))
        if configs.is_ssh_config(rel):
            for pid, line, algo, usage, ev, tok, extra in configs.scan_ssh(text, configs.is_ssh_server_config(rel)):
                out.append(_finding(rel, line, "ssh-config", pid, algo, usage, ev, tok, **extra))
        ext = os.path.splitext(rel.lower())[1]
        project = _new_project()
        hits = _other_configs(rel, ext, text, configs.is_haproxy(rel), ext == ".tf", [], project)
        if project["tf_deferred"]:
            index = index or _tf_index(repo)
            for _, d in project["tf_deferred"]:
                hits += configs.resolve_terraform(d, index)[0]
        for pid, line, algo, usage, ev, tok, extra in map(_seven, hits):
            out.append(_finding(rel, line, "kms-config" if pid == "tf-kms-key" else "config", pid, algo, usage, ev, tok,
                                **extra))
        low = rel.lower()
        if "-----BEGIN " in text or low.endswith(".pub") or os.path.basename(low) in ("authorized_keys", "authorized_keys2"):
            out.extend(_key_findings(rel, keys.scan_text(text)))
    return (out, warnings) if with_warnings else out


ALIASES = {
    "ECDSA": {"ECDSA", "EC"}, "ECDH": {"ECDH", "EC"}, "EC": {"EC", "ECDSA", "ECDH"}, "ECC": {"EC", "ECDSA", "ECDH", "EdDSA"},
    "SHA1": {"SHA-1", "HMAC-SHA-1"}, "SHA-1": {"SHA-1", "HMAC-SHA-1"}, "SHA224": {"SHA-224", "HMAC-SHA-224"},
    "MD5": {"MD5", "HMAC-MD5"}, "3DES": {"TDEA"}, "TRIPLEDES": {"TDEA"}, "TRIPLE-DES": {"TDEA"}, "X25519": {"ECDH"},
    "X448": {"ECDH"}, "ED25519": {"EdDSA"}, "ED448": {"EdDSA"}, "EDDSA": {"EdDSA"}, "TLS": {"TLS<1.3", "TLS1.3"},
    "KYBER": {"ML-KEM", "HYBRID-KEM"}, "ML-KEM": {"ML-KEM", "HYBRID-KEM"}, "DILITHIUM": {"ML-DSA"},
    "SPHINCS+": {"SLH-DSA"},
    "DIFFIE-HELLMAN": {"DH", "ECDH"}, "PQC": {"ML-KEM", "ML-DSA", "SLH-DSA", "HYBRID-KEM"},
}


def _canonical(term):
    """Rule names a term can mean, from the same normalisers the scanner uses."""
    up = term.upper()
    out = set(ALIASES.get(up, ()))
    if up == "HMAC":  # every HMAC rule, so a new one can never be missed
        out |= {a for a in rules.load()["algorithms"] if a.startswith("HMAC-")}
    out |= {a for a in rules.load()["algorithms"] if a.upper() == up}
    for fn in (rules.hash_algo, rules.cipher_algo, rules.group_algo, rules.ssh_kex_algo, rules.ssh_sig_algo,
               rules.ssh_cipher_algo, rules.ssh_mac_algo):
        a = fn(term)
        if a:
            out.add(a)
    for fn in (rules.keytype, rules.jwt_alg, rules.webcrypto):
        a = fn(term)[0]
        if a:
            out.add(a)
    return out


_BROAD = {"SHA-2", "SHA-3", "ECDH", "EC", "ECDSA", "EdDSA", "HYBRID-KEM", "ML-KEM", "AES", "RSA", "HMAC-SHA-2", "HMAC-SHA-3"}
_CURVE_FACETS = set(facets.CURVES.values())


def _dimension(x):
    """Which parameter a facet sets, so a term naming one value (AES-256, GCM,
    P-256) does not match a use that sets a different value."""
    if x in _CURVE_FACETS:
        return "curve"
    if x.startswith("AES-"):
        return "aes-size"
    if x.lower() in facets.MODES:
        return "mode"
    if x.startswith(("ML-KEM-", "ML-DSA-")):
        return "pq-params"
    if x.startswith("TLS1.") or x in ("SSLv2", "SSLv3"):
        return "tls"
    return None


def _term_facets(term):
    """The specific facets a term names. Families a term only implies (SHA-2
    for SHA-256, ECDH for X25519) are dropped unless the term is that family;
    a finding must carry all that remain."""
    tf = facets.of_term(term)
    if term.strip().upper().startswith("HMAC"):
        tf = {x for x in tf if x.startswith("HMAC")}
    specific = {x for x in tf if x not in _BROAD}
    if specific:
        return specific
    return {x for x in tf if x.upper().replace("-", "") == term.strip().upper().replace("-", "")} or tf


def select(result, terms):
    """Filter findings and inventory by algorithm, parameter, protocol version
    or class names. Terms that mean nothing to the scanner are reported, so a
    typo or an unknown name is never read as "not used"."""
    if not terms:
        return result
    classes = set(rules.load()["classes"])
    everything = result["findings"] + result["inventory"]
    keep_ids, unknown, absent = set(), [], []
    for t in terms:
        canon = _canonical(t)
        is_class = t.lower() in classes
        tf = _term_facets(t)
        dims = {_dimension(x) for x in tf} - {None}

        def match(f):
            ff = set(f.get("facets") or facets.of_finding(f))
            if is_class and f["class"] == t.lower():
                return True
            if tf and tf <= ff:
                return True
            if f["algorithm"] in canon:
                # A parameter narrows a rule: P-256 must not list X25519 uses,
                # AES-256-GCM must not list aes-128-cbc. A use whose code does
                # not show that parameter still matches.
                return not any(_dimension(x) == dim for x in ff for dim in dims)
            return False

        hits = [f for f in everything if match(f)]
        keep_ids |= {f["id"] for f in hits}
        if not hits:
            known = is_class or canon or tf
            (absent if known else unknown).append(t)
    out = dict(result)
    out["findings"] = [f for f in result["findings"] if f["id"] in keep_ids]
    out["inventory"] = [f for f in result["inventory"] if f["id"] in keep_ids]
    out["filter"] = list(terms)
    out["filter_absent"] = absent
    out["filter_unknown"] = unknown
    return out
