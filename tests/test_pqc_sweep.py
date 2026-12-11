"""pqc-sweep: inventory, plan, check and revert against sample projects.

Offline and deterministic: runtime probes are replaced with recorded results
(PQC_SWEEP_PROBE), so the tests never depend on the node, php or openssl
installed on the machine running them."""

import contextlib
import filecmp
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "pqc-sweep", "scripts")
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "pqc-sweep")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import pqc_sweep  # noqa: E402
from pqcsweep import configs, facets, guard, inventory, keys, patterns, rules, runtimes  # noqa: E402

PROBE_NODE22_NO_PQC = {
    "node": {"runtime": "node", "version": "22.11.0", "openssl": "3.0.15", "local": True, "command": "node",
             "caps": {"ml-kem": False, "ml-dsa": False, "tls-hybrid": False}},
    "php": None,
    "openssl": None,
}
PROBE_NODE22_PQC = {
    "node": {"runtime": "node", "version": "22.11.0", "openssl": "3.5.0", "local": True, "command": "node",
             "caps": {"ml-kem": True, "ml-dsa": True, "tls-hybrid": True}},
    "php": None,
    "openssl": None,
}


class Env:
    """A writable copy of a fixture, a private run home and a recorded probe."""

    def __init__(self, fixture, probe=PROBE_NODE22_NO_PQC):
        self.tmp = tempfile.mkdtemp(prefix="pqc-sweep-test-")
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(os.path.join(FIXTURES, fixture), self.repo)
        probe_path = os.path.join(self.tmp, "probe.json")
        with open(probe_path, "w") as f:
            json.dump(probe, f)
        self.env = {"PQC_SWEEP_HOME": os.path.join(self.tmp, "home"), "PQC_SWEEP_PROBE": probe_path,
                    "PQC_SWEEP_NOW": "2026-12-03T00:00:00Z"}

    def run(self, *argv):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pqc_sweep.main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def json(self, *argv):
        code, out = self.run(*argv, "--json")
        return code, json.loads(out)

    def edit(self, rel, old, new):
        p = os.path.join(self.repo, rel)
        with open(p) as f:
            text = f.read()
        assert old in text, (old, rel)
        with open(p, "w") as f:
            f.write(text.replace(old, new, 1))

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def _by(findings, algorithm, file=None):
    return [f for f in findings if f["algorithm"] == algorithm and (file is None or f["file"] == file)]


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.e = Env("app")
        self.addCleanup(self.e.close)
        self.code, self.scan = self.e.json("scan", "--repo", self.e.repo)

    def test_status_is_incomplete_because_of_a_dynamic_algorithm(self):
        self.assertEqual(self.code, 2)
        self.assertEqual(self.scan["status"], "INCOMPLETE")
        self.assertTrue(any("run time" in r for r in self.scan["incomplete"]))

    def test_expected_findings(self):
        got = {(f["algorithm"], f["usage"], f["file"], f["line"]) for f in self.scan["findings"]}
        want = {
            ("RSA", "signature", "certs/server.crt", 1),
            ("RSA", "undetermined", "lib/Legacy.php", 30),
            ("ECDH", "key-establishment", "nginx/site.conf", 5),
            ("RSA", "signature", "src/tokens.js", 5),
            ("ECDH", "key-establishment", "src/tokens.js", 17),
            ("TDEA", "encryption", "lib/Legacy.php", 14),
            ("SHA-1", "hash", "src/tokens.js", 9),
            ("MD5", "hash", "lib/Legacy.php", 9),
            ("TLS<1.3", "protocol", "nginx/site.conf", 4),
            ("TLS<1.3", "protocol", "src/server.js", 7),
            ("UNKNOWN-PUBLIC-KEY", "signature", "lib/Legacy.php", 19),
            ("HMAC-SHA-1", "mac", "lib/Legacy.php", 25),
            ("dynamic", "hash", "src/tokens.js", 23),
        }
        self.assertEqual(got, want)

    def test_approved_and_post_quantum_uses_are_inventoried(self):
        inv = {(f["algorithm"], f["file"]) for f in self.scan["inventory"]}
        self.assertIn(("SHA-256", "src/tokens.js"), inv)
        self.assertIn(("SHA-256", "lib/Legacy.php"), inv)
        self.assertIn(("ML-DSA", "certs/signer-mldsa.pub.pem"), inv)

    def test_every_attention_finding_cites_a_source_or_says_it_cannot(self):
        srcs = set(rules.load()["sources"])
        for f in self.scan["findings"]:
            if f["algorithm"] == "dynamic":
                self.assertIsNone(f["ref"])
                continue
            self.assertTrue(f["ref"], f)
            self.assertTrue(any(s.split("-")[0] in f["ref"] or s in f["ref"] for s in srcs), f["ref"])

    def test_certificate_details_and_expiry_note(self):
        cert = [f for f in _by(self.scan["findings"], "RSA", "certs/server.crt") if f["pattern"] == "pem-certificate"][0]
        self.assertEqual(cert["bits"], 2048)
        self.assertEqual(cert["role"], "possible root")
        self.assertEqual(cert["signed_with"], "RSA-SHA-256")
        self.assertIn("after 2035", cert.get("note", ""))

    def test_deadlines_attached_to_quantum_vulnerable_findings(self):
        for f in self.scan["findings"]:
            if f["class"] == "quantum-vulnerable":
                self.assertTrue(any("EO 14412" in d for d in f["deadlines"]), f)

    def test_evidence_is_only_the_matched_text(self):
        for f in self.scan["findings"] + self.scan["inventory"]:
            self.assertLessEqual(len(f["evidence"]), 120)
        hmac = _by(self.scan["findings"], "HMAC-SHA-1")[0]
        self.assertNotIn("$secret", hmac["evidence"])

    def test_dependencies_are_context(self):
        names = {(d["name"], d["direct"]) for d in self.scan["dependencies"]}
        self.assertEqual(names, {("jsonwebtoken", True), ("jws", False)})

    def test_declared_runtime(self):
        decl = self.scan["runtimes"]["declared"]["node"]
        self.assertEqual(decl[0]["version"], "22.11.0")
        self.assertTrue(decl[0]["pinned"])

    def test_filter_by_algorithm_and_class(self):
        _, only = self.e.json("scan", "--repo", self.e.repo, "--algorithm", "sha1")
        self.assertEqual({f["algorithm"] for f in only["findings"]}, {"SHA-1", "HMAC-SHA-1"})
        _, qv = self.e.json("scan", "--repo", self.e.repo, "--algorithm", "quantum-vulnerable")
        self.assertTrue(qv["findings"])
        self.assertEqual({f["class"] for f in qv["findings"]}, {"quantum-vulnerable"})

    def test_filter_by_parameter(self):
        _, p256 = self.e.json("scan", "--repo", self.e.repo, "--algorithm", "P-256")
        self.assertEqual({(f["file"], f["line"]) for f in p256["findings"]}, {("nginx/site.conf", 5), ("src/tokens.js", 17)})
        _, x = self.e.json("scan", "--repo", self.e.repo, "--algorithm", "X25519")
        self.assertEqual({(f["file"], f["line"]) for f in x["findings"]}, {("nginx/site.conf", 5)})
        _, tls = self.e.json("scan", "--repo", self.e.repo, "--algorithm", "tls1.2")
        self.assertEqual(len(tls["findings"]), 2)
        _, d3 = self.e.json("scan", "--repo", self.e.repo, "--algorithm", "3des")
        self.assertEqual([f["algorithm"] for f in d3["findings"]], ["TDEA"])

    def test_unknown_filter_name_is_never_read_as_not_used(self):
        code, out = self.e.run("scan", "--repo", self.e.repo, "--algorithm", "whirlpool3")
        self.assertIn("'whirlpool3' is not a name pqc-sweep recognises", out)
        _, out = self.e.run("scan", "--repo", self.e.repo, "--algorithm", "Kyber")
        self.assertIn("'Kyber': no use found in what was scanned", out)

    def test_output_stays_outside_the_project(self):
        before = sorted(os.listdir(self.e.repo))
        self.e.run("plan", "--repo", self.e.repo)
        self.assertEqual(sorted(os.listdir(self.e.repo)), before)


class DecoyTest(unittest.TestCase):
    def test_comments_strings_variables_and_methods_are_not_findings(self):
        e = Env("decoy")
        self.addCleanup(e.close)
        code, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(scan["findings"], [], scan["findings"])
        self.assertEqual(scan["inventory"], [])
        self.assertEqual(code, 0)

    def test_zero_findings_still_states_blind_spots(self):
        e = Env("decoy")
        self.addCleanup(e.close)
        _, out = e.run("scan", "--repo", e.repo)
        self.assertIn("Zero findings never means", out)


class CoverageTest(unittest.TestCase):
    def test_unscanned_language_and_private_key_make_it_incomplete_and_reported(self):
        e = Env("decoy")
        self.addCleanup(e.close)
        with open(os.path.join(e.repo, "tool.go"), "w") as f:
            f.write("package main\nimport \"crypto/sha1\"\n")
        # Generated at test time: no private key is committed to the repository.
        with open(os.path.join(e.repo, "deploy.key"), "w") as f:
            f.write("-----BEGIN EC PRIVATE KEY-----\nTm90IGEgcmVhbCBrZXk=\n-----END EC PRIVATE KEY-----\n")
        code, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(code, 2)
        self.assertTrue(any("Go" in r for r in scan["incomplete"]))
        pk = [f for f in scan["findings"] if f["source"] == "private-key"]
        self.assertEqual(len(pk), 1)
        self.assertEqual(pk[0]["algorithm"], "EC")
        self.assertNotIn("Tm90", json.dumps(scan))
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual([p["status"] for p in plans if p["id"] == pk[0]["id"]], ["inventory only"])

    def test_exclude_skips_paths_and_says_so(self):
        e = Env("app")
        self.addCleanup(e.close)
        _, scan = e.json("scan", "--repo", e.repo, "--exclude", "lib", "--exclude", "certs/*")
        files = {f["file"] for f in scan["findings"] + scan["inventory"]}
        self.assertFalse(any(f.startswith(("lib/", "certs/")) for f in files), files)
        self.assertIn("src/tokens.js", files)
        self.assertTrue(any("--exclude lib certs/*" in b for b in scan["blind_spots"]))

    def test_manifest_without_lockfile_is_incomplete(self):
        e = Env("decoy")
        self.addCleanup(e.close)
        with open(os.path.join(e.repo, "package.json"), "w") as f:
            json.dump({"name": "x", "dependencies": {"node-forge": "1.3.1"}}, f)
        code, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(code, 2)
        self.assertTrue(any("no lockfile" in r for r in scan["incomplete"]))


class PlanTest(unittest.TestCase):
    def setUp(self):
        self.e = Env("app")
        self.addCleanup(self.e.close)
        self.e.run("scan", "--repo", self.e.repo)
        _, self.scan = self.e.json("scan", "--repo", self.e.repo)
        _, plans = self.e.json("plan", "--repo", self.e.repo)
        self.plans = {(p["algorithm"], p["file"]): p for p in plans}

    def test_nothing_is_ready_without_approval(self):
        statuses = {p["status"] for p in self.plans.values()}
        self.assertNotIn("ready to apply", statuses)
        self.assertLessEqual(statuses, {"needs your approval", "blocked", "inventory only"})

    def test_pqc_migration_blocked_when_declared_runtime_lacks_it(self):
        p = self.plans[("ECDH", "src/tokens.js")]
        self.assertEqual(p["status"], "blocked")
        self.assertEqual(p["readiness"]["state"], "missing")

    def test_pqc_migration_needs_approval_when_runtime_has_it(self):
        e = Env("app", PROBE_NODE22_PQC)
        self.addCleanup(e.close)
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        p = [x for x in plans if x["algorithm"] == "ECDH" and x["file"] == "src/tokens.js"][0]
        self.assertEqual(p["status"], "needs your approval")
        self.assertIn("ML-KEM-768", p["target"])

    def test_local_probe_of_a_different_version_is_unknown(self):
        probe = json.loads(json.dumps(PROBE_NODE22_PQC))
        probe["node"]["version"] = "26.1.0"
        e = Env("app", probe)
        self.addCleanup(e.close)
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        p = [x for x in plans if x["algorithm"] == "ECDH" and x["file"] == "src/tokens.js"][0]
        self.assertEqual(p["status"], "blocked")
        self.assertEqual(p["readiness"]["state"], "unknown")
        self.assertIn("--node-cmd", p["why"])

    def test_unpinned_declared_runtime_is_unknown_even_when_local_has_it(self):
        e = Env("app", PROBE_NODE22_PQC)
        self.addCleanup(e.close)
        with open(os.path.join(e.repo, "Dockerfile"), "w") as f:
            f.write("FROM node:22\n")
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        p = [x for x in plans if x["algorithm"] == "ECDH" and x["file"] == "src/tokens.js"][0]
        self.assertEqual((p["status"], p["readiness"]["state"]), ("blocked", "unknown"))

    def test_nvmrc_with_v_prefix_is_pinned(self):
        decl = runtimes.declared(FIXTURES, [])
        self.assertEqual(decl, {"node": [], "php": [], "python": []})
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        with open(os.path.join(tmp, ".nvmrc"), "w") as f:
            f.write("v22.11.0\n")
        self.assertTrue(runtimes.declared(tmp, [".nvmrc"])["node"][0]["pinned"])

    def test_web_server_groups_need_a_probe_of_its_tls_library(self):
        p = self.plans[("ECDH", "nginx/site.conf")]
        self.assertEqual(p["status"], "blocked")
        self.assertIn("--openssl-cmd", p["why"])

    def test_undetermined_rsa_needs_usage(self):
        p = self.plans[("RSA", "lib/Legacy.php")]
        self.assertEqual(p["status"], "blocked")
        self.assertIn("--usage", p["why"])

    def test_certificate_is_inventory_only(self):
        self.assertEqual(self.plans[("RSA", "certs/server.crt")]["status"], "inventory only")

    def test_fix_without_approval_takes_no_snapshot(self):
        fid = _by(self.scan["findings"], "SHA-1")[0]["id"]
        code, out = self.e.run("plan", "--repo", self.e.repo, "--fix", fid)
        self.assertEqual(code, 0)
        self.assertIn("--approve migration", out)
        code, out = self.e.run("check", fid, "--repo", self.e.repo)
        self.assertEqual(code, 3)
        self.assertIn("no approved plan", out)

    def test_inventory_item_cannot_be_planned(self):
        code, out = self.e.run("plan", "--repo", self.e.repo, "--fix", "I1")
        self.assertEqual(code, 3)


class MigrationLoopTest(unittest.TestCase):
    def setUp(self):
        self.e = Env("app")
        self.addCleanup(self.e.close)
        _, self.scan = self.e.json("scan", "--repo", self.e.repo)
        self.ids = {(f["algorithm"], f["file"]): f["id"] for f in self.scan["findings"]}

    def _approve(self, key, *extra):
        fid = self.ids[key]
        code, out = self.e.run("plan", "--repo", self.e.repo, "--fix", fid, "--approve", "migration", *extra)
        self.assertEqual(code, 0, out)
        self.assertIn("Change only:", out)
        return fid

    def test_migrated_requires_scope_rescan_and_tests(self):
        fid = self._approve(("SHA-1", "src/tokens.js"))
        self.assertEqual(self.e.run("check", fid, "--repo", self.e.repo)[0], 1)  # nothing changed yet
        self.e.edit("src/tokens.js", "createHash('sha1')", "createHash('sha256')")
        code, res = self.e.json("check", fid, "--repo", self.e.repo)
        self.assertEqual(res["status"], "awaiting_tests")
        self.assertEqual(res["now_uses"], ["SHA-256"])
        code, res = self.e.json("check", fid, "--repo", self.e.repo, "--tests", "pass")
        self.assertEqual((code, res["status"]), (0, "migrated"))
        code, out = self.e.run("report", "--repo", self.e.repo)
        self.assertIn("| %s | SHA-1 | hash | src/tokens.js:9 | migrated |" % fid, out)
        self.assertIn("does not mean the project is quantum-safe", out)

    def test_change_outside_the_plan_fails_and_revert_lists_it(self):
        fid = self._approve(("MD5", "lib/Legacy.php"))
        self.e.edit("lib/Legacy.php", "return md5($value);", "return hash('sha256', $value);")
        self.e.edit("src/server.js", "minVersion: 'TLSv1.2'", "minVersion: 'TLSv1.3'")
        code, res = self.e.json("check", fid, "--repo", self.e.repo)
        self.assertEqual((code, res["status"]), (1, "out_of_scope"))
        self.assertEqual([c["path"] for c in res["outside"]], ["src/server.js"])
        code, out = self.e.run("revert", fid, "--repo", self.e.repo, "--reason", "scope")
        self.assertEqual(code, 0)
        self.assertIn("src/server.js", out)
        self.assertTrue(filecmp.cmp(os.path.join(self.e.repo, "lib/Legacy.php"),
                                    os.path.join(FIXTURES, "app", "lib", "Legacy.php"), shallow=False))

    def test_introducing_a_weaker_algorithm_fails(self):
        fid = self._approve(("HMAC-SHA-1", "lib/Legacy.php"))
        self.e.edit("lib/Legacy.php", "hash_hmac('sha1'", "hash_hmac('md5'")
        code, res = self.e.json("check", fid, "--repo", self.e.repo)
        self.assertEqual((code, res["status"]), (1, "introduced"))
        self.assertEqual(res["introduced"][0]["algorithm"], "HMAC-MD5")

    def test_removing_a_different_finding_does_not_count(self):
        fid = self._approve(("MD5", "lib/Legacy.php"))
        self.e.edit("lib/Legacy.php", "hash_hmac('sha1'", "hash_hmac('sha256'")
        code, res = self.e.json("check", fid, "--repo", self.e.repo)
        self.assertEqual(res["status"], "not_removed")

    def test_changing_two_identical_uses_is_too_broad(self):
        self.e.edit("src/tokens.js", "function etag(body) {",
                    "function legacyEtag(body) {\n  return crypto.createHash('sha1').update(body).digest('hex');\n}\n\nfunction etag(body) {")
        _, scan = self.e.json("scan", "--repo", self.e.repo)
        sha1 = [f for f in scan["findings"] if f["algorithm"] == "SHA-1"]
        self.assertEqual(len(sha1), 2)
        self.assertEqual(sha1[0]["key"], sha1[1]["key"])
        fid = sha1[0]["id"]
        self.e.run("plan", "--repo", self.e.repo, "--fix", fid, "--approve", "migration")
        p = os.path.join(self.e.repo, "src/tokens.js")
        with open(p) as f:
            text = f.read()
        with open(p, "w") as f:
            f.write(text.replace("createHash('sha1')", "createHash('sha256')"))
        code, res = self.e.json("check", fid, "--repo", self.e.repo)
        self.assertEqual((code, res["status"]), (1, "too_broad"))
        self.e.run("revert", fid, "--repo", self.e.repo)
        self.e.edit("src/tokens.js", "createHash('sha1')", "createHash('sha256')")
        self.assertEqual(self.e.json("check", fid, "--repo", self.e.repo, "--tests", "pass")[1]["status"], "migrated")
        _, out = self.e.run("report", "--repo", self.e.repo)
        self.assertEqual(out.count("| migrated |"), 1, out)
        self.assertEqual(out.count("| SHA-1 | hash |"), 2)

    def test_report_keeps_changes_after_a_rescan(self):
        fid = self._approve(("SHA-1", "src/tokens.js"))
        self.e.edit("src/tokens.js", "createHash('sha1')", "createHash('sha256')")
        self.e.run("check", fid, "--repo", self.e.repo, "--tests", "pass")
        self.e.run("scan", "--repo", self.e.repo)
        _, out = self.e.run("report", "--repo", self.e.repo)
        self.assertIn("earlier scan", out)
        self.assertIn("| %s | SHA-1 | src/tokens.js:9 | migrated |" % fid, out)

    def test_test_file_edit_needs_explicit_allowance(self):
        os.makedirs(os.path.join(self.e.repo, "test"))
        with open(os.path.join(self.e.repo, "test", "tokens.test.js"), "w") as f:
            f.write("// expects sha1 output\n")
        fid = self._approve(("SHA-1", "src/tokens.js"))
        self.e.edit("src/tokens.js", "createHash('sha1')", "createHash('sha256')")
        self.e.edit("test/tokens.test.js", "sha1", "sha256")
        self.assertEqual(self.e.json("check", fid, "--repo", self.e.repo)[1]["status"], "out_of_scope")
        self.e.run("revert", fid, "--repo", self.e.repo)
        self.e.edit("test/tokens.test.js", "sha256", "sha1")
        self._approve(("SHA-1", "src/tokens.js"), "--allow-file", "test/tokens.test.js")
        self.e.edit("src/tokens.js", "createHash('sha1')", "createHash('sha256')")
        self.e.edit("test/tokens.test.js", "sha1", "sha256")
        self.assertEqual(self.e.json("check", fid, "--repo", self.e.repo, "--tests", "pass")[1]["status"], "migrated")

    def test_revert_refused_when_a_later_kept_fix_changed_the_same_file(self):
        md5 = self._approve(("MD5", "lib/Legacy.php"))
        hmac = self._approve(("HMAC-SHA-1", "lib/Legacy.php"))
        self.e.edit("lib/Legacy.php", "hash_hmac('sha1'", "hash_hmac('sha256'")
        self.assertEqual(self.e.json("check", hmac, "--repo", self.e.repo, "--tests", "pass")[1]["status"], "migrated")
        code, out = self.e.run("revert", md5, "--repo", self.e.repo)
        self.assertEqual(code, 3)
        self.assertIn("restoring would undo it", out)

    def test_finding_already_gone_cannot_be_planned(self):
        self.e.edit("src/tokens.js", "createHash('sha1')", "createHash('sha256')")
        code, out = self.e.run("plan", "--repo", self.e.repo, "--fix", self.ids[("SHA-1", "src/tokens.js")])
        self.assertEqual(code, 3)
        self.assertIn("no longer in the project", out)


class ReviewARound1Test(unittest.TestCase):
    """Reproductions from independent review A, round 1, 2026-12-03."""

    def _project(self, files, probe=PROBE_NODE22_NO_PQC):
        e = Env("decoy", probe)
        self.addCleanup(e.close)
        for d in ("src", "lib"):
            shutil.rmtree(os.path.join(e.repo, d))
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(e.repo, rel)) or e.repo, exist_ok=True)
            with open(os.path.join(e.repo, rel), "w") as f:
                f.write(text)
        return e

    def _approve_first(self, e, algorithm):
        _, scan = e.json("scan", "--repo", e.repo)
        fid = [f for f in scan["findings"] if f["algorithm"] == algorithm][0]["id"]
        code, out = e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration")
        return fid, code, out

    def test_whitespace_before_paren_is_still_found(self):
        e = self._project({"a.js": "crypto.createHash ('sha1').update('x');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        self.assertTrue(fid)

    def test_deleting_the_use_is_not_a_migration(self):
        e = self._project({"a.js": "const h = crypto.createHash('sha1');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        e.edit("a.js", "crypto.createHash('sha1')", "null")
        code, res = e.json("check", fid, "--repo", e.repo, "--tests", "pass")
        self.assertEqual((code, res["status"]), (1, "no_target"))

    def test_hiding_the_use_in_a_string_is_not_a_migration(self):
        e = self._project({"a.js": "const h = crypto.createHash('sha1');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        e.edit("a.js", "crypto.createHash('sha1')", "\"crypto.createHash('sha1')\"")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "no_target")

    def test_file_with_private_key_is_never_copied(self):
        body = "SYNTHETIC_NOT_A_REAL_KEY_BODY"
        e = self._project({"a.js": "crypto.createHash('sha1');\nconst k = `-----BEGIN RSA PRIVATE KEY-----\n%s\n"
                                   "-----END RSA PRIVATE KEY-----`;\n" % body})
        fid, code, out = self._approve_first(e, "SHA-1")
        self.assertIn("private key material", out)
        for root, _, files in os.walk(e.env["PQC_SWEEP_HOME"]):
            for name in files:
                with open(os.path.join(root, name), "rb") as f:
                    self.assertNotIn(body.encode(), f.read(), os.path.join(root, name))

    def test_revert_replaces_a_symlink_instead_of_following_it(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n"})
        outside = os.path.join(e.tmp, "outside.txt")
        with open(outside, "w") as f:
            f.write("PRESERVE")
        fid, _, _ = self._approve_first(e, "SHA-1")
        os.unlink(os.path.join(e.repo, "a.js"))
        os.symlink(outside, os.path.join(e.repo, "a.js"))
        e.run("revert", fid, "--repo", e.repo)
        with open(outside) as f:
            self.assertEqual(f.read(), "PRESERVE")
        self.assertFalse(os.path.islink(os.path.join(e.repo, "a.js")))

    def test_allow_file_through_symlink_is_refused(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n"})
        os.symlink(e.tmp, os.path.join(e.repo, "out"))
        _, scan = e.json("scan", "--repo", e.repo)
        fid = scan["findings"][0]["id"]
        code, out = e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration", "--allow-file", "out/x.js")
        self.assertEqual(code, 3)
        self.assertIn("symlink", out)

    def test_legacy_decryption_during_read_old_write_new_is_allowed(self):
        e = self._project({"a.php": "<?php\n$c = openssl_encrypt($d, 'des-ede3-cbc', $k, 0, $iv);\n"})
        fid, _, _ = self._approve_first(e, "TDEA")
        e.edit("a.php", "openssl_encrypt($d, 'des-ede3-cbc', $k, 0, $iv);",
               "openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag);\n$old = openssl_decrypt($c0, 'des-ede3-cbc', $k, 0, $iv);")
        code, res = e.json("check", fid, "--repo", e.repo, "--tests", "pass")
        self.assertEqual((code, res["status"]), (0, "migrated"), res)
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual([(f["algorithm"], f["class"]) for f in scan["findings"]], [("TDEA", "legacy-use")])

    def test_filters_use_effective_parameters(self):
        e = self._project({
            "a.js": "crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-256'}, true, ['sign']);\n",
            "nginx/site.conf": "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n",
        })
        _, p256 = e.json("scan", "--repo", e.repo, "--algorithm", "P-256")
        self.assertEqual([f["file"] for f in p256["findings"]], ["a.js"])
        _, tls = e.json("scan", "--repo", e.repo, "--algorithm", "TLS1.2")
        self.assertEqual([f["file"] for f in tls["findings"]], ["nginx/site.conf"])

    def test_cryptojs_ecb_mode_is_a_finding(self):
        e = self._project({"a.js": "CryptoJS.AES.encrypt('x', key, {mode: CryptoJS.mode.ECB});\n"})
        _, scan = e.json("scan", "--repo", e.repo, "--algorithm", "ECB")
        self.assertEqual([f["algorithm"] for f in scan["findings"]], ["ECB"])

    def test_unclassified_and_unreadable_inputs_are_incomplete(self):
        for files in ({"a.js": "crypto.createHash('whirlpool');\n"},
                      {"a.js": "crypto.createHash('sha1');\0\n"},
                      {"bad.pem": "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n"}):
            e = self._project(files)
            code, scan = e.json("scan", "--repo", e.repo)
            self.assertEqual((code, scan["status"]), (2, "INCOMPLETE"), files)

    def test_report_does_not_claim_migrated_after_the_old_use_returns(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        e.edit("a.js", "'sha1'", "'sha256'")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        e.edit("a.js", "'sha256'", "'sha1'")
        _, out = e.run("report", "--repo", e.repo)
        self.assertIn("changed after that check", out)
        self.assertIn("Migrated (scope check, rescan and tests passed): 0.", out)

    def test_strings_and_unrelated_properties_are_not_findings(self):
        e = self._project({"a.js": "const example = \"crypto.createHash('sha1')\";\nconst sku = \"RS256\";\n"
                                   "const person = {name:\"ECDSA\"};\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(scan["findings"], [])

    def test_manifest_with_the_wrong_shape_does_not_crash(self):
        e = self._project({"package.json": "[]", "composer.json": "{\"require\": [1]}"})
        code, scan = e.json("scan", "--repo", e.repo)
        self.assertIn(code, (0, 2))

    def test_hmac_sha3_is_not_labelled_sha2(self):
        e = self._project({"a.js": "crypto.createHmac('sha3-256', k);\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual([f["algorithm"] for f in scan["inventory"]], ["HMAC-SHA-3"])


class ReviewARound2Test(unittest.TestCase):
    """Variants from independent review A, round 2, 2026-12-03."""

    _project = ReviewARound1Test._project
    _approve_first = ReviewARound1Test._approve_first

    def test_restore_never_uses_a_planted_temp_file(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n"})
        outside = os.path.join(e.tmp, "outside.txt")
        with open(outside, "w") as f:
            f.write("PRESERVE")
        with open(os.path.join(e.repo, "keep.txt"), "w") as f:
            f.write("KEEP")
        fid, _, _ = self._approve_first(e, "SHA-1")
        os.symlink(outside, os.path.join(e.repo, "a.js.pqc-sweep-restore"))
        e.edit("a.js", "'sha1'", "'sha256'")
        e.run("revert", fid, "--repo", e.repo)
        with open(outside) as f:
            self.assertEqual(f.read(), "PRESERVE")
        self.assertFalse(os.path.islink(os.path.join(e.repo, "a.js")))
        with open(os.path.join(e.repo, "a.js")) as f:
            self.assertIn("'sha1'", f.read())
        self.assertFalse([n for n in os.listdir(e.repo) if n.startswith(".pqc-sweep-")])

    def test_revert_keeps_file_permissions(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n"})
        os.chmod(os.path.join(e.repo, "a.js"), 0o755)
        fid, _, _ = self._approve_first(e, "SHA-1")
        e.edit("a.js", "'sha1'", "'sha256'")
        e.run("revert", fid, "--repo", e.repo)
        self.assertEqual(os.stat(os.path.join(e.repo, "a.js")).st_mode & 0o777, 0o755)

    def test_unreachable_or_unrelated_target_is_not_enough(self):
        e = self._project({"a.js": "const c = require('crypto');\n\n\n\n\n\nconst h = c.createHash('sha1');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        e.edit("a.js", "const c = require('crypto');", "const c = require('crypto'); c.createHash('sha256');")
        e.edit("a.js", "c.createHash('sha1')", "null")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "no_target")

    def test_wrong_cipher_or_decrypt_is_not_the_target(self):
        for repl in ("createCipheriv('aes-128-cbc', key, iv)", "createDecipheriv('aes-256-gcm', key, iv)"):
            e = self._project({"a.js": "const x = crypto.createCipheriv('des-ede3-cbc', key, iv);\n"})
            fid, _, _ = self._approve_first(e, "TDEA")
            e.edit("a.js", "createCipheriv('des-ede3-cbc', key, iv)", repl)
            self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "no_target", repl)
        e = self._project({"a.js": "const x = crypto.createCipheriv('des-ede3-cbc', key, iv);\n"})
        fid, _, _ = self._approve_first(e, "TDEA")
        e.edit("a.js", "createCipheriv('des-ede3-cbc', key, iv)", "createCipheriv('aes-256-gcm', key, iv)")
        code, out = e.run("check", fid, "--repo", e.repo, "--tests", "pass")
        self.assertIn("migrated", out)
        self.assertIn("+const x = crypto.createCipheriv('aes-256-gcm'", out)

    def test_argument_names_do_not_make_encryption_legacy_decryption(self):
        e = self._project({"a.php": "<?php\nopenssl_encrypt($decryptMe, 'des-ede3-cbc', $k, 0, $iv);\n"
                                    "openssl_encrypt('decrypt this', 'des-ede3-cbc', $k, 0, $iv);\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual({(f["usage"], f["class"]) for f in scan["findings"]}, {("encryption", "disallowed")})

    def test_escaped_key_markers_and_key_stores_are_never_copied(self):
        body = "SYNTHETIC_BODY_7428"
        e = self._project({"a.js": "const key='-----BEGIN RSA PRIVATE\\x20KEY-----\\n%s\\n-----END RSA PRIVATE\\x20KEY-----';\n"
                                   "crypto.createHash('sha1');\n" % body})
        _, _, out = self._approve_first(e, "SHA-1")
        self.assertIn("private key material", out)
        e2 = self._project({"a.js": "crypto.createHash('sha1');\n", "secret.p12": body})
        _, scan = e2.json("scan", "--repo", e2.repo)
        fid = [f for f in scan["findings"] if f["algorithm"] == "SHA-1"][0]["id"]
        code, out = e2.run("plan", "--repo", e2.repo, "--fix", fid, "--approve", "migration", "--allow-file", "secret.p12")
        self.assertIn("key-store", out)
        for env in (e, e2):
            for root, _, files in os.walk(env.env["PQC_SWEEP_HOME"]):
                for name in files:
                    with open(os.path.join(root, name), "rb") as f:
                        self.assertNotIn(body.encode(), f.read())

    def test_template_expressions_and_regex_literals_are_code(self):
        e = self._project({"a.js": "console.log(`${crypto.createHash('sha1').digest('hex')}`);\n",
                           "b.js": "const q = /\"/; crypto.createHash('md5');\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(sorted(f["algorithm"] for f in scan["findings"]), ["MD5", "SHA-1"])

    def test_context_comes_from_code_not_strings_and_spans_lines(self):
        e = self._project({"a.js": "const example='token'; const sku='RS256';\nconst d='subtle'; const p={name:'ECDSA'};\n",
                           "b.js": "jwt.sign(payload, key, {\n  algorithm:\n    'RS256'\n});\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual([(f["file"], f["algorithm"]) for f in scan["findings"]], [("b.js", "RSA")])

    def test_curve_found_in_any_property_order_and_hmac_alias_is_complete(self):
        e = self._project({"a.js": "crypto.subtle.generateKey({namedCurve:'P-256',name:'ECDSA'},true,['sign']);\n"
                                   "crypto.createHmac('sha3-256', k);\n"})
        _, p256 = e.json("scan", "--repo", e.repo, "--algorithm", "P-256")
        self.assertEqual(len(p256["findings"]), 1)
        _, hmac = e.json("scan", "--repo", e.repo, "--algorithm", "HMAC")
        self.assertEqual([f["algorithm"] for f in hmac["inventory"]], ["HMAC-SHA-3"])


class ReviewARound3Test(unittest.TestCase):
    """Variants from independent review A, round 3, 2026-12-03."""

    _project = ReviewARound1Test._project
    _approve_first = ReviewARound1Test._approve_first

    def test_check_never_prints_key_material_added_after_planning(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        e.edit("a.js", "crypto.createHash('sha1');",
               "crypto.createHash('sha256');\nconst key={\"kty\":\"RSA\",\"d\":\"SYNTHETIC_PRIVATE_EXPONENT_5fa9\"};")
        code, out = e.run("check", fid, "--repo", e.repo, "--tests", "none")
        self.assertEqual(code, 1)
        self.assertNotIn("SYNTHETIC_PRIVATE_EXPONENT", out)
        self.assertIn("key material", out)

    def test_revert_refuses_a_parent_symlinked_inside_the_project(self):
        e = self._project({"src/a.js": "crypto.createHash('sha1');\n", "unrelated/a.js": "PRESERVE\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        shutil.rmtree(os.path.join(e.repo, "src"))
        os.symlink(os.path.join(e.repo, "unrelated"), os.path.join(e.repo, "src"))
        code, out = e.run("revert", fid, "--repo", e.repo)
        self.assertEqual(code, 3)
        with open(os.path.join(e.repo, "unrelated", "a.js")) as f:
            self.assertEqual(f.read(), "PRESERVE\n")

    def test_sodium_query_or_decrypt_is_not_the_encryption_target(self):
        for repl in ("var_export(sodium_crypto_aead_aes256gcm_is_available());",
                     "sodium_crypto_aead_aes256gcm_decrypt($data, '', $iv, $key);"):
            e = self._project({"a.php": "<?php\nopenssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);\n"})
            fid, _, _ = self._approve_first(e, "TDEA")
            e.edit("a.php", "openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);", repl)
            self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "no_target", repl)
        e = self._project({"a.php": "<?php\nopenssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);\n"})
        fid, _, _ = self._approve_first(e, "TDEA")
        e.edit("a.php", "openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);",
               "sodium_crypto_aead_aes256gcm_encrypt($data, '', $nonce, $key);")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")

    def test_invented_cipher_names_are_not_targets(self):
        e = self._project({"a.js": "const x = crypto.createCipheriv('des-ede3-cbc', key, iv);\n"})
        fid, _, _ = self._approve_first(e, "TDEA")
        e.edit("a.js", "'des-ede3-cbc'", "'aes-256-gcm-invalid'")
        self.assertNotEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")

    def test_regex_text_is_not_a_call_and_regex_after_if_hides_nothing(self):
        e = self._project({"a.js": "const re=/createHash('sha1')/;\n",
                           "b.js": "if(true) /\"/.test('x'); console.log(c.createHash('sha1'));\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual([(f["file"], f["algorithm"]) for f in scan["findings"]], [("b.js", "SHA-1")])

    def test_js_object_jwk_and_late_binary_are_never_copied(self):
        body = "SYNTHETIC_PRIVATE_EXPONENT_7428"
        e = self._project({"a.js": "const k={kty:'RSA', n:'AQAB', e:'AQAB', d:'%s'};\ncrypto.createHash('sha1');\n" % body})
        _, _, out = self._approve_first(e, "SHA-1")
        self.assertIn("private or secret JWK", out)
        e2 = self._project({"a.js": "crypto.createHash('sha1');\n", "b.txt": " " * 9000 + "\0" + body})
        _, scan = e2.json("scan", "--repo", e2.repo)
        fid = scan["findings"][0]["id"]
        _, out = e2.run("plan", "--repo", e2.repo, "--fix", fid, "--approve", "migration", "--allow-file", "b.txt")
        self.assertIn("binary", out)
        for env in (e, e2):
            for root, _, files in os.walk(env.env["PQC_SWEEP_HOME"]):
                for name in files:
                    with open(os.path.join(root, name), "rb") as f:
                        self.assertNotIn(body.encode(), f.read())

    def test_names_need_crypto_syntax_not_nearby_identifiers(self):
        e = self._project({"a.js": "const token=1; const sku='RS256';\nconst subtle=0; const person={name:'ECDSA'};\n",
                           "b.js": "new Key($k, 'x');\njwt.verify(t, k, { algorithms: ['RS256', 'ES256'] });\n"
                                   "crypto.subtle.sign({name:'ECDSA', hash:'SHA-256'}, k, d);\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(sorted((f["file"], f["algorithm"]) for f in scan["findings"]),
                         [("b.js", "ECDSA"), ("b.js", "ECDSA"), ("b.js", "RSA")])


class ReviewARound4Test(unittest.TestCase):
    """Variants from independent review A, round 4, 2026-12-03."""

    _project = ReviewARound1Test._project
    _approve_first = ReviewARound1Test._approve_first
    SECRET = "U1lOVEhFVElDX1NFQ1JFVF9LRVlfQlFURVNfMDAwMDA"

    def _assert_not_stored(self, e):
        for root, _, files in os.walk(e.env["PQC_SWEEP_HOME"]):
            for name in files:
                with open(os.path.join(root, name), "rb") as f:
                    self.assertNotIn(self.SECRET.encode(), f.read())

    def test_symmetric_jwk_before_planning_is_never_copied(self):
        e = self._project({"a.js": "const key={kty:\"oct\", k:\"%s\"};\ncrypto.createHash('sha1');\n" % self.SECRET})
        _, _, out = self._approve_first(e, "SHA-1")
        self.assertIn("secret JWK", out)
        self._assert_not_stored(e)

    def test_symmetric_jwk_after_planning_is_never_printed(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        e.edit("a.js", "crypto.createHash('sha1');",
               "crypto.createHash('sha256');\nconst key={\"kty\":\"oct\",\"k\":\"%s\"};" % self.SECRET)
        code, out = e.run("check", fid, "--repo", e.repo, "--tests", "none")
        self.assertEqual(code, 1)
        self.assertNotIn(self.SECRET, out)
        self._assert_not_stored(e)

    def test_check_refuses_a_planned_file_replaced_by_a_symlink(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        ext = os.path.join(e.tmp, "external.js")
        with open(ext, "w") as f:
            f.write("crypto.createHash('sha256');\n")
        os.unlink(os.path.join(e.repo, "a.js"))
        os.symlink(ext, os.path.join(e.repo, "a.js"))
        code, res = e.json("check", fid, "--repo", e.repo, "--tests", "pass")
        self.assertEqual((code, res["status"]), (1, "unsafe_path"))

    def test_revert_recreates_a_removed_directory_and_restores_everything(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n", "z/support.txt": "SENTINEL\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        fid = scan["findings"][0]["id"]
        e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration", "--allow-file", "z/support.txt")
        e.edit("a.js", "'sha1'", "'sha256'")
        shutil.rmtree(os.path.join(e.repo, "z"))
        code, out = e.run("revert", fid, "--repo", e.repo)
        self.assertEqual(code, 0, out)
        with open(os.path.join(e.repo, "z", "support.txt")) as f:
            self.assertEqual(f.read(), "SENTINEL\n")
        with open(os.path.join(e.repo, "a.js")) as f:
            self.assertIn("'sha1'", f.read())

    def test_displayed_targets_match_what_check_accepts(self):
        for repl, want in (("createHmac('sha512', key)", "migrated"), ("createHmac('sha224', key)", "introduced")):
            e = self._project({"a.js": "const m = crypto.createHmac('sha1', key);\n"})
            fid, _, out = self._approve_first(e, "HMAC-SHA-1")
            self.assertIn("SHA-512", out)
            e.edit("a.js", "createHmac('sha1', key)", repl)
            self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], want, repl)


class ReviewBRound1Test(unittest.TestCase):
    """Findings from independent review B, round 1, 2026-12-03."""

    _project = ReviewARound1Test._project
    _approve_first = ReviewARound1Test._approve_first

    def _search(self, files, term):
        e = self._project(files)
        _, out = e.json("scan", "--repo", e.repo, "--algorithm", term)
        return out

    def test_search_finds_parameters_versions_and_composites(self):
        cases = [
            ("AES", {"a.js": "crypto.createCipheriv('aes-128-ecb', k, null);\n"}),
            ("P-256", {"a.js": "crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });\n"}),
            ("TLSv1.2", {"nginx/s.conf": "SSLProtocol all -SSLv3\n"}),
            ("TLSv1.3", {"nginx/s.conf": "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1 -TLSv1.2\n"}),
            ("TLSv1.2", {"a.js": "tls.connect({ minVersion: 'TLSv1' });\n"}),
            ("TLSv1.2", {"a.js": "tls.connect({ secureProtocol: 'TLSv1_2_method' });\n"}),
            ("TLSv1.2", {"a.php": "<?php curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);\n"}),
            ("tls1.3", {"Caddyfile": "tls {\n  protocols tls1.2 tls1.3\n}\n"}),
            ("X25519", {"nginx/s.conf": "ssl_ecdh_curve X25519MLKEM768;\n"}),
            ("SHA-3", {"a.js": "crypto.createHash('sha3-224');\n"}),
            ("SHA-256", {"a.js": "jwt.sign(p, k, { algorithm: 'HS256' });\n"}),
            ("TLS 1.2", {"a.js": "tls.connect({ minVersion: 'TLSv1.2' });\n"}),
            ("HMAC-SHA-256", {"a.js": "crypto.createHmac('sha256', k);\n"}),
        ]
        for term, files in cases:
            out = self._search(files, term)
            self.assertTrue(out["findings"] + out["inventory"], (term, files))

    def test_search_does_not_over_match(self):
        cases = [
            ("P-256", {"a.php": "<?php sodium_crypto_box($m, $n, $kp);\n"}),
            ("SHA-384", {"a.js": "crypto.createHash('sha256');\n"}),
            ("aes-128-ecb", {"a.js": "crypto.createCipheriv('aes-256-gcm', k, iv);\n"}),
            ("X25519", {"nginx/s.conf": "ssl_ecdh_curve prime256v1;\n"}),
        ]
        for term, files in cases:
            out = self._search(files, term)
            self.assertEqual(out["findings"] + out["inventory"], [], (term, files))
            self.assertEqual(out["filter_absent"], [term])

    def test_more_inputs_are_reported_incomplete(self):
        for files in ({"a.php": "<?php openssl_sign($d, $s, $k);\n"},
                      {"c.pem": "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"}):
            e = self._project(files)
            code, scan = e.json("scan", "--repo", e.repo)
            self.assertEqual(scan["status"], "INCOMPLETE", files)
        e = self._project({"real.conf": "ssl_protocols TLSv1.2;\n"})
        os.makedirs(os.path.join(e.repo, "nginx"))
        os.symlink(os.path.join(e.repo, "real.conf"), os.path.join(e.repo, "nginx", "site.conf"))
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertTrue(any("symlink" in r for r in scan["incomplete"]))

    def test_malformed_and_unreadable_lockfiles_do_not_crash(self):
        e = self._project({"package.json": json.dumps({"name": "x", "engines": {"node": 22}, "dependencies": {"a": "1"}}),
                           "composer.json": json.dumps({"config": "bad", "require": {"php": 8.3}})})
        with open(os.path.join(e.repo, "package-lock.json"), "wb") as f:
            f.write(b"\xff\xfe\x00invalid")
        os.symlink("nonexistent.lock", os.path.join(e.repo, "yarn.lock"))
        code, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(code, 2)
        self.assertTrue(any("package-lock.json" in r for r in scan["incomplete"]))

    def test_regex_character_classes_do_not_hide_code(self):
        e = self._project({"a.js": "const re1 = /[/*]/;\nconst h = crypto.createHash('sha1');\nconst re2 = /[*/]/;\n",
                           "b.js": "const re = /[//]/; crypto.createHash('md5');\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(sorted(f["algorithm"] for f in scan["findings"]), ["MD5", "SHA-1"])

    def test_more_apis_are_found(self):
        e = self._project({
            "a.js": "crypto.subtle.digest('SHA-1', d);\ncrypto.pbkdf2Sync(p, s, 1000, 32, 'sha1');\n"
                    "crypto.hkdfSync('md5', k, s, i, 32);\nk = crypto.subtle.generateKey({ name: 'ecdsa', namedCurve: 'P-384' }, true, ['sign']);\n",
            "b.php": "<?php\nMD5($x);\nopenssl_encrypt(trim(json_encode($a)), 'des-ede3-cbc', $k);\nopenssl_digest($d, 'sha1');\n"
                     "$s = STREAM_CRYPTO_METHOD_TLS_CLIENT;\n",
            "nginx/s.conf": "ssl_ecdh_curve 'X25519:prime256v1';\n",
            "id.pub": "# deploy key\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExample deploy\n",
            "authorized_keys": "command=\"x\" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQExampleExampleExample user\n",
        })
        _, scan = e.json("scan", "--repo", e.repo)
        got = sorted((f["file"], f["algorithm"]) for f in scan["findings"])
        for want in [("a.js", "SHA-1"), ("a.js", "SHA-1"), ("a.js", "MD5"), ("a.js", "ECDSA"), ("b.php", "MD5"),
                     ("b.php", "TDEA"), ("b.php", "SHA-1"), ("b.php", "TLS<1.3"), ("nginx/s.conf", "ECDH"),
                     ("id.pub", "EdDSA"), ("authorized_keys", "RSA")]:
            self.assertIn(want, got)

    def test_false_positives_from_review(self):
        e = self._project({
            "a.js": "switch (x) { case 1:// crypto.createHash('md5')\n}\nconst model = 'ES256';\n",
            "b.php": "<?PHP\n// md5($x);\n$obj -> md5($x);\nfunction &md5($x) {}\n",
        })
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(scan["findings"], [])

    def test_hybrid_group_listed_second_is_not_preferred(self):
        e = self._project({"nginx/s.conf": "ssl_ecdh_curve prime256v1:X25519MLKEM768;\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual([f["algorithm"] for f in scan["findings"]], ["ECDH"])

    def test_unknown_key_plan_does_not_suggest_usage(self):
        e = self._project({"a.php": "<?php openssl_sign($d, $s, $k);\n"})
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertNotIn("--usage", plans[0]["why"])

    def test_allow_file_with_dot_prefix_and_traversal(self):
        e = self._project({"src/a.js": "crypto.createHash('sha1');\n", "src/t.js": "// t\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        fid = scan["findings"][0]["id"]
        code, out = e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration", "--allow-file", "src/../../x.txt")
        self.assertEqual(code, 3)
        e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration", "--allow-file", "./src/t.js")
        e.edit("src/a.js", "'sha1'", "'sha256'")
        e.edit("src/t.js", "// t", "// t2")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")

    def test_version_ranges_are_not_pinned(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        with open(os.path.join(tmp, "package.json"), "w") as f:
            json.dump({"engines": {"node": "22.11.0-24.0.0"}}, f)
        self.assertFalse(runtimes.declared(tmp, ["package.json"])["node"][0]["pinned"])

    def test_sha1_signed_certificate_is_disallowed(self):
        from pqcsweep import inventory
        f = inventory._finding("c.crt", 1, "certificate", "cert-signature-hash", "SHA-1", "signature", "x", "SHA-1")
        self.assertEqual(f["class"], "disallowed")


class ReviewBRound2Test(unittest.TestCase):
    """Findings from independent review B, round 2, 2026-12-03."""

    _project = ReviewARound1Test._project
    _approve_first = ReviewARound1Test._approve_first

    def test_two_migrations_in_one_file_both_stay_migrated(self):
        e = self._project({"lib/a.php": "<?php\n$a = md5($x);\n$b = hash_hmac('sha1', $x, $k);\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        ids = {f["algorithm"]: f["id"] for f in scan["findings"]}
        e.run("plan", "--repo", e.repo, "--fix", ids["HMAC-SHA-1"], "--approve", "migration")
        e.edit("lib/a.php", "hash_hmac('sha1'", "hash_hmac('sha256'")
        self.assertEqual(e.json("check", ids["HMAC-SHA-1"], "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        e.run("plan", "--repo", e.repo, "--fix", ids["MD5"], "--approve", "migration")
        e.edit("lib/a.php", "md5($x)", "hash('sha256', $x)")
        self.assertEqual(e.json("check", ids["MD5"], "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        _, out = e.run("report", "--repo", e.repo)
        self.assertIn("Migrated (scope check, rescan and tests passed): 2.", out)
        code, out = e.run("check", ids["HMAC-SHA-1"], "--repo", e.repo, "--tests", "pass")
        self.assertEqual(code, 3)
        self.assertIn("result stands", out)
        # Undo the second change by hand: the file now matches neither check,
        # so both results are stale, and re-checking is allowed again.
        e.edit("lib/a.php", "hash('sha256', $x)", "md5($x)")
        _, out = e.run("report", "--repo", e.repo)
        self.assertIn("Migrated (scope check, rescan and tests passed): 0.", out)
        self.assertEqual(e.json("check", ids["HMAC-SHA-1"], "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")

    def test_decryption_is_never_a_migration_and_deleting_a_file_fails(self):
        e = self._project({"a.php": "<?php\n$p = openssl_decrypt($d, 'des-cbc', $k);\n"})
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual(plans[0]["status"], "inventory only")
        e2 = self._project({"a.js": "crypto.createHash('sha1');\n"})
        fid, _, _ = self._approve_first(e2, "SHA-1")
        os.unlink(os.path.join(e2.repo, "a.js"))
        self.assertEqual(e2.json("check", fid, "--repo", e2.repo, "--tests", "pass")[1]["status"], "file_deleted")

    def test_facet_precision(self):
        S = ReviewBRound1Test._search
        self.assertEqual(S(self, {"a.js": "jwt.sign(p, k, { algorithm: 'ES256K' });\n"}, "P-256")["findings"], [])
        self.assertTrue(S(self, {"a.js": "jwt.sign(p, k, { algorithm: 'ES256K' });\n"}, "secp256k1")["findings"])
        self.assertEqual(S(self, {"a.js": "crypto.createCipheriv('aes-128-cbc', k, iv);\n"}, "AES-256-GCM")["inventory"], [])
        self.assertTrue(S(self, {"a.js": "crypto.createCipheriv('aes-256-gcm', k, iv);\n"}, "GCM")["inventory"])
        self.assertTrue(S(self, {"a.js": "crypto.createHash('sha256');\n"}, "SHA-2")["inventory"])
        self.assertTrue(S(self, {"a.js": "crypto.createSign('RSA-SHA1');\n"}, "SHA-1")["findings"])
        from pqcsweep import facets
        f = {"algorithm": "ML-DSA", "usage": "signature", "token": "ML-DSA", "sig_algo": "ML-DSA"}
        self.assertNotIn("DSA", facets.of_finding(f))

    def test_concatenated_or_template_arguments_are_dynamic(self):
        e = self._project({"a.js": "crypto.createHash(`${alg}`);\ncrypto.createHash('' + 'sha1');\n",
                           "b.php": "<?php hash('' . 'md5', $x); openssl_encrypt($d, '' . 'des-ede3-cbc', $k);\n"})
        code, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual((code, len([f for f in scan["findings"] if f["algorithm"] == "dynamic"])), (2, 4))

    def test_unread_pkcs8_key_is_incomplete(self):
        e = self._project({"deploy.key": "-----BEGIN PRIVATE KEY-----\nTm90IGEga2V5\n-----END PRIVATE KEY-----\n"})
        code, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(code, 2)
        self.assertTrue(any("private key file" in r for r in scan["incomplete"]))

    def test_site_groups_and_forge_gcm(self):
        e = self._project({"a.php": "<?php\n$c = mcrypt_encrypt(MCRYPT_TRIPLEDES, $k, $d, 'cbc');\n"})
        fid, _, _ = self._approve_first(e, "TDEA")
        e.edit("a.php", "mcrypt_encrypt(MCRYPT_TRIPLEDES, $k, $d, 'cbc')", "openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag)")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        e = self._project({"a.js": "const c = forge.cipher.createCipher('3DES-CBC', key);\n"})
        fid, _, _ = self._approve_first(e, "TDEA")
        e.edit("a.js", "'3DES-CBC'", "'AES-GCM'")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        e = self._project({"a.php": "<?php\n$h = openssl_digest($d, 'sha1');\n"})
        fid, _, _ = self._approve_first(e, "SHA-1")
        e.edit("a.php", "openssl_digest($d, 'sha1')", "hash('sha256', $d)")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")


class ReviewBRound3Test(unittest.TestCase):
    """Nits from independent review B, round 3, 2026-12-03."""

    _project = ReviewARound1Test._project

    def test_an_expression_starting_with_a_literal_is_dynamic(self):
        hits, _ = patterns.scan_text("crypto.createHash('sha256'.replace('256', '1'));\n", "js")
        self.assertEqual([h[2] for h in hits], ["dynamic"])
        hits, _ = patterns.scan_text("<?php hash('sha256' ? 'md5' : 'sha256', $x);\n", "php")
        self.assertEqual([h[2] for h in hits], ["dynamic"])

    def test_ml_dsa_parameter_sets_are_searchable(self):
        out = ReviewBRound1Test._search(self, {"a.js": "crypto.generateKeyPairSync('ml-dsa-65');\n"}, "ML-DSA-44")
        self.assertEqual(out["inventory"], [])
        out = ReviewBRound1Test._search(self, {"a.js": "crypto.generateKeyPairSync('ml-dsa-65');\n"}, "ML-DSA-65")
        self.assertEqual(len(out["inventory"]), 1)


class WorkflowOrderTest(unittest.TestCase):
    """Plans approved before either is applied, and the loop inside git."""

    _project = ReviewARound1Test._project

    def test_two_plans_approved_up_front_in_different_files(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\n", "b.js": "crypto.createHash('md5');\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        ids = {f["algorithm"]: f["id"] for f in scan["findings"]}
        e.run("plan", "--repo", e.repo, "--fix", ids["SHA-1"], "--approve", "migration")
        e.run("plan", "--repo", e.repo, "--fix", ids["MD5"], "--approve", "migration")
        e.edit("b.js", "'md5'", "'sha256'")
        self.assertEqual(e.json("check", ids["MD5"], "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        e.edit("a.js", "'sha1'", "'sha256'")
        self.assertEqual(e.json("check", ids["SHA-1"], "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        e.edit("b.js", "'sha256'", "'sha384'")   # a change no kept fix recorded is still outside the plan
        self.assertEqual(e.json("check", ids["SHA-1"], "--repo", e.repo, "--tests", "pass")[1]["status"], "out_of_scope")

    def test_two_plans_approved_up_front_in_the_same_file_must_be_replanned(self):
        e = self._project({"a.js": "crypto.createHash('sha1');\ncrypto.createHash('md5');\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        ids = {f["algorithm"]: f["id"] for f in scan["findings"]}
        e.run("plan", "--repo", e.repo, "--fix", ids["SHA-1"], "--approve", "migration")
        e.run("plan", "--repo", e.repo, "--fix", ids["MD5"], "--approve", "migration")
        e.edit("a.js", "'md5'", "'sha256'")
        self.assertEqual(e.json("check", ids["MD5"], "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        e.edit("a.js", "'sha1'", "'sha512'")
        code, out = e.run("check", ids["SHA-1"], "--repo", e.repo, "--tests", "pass")
        self.assertEqual(code, 3)
        self.assertIn("--approve migration again", out)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_full_loop_inside_a_git_repository(self):
        e = Env("app")
        self.addCleanup(e.close)

        def git(*args):
            subprocess.run(["git", "-C", e.repo, "-c", "user.email=t@example.invalid", "-c", "user.name=t", *args],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        git("init", "-q")
        with open(os.path.join(e.repo, ".gitignore"), "w") as f:
            f.write("ignored.js\n")
        os.makedirs(os.path.join(e.repo, "test"))
        with open(os.path.join(e.repo, "test", "tokens.test.js"), "w") as f:
            f.write("// expects sha1\n")
        git("add", "-A")
        git("commit", "-q", "-m", "fixture")
        with open(os.path.join(e.repo, "ignored.js"), "w") as f:
            f.write("crypto.createHash('md5');\n")
        with open(os.path.join(e.repo, "untracked.js"), "w") as f:
            f.write("crypto.createHash('md5');\n")
        _, scan = e.json("scan", "--repo", e.repo)
        files = {f["file"] for f in scan["findings"]}
        self.assertIn("untracked.js", files)
        self.assertNotIn("ignored.js", files)
        fid = [f for f in scan["findings"] if f["algorithm"] == "SHA-1" and f["file"] == "src/tokens.js"][0]["id"]
        e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration", "--allow-file", "test/tokens.test.js")
        e.edit("src/tokens.js", "createHash('sha1')", "createHash('sha256')")
        e.edit("test/tokens.test.js", "sha1", "sha256")
        with open(os.path.join(e.repo, "ignored.js"), "a") as f:
            f.write("// ignored files are not the project\n")
        self.assertEqual(e.json("check", fid, "--repo", e.repo, "--tests", "pass")[1]["status"], "migrated")
        e.edit("src/server.js", "minVersion: 'TLSv1.2'", "minVersion: 'TLSv1.3'")
        code, res = e.json("check", fid, "--repo", e.repo)
        self.assertEqual((code, res["status"]), (1, "out_of_scope"))
        code, out = e.run("revert", fid, "--repo", e.repo, "--reason", "scope")
        self.assertIn("git checkout -- src/server.js", out)
        with open(os.path.join(e.repo, "src", "tokens.js")) as f:
            self.assertIn("createHash('sha1')", f.read())


class UnitTest(unittest.TestCase):
    def test_hash_names(self):
        self.assertEqual(rules.hash_algo("sha1"), "SHA-1")
        self.assertEqual(rules.hash_algo("SHA-512/224"), "SHA-224")
        self.assertEqual(rules.hash_algo("sha3-256"), "SHA-3")
        self.assertIsNone(rules.hash_algo("whirlpool"))

    def test_cipher_names(self):
        self.assertEqual(rules.cipher_algo("aes-256-gcm"), "AES")
        self.assertEqual(rules.cipher_algo("aes-128-ecb"), "ECB")
        self.assertEqual(rules.cipher_algo("des-ede3-cbc"), "TDEA")
        self.assertEqual(rules.cipher_algo("des-cbc"), "DES")

    def test_tls_groups(self):
        self.assertEqual(rules.group_algo("X25519MLKEM768"), "HYBRID-KEM")
        self.assertEqual(rules.group_algo("prime256v1"), "ECDH")
        self.assertEqual(rules.group_algo("ffdhe2048"), "DH")

    def test_php_function_definitions_and_methods_are_not_calls(self):
        src = "<?php\nfunction md5($x) {}\n$o->sha1('x');\nFoo::md5('y');\n$md5 = 1;\nreturn \\md5($v);\n"
        hits = patterns.scan_text(src, "php")[0]
        self.assertEqual([(h[2], h[1]) for h in hits], [("MD5", 6)])

    def test_apostrophes_in_markup_do_not_hide_code(self):
        php = "<p>Don't</p>\n<?php $g = 'src/*.php'; echo md5($x); ?>\n<p>it's</p>\n<?php sha1($y);\n"
        self.assertEqual([h[2] for h in patterns.scan_text(php, "php")[0]], ["MD5", "SHA-1"])
        jsx = "const A = () => <p>Don't worry</p>;\nconst g = 'src/*.js';\ncrypto.createHash('sha1');\n"
        self.assertEqual([h[2] for h in patterns.scan_text(jsx, "js")[0]], ["SHA-1"])

    def test_unterminated_comment_scans_raw_text_and_warns(self):
        hits, warning = patterns.scan_text("/* never closed\ncrypto.createHash('md5');\n", "js")
        self.assertEqual([h[2] for h in hits], ["MD5"])
        self.assertIn("comments were scanned too", warning)

    def test_one_call_one_finding(self):
        src = "forge.cipher.createCipher('AES-CBC', key);\n"
        self.assertEqual([h[0] for h in patterns.scan_text(src, "js")[0]], ["forge-cipher"])

    def test_url_is_not_a_comment(self):
        src = "const u = 'https://x'; const h = crypto.createHash('md5');\n"
        self.assertEqual([h[2] for h in patterns.scan_text(src, "js")[0]], ["MD5"])

    def test_apache_protocol_arithmetic(self):
        from pqcsweep import configs
        hits = configs.scan_text("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1 -TLSv1.2\n")
        self.assertEqual(hits[0][2], "TLS1.3")
        hits = configs.scan_text("SSLProtocol all -SSLv3\n")
        self.assertEqual(hits[0][2], "TLS<1.3")

    def test_unparseable_pem_is_reported_not_crashed(self):
        items = keys.scan_text("-----BEGIN CERTIFICATE-----\nnot base64!!\n-----END CERTIFICATE-----\n")
        self.assertEqual(items[0]["kind"], "unparsed-pem")

    def test_runtime_match_levels(self):
        decl = {"node": [{"source": "x", "version": "22.11.0", "pinned": True}], "php": []}
        pr = {"node": {"version": "22.11.0", "local": True, "caps": {}}}
        self.assertEqual(runtimes.match("node", decl, pr["node"]), "exact")
        self.assertEqual(runtimes.match("node", decl, {"version": "22.3.0", "local": True}), "different")
        line = {"node": [{"source": "Dockerfile", "version": "22", "pinned": False}]}
        self.assertEqual(runtimes.match("node", line, {"version": "22.11.0", "local": True}), "unpinned")
        self.assertEqual(runtimes.match("node", decl, {"version": "20.1.0", "local": True}), "different")
        self.assertEqual(runtimes.match("node", {"node": [{"version": ">=18"}]}, {"version": "22.1.0", "local": True}),
                         "unpinned")
        self.assertEqual(runtimes.match("node", decl, {"version": "20.1.0", "local": False, "command": "c"}), "probed")


class CodeReviewTest(unittest.TestCase):
    def _project(self, files):
        e = Env("decoy")
        self.addCleanup(e.close)
        for d in ("src", "lib"):
            shutil.rmtree(os.path.join(e.repo, d))
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(e.repo, rel)) or e.repo, exist_ok=True)
            with open(os.path.join(e.repo, rel), "w") as f:
                f.write(text)
        return e

    def test_evidence_never_holds_a_literal_argument(self):
        hits, _ = patterns.scan_text("crypto.pbkdf2Sync('hunter2-secret', salt, 1000, 32, 'sha1');\n", "js")
        self.assertEqual([h[4] for h in hits], ["pbkdf2Sync(..., 'sha1'"])
        hits, _ = patterns.scan_text("<?php\nopenssl_encrypt('secret data', 'aes-128-ecb', $k);\n", "php")
        self.assertNotIn("secret", hits[0][4])

    def test_a_weak_hash_nested_in_a_call_is_still_found(self):
        hits, _ = patterns.scan_text("<?php\n$c = openssl_encrypt(md5($x), 'aes-128-ecb', $k);\n", "php")
        self.assertEqual(sorted(h[2] for h in hits), ["ECB", "MD5"])
        hits, _ = patterns.scan_text("crypto.pbkdf2Sync(crypto.createHash('md5').update(x).digest('hex'), s, 1, 32, 'sha256');\n", "js")
        self.assertEqual(sorted(h[2] for h in hits), ["MD5", "SHA-256"])

    def test_dynamic_hmac_is_a_mac(self):
        hits, _ = patterns.scan_text("<?php\n$m = hash_hmac($algo, $d, $k);\n", "php")
        self.assertEqual([(h[0], h[2], h[3]) for h in hits], [("php-hmac-dynamic", "dynamic", "mac")])

    def test_ssh_public_key_plans_as_inventory_only(self):
        e = self._project({"id_rsa.pub": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQExampleExampleExample me@host\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        fid = scan["findings"][0]["id"]
        code, out = e.run("plan", "--repo", e.repo, "--fix", fid)
        self.assertEqual(code, 0, out)
        self.assertIn("inventory only", out)

    def test_usage_override_only_for_undetermined_findings(self):
        e = self._project({"a.js": "crypto.createHash('md5');\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        code, out = e.run("plan", "--repo", e.repo, "--fix", scan["findings"][0]["id"], "--usage", "signature")
        self.assertEqual(code, 3)
        self.assertIn("--usage is only for", out)

    def test_report_does_not_credit_a_later_identical_use_with_an_earlier_migration(self):
        e = self._project({"a.js": "crypto.createHash('md5');\ncrypto.createHash('md5');\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        fid = scan["findings"][0]["id"]
        e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration")
        e.edit("a.js", "createHash('md5')", "createHash('sha256')")
        self.assertEqual(e.run("check", fid, "--repo", e.repo, "--tests", "pass")[0], 0)
        e.env["PQC_SWEEP_NOW"] = "2026-12-03T00:00:01Z"
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(scan["findings"][0]["id"], fid)
        _, report = e.run("report", "--repo", e.repo)
        row = [l for l in report.splitlines() if l.startswith("| %s |" % fid) and "a.js" in l][0]
        self.assertIn("not attempted", row)


class SharedCodeTest(unittest.TestCase):
    def test_lockfile_parser_matches_security_sweep(self):
        """pqc-sweep is installed on its own, so it carries a copy of the
        lockfile parser. The copies must not drift."""
        for name in ("lockfiles.py", "miniyaml.py"):
            a = os.path.join(ROOT, "skills", "security-sweep", "scripts", "sweep", name)
            b = os.path.join(SCRIPTS, "pqcsweep", name)
            self.assertTrue(filecmp.cmp(a, b, shallow=False), "%s differs between the two skills" % name)

    def test_rules_json_is_consistent(self):
        r = rules.load()
        classes = set(r["classes"])
        for name, a in r["algorithms"].items():
            self.assertIn(a["class"], classes, name)
            self.assertTrue(a["ref"], name)
        for usage in ("hash", "mac", "encryption", "protocol", "key-establishment", "signature"):
            self.assertIn(usage, r["migrations"])

    def test_script_runs_as_a_program(self):
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "pqc_sweep.py"), "--version"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(r.returncode, 0)
        self.assertIn(b"pqc-sweep", r.stdout)



PROBE_SSH_MLKEM = dict(PROBE_NODE22_NO_PQC, ssh={"runtime": "ssh", "version": "OpenSSH_10.0p2", "local": False,
                                                  "command": "ssh-on-server ssh", "caps": {"ssh-mlkem": True}})


class SshConfigTest(unittest.TestCase):
    def _project(self, files, probe=PROBE_NODE22_NO_PQC):
        e = Env("decoy", probe)
        self.addCleanup(e.close)
        for d in ("src", "lib"):
            shutil.rmtree(os.path.join(e.repo, d))
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(e.repo, rel)) or e.repo, exist_ok=True)
            with open(os.path.join(e.repo, rel), "w") as f:
                f.write(text)
        return e

    def _found(self, text):
        return [(h[0], h[2]) for h in configs.scan_ssh(text)]

    def test_which_files_are_ssh_config(self):
        for rel in ("etc/ssh/sshd_config", "ssh_config", "etc/ssh/sshd_config.d/50-pq.conf", "home/.ssh/config"):
            self.assertTrue(configs.is_ssh_config(rel), rel)
        for rel in ("config", "app/config", "nginx/site.conf", "sshd_config.d"):
            self.assertFalse(configs.is_ssh_config(rel), rel)

    def test_first_entry_of_a_plain_list_decides(self):
        self.assertEqual(self._found("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"),
                         [("ssh-kex", "HYBRID-KEM")])
        self.assertEqual(self._found("kexalgorithms=curve25519-sha256,mlkem768x25519-sha256\n"), [("ssh-kex", "ECDH")])
        self.assertEqual(self._found("KexAlgorithms ^mlkem768x25519-sha256\n"), [("ssh-kex", "HYBRID-KEM")])

    def test_ntru_prime_hybrid_is_not_nist_approved(self):
        self.assertEqual(self._found("KexAlgorithms sntrup761x25519-sha512@openssh.com\n"),
                         [("ssh-kex", "SNTRUP761-HYBRID")])
        self.assertEqual(rules.algo("SNTRUP761-HYBRID")["class"], "not-approved")

    def test_append_and_remove_are_not_read_as_the_whole_list(self):
        self.assertEqual(self._found("KexAlgorithms +diffie-hellman-group14-sha256\n"), [("ssh-kex-added", "DH")])
        self.assertEqual(self._found("KexAlgorithms -diffie-hellman-group14-sha256\n"), [])
        self.assertEqual(self._found("KexAlgorithms -mlkem768x25519-sha256\n"),
                         [("ssh-kex-removed", "SSH-PQ-KEX-REMOVED")])

    def test_removal_lists_with_wildcards(self):
        self.assertEqual(self._found("HostKeyAlgorithms -ecdsa-sha2-*,ssh-rsa*\nKexAlgorithms -*sha1*\n"), [])
        self.assertEqual(self._found("KexAlgorithms -mlkem*\n"), [("ssh-kex-removed", "SSH-PQ-KEX-REMOVED")])

    def test_docs_named_like_ssh_config_are_not_config(self):
        for rel in ("docs/sshd_config.md", "ssh_config.py", "etc/ssh/sshd_config.d/README"):
            self.assertFalse(configs.is_ssh_config(rel), rel)
        self.assertTrue(configs.is_ssh_config("deploy/sshd_config.j2"))

    def test_signature_lists(self):
        self.assertEqual(self._found("HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512\n"),
                         [("ssh-sig", "EdDSA")])
        self.assertEqual(self._found("PubkeyAcceptedKeyTypes ssh-dss\n"), [("ssh-sig", "DSA"), ("ssh-sha1", "SHA-1")])
        self.assertEqual(self._found("PubkeyAcceptedAlgorithms webauthn-sk-ecdsa-sha2-nistp256@openssh.com\n"),
                         [("ssh-sig", "ECDSA")])

    def test_empty_quoted_list_does_not_crash(self):
        self.assertEqual(self._found('KexAlgorithms ""\n'), [])
        self.assertEqual(self._found('HostKeyAlgorithms ""\nKexAlgorithms -""\n'), [])

    def test_unknown_names_are_reported_not_dropped(self):
        self.assertIn(("ssh-kex", "unrecognized:gss-gex-sha1-"), self._found("KexAlgorithms gss-gex-sha1-,curve25519-sha256\n"))
        self.assertEqual(self._found("KexAlgorithms ext-info-c,curve25519-sha256\n"), [("ssh-kex", "ECDH")])

    def test_comments_and_other_files_are_ignored(self):
        self.assertEqual(self._found("# KexAlgorithms curve25519-sha256\nPort 22\n"), [])
        e = self._project({"notes/config": "KexAlgorithms curve25519-sha256\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(_by(scan["findings"], "ECDH"), [])

    def test_scan_is_searchable_by_openssh_name(self):
        e = self._project({"etc/ssh/sshd_config": "KexAlgorithms sntrup761x25519-sha512,curve25519-sha256\n"})
        _, scan = e.json("scan", "--repo", e.repo, "--algorithm", "sntrup761x25519-sha512")
        self.assertEqual([f["algorithm"] for f in scan["findings"]], ["SNTRUP761-HYBRID"])
        self.assertEqual(scan["filter_unknown"], [])
        _, scan = e.json("scan", "--repo", e.repo, "--algorithm", "mlkem768x25519-sha256")
        self.assertEqual(scan["findings"] + scan["inventory"], [])
        self.assertEqual(scan["filter_unknown"], [])

    def test_kex_needs_a_probe_of_the_servers_openssh(self):
        e = self._project({"etc/ssh/sshd_config": "KexAlgorithms curve25519-sha256\n"})
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual(plans[0]["status"], "blocked")
        self.assertIn("--ssh-cmd", plans[0]["why"])

    def test_kex_migration_loop(self):
        e = self._project({"etc/ssh/sshd_config": "Port 22\nKexAlgorithms curve25519-sha256\n"}, PROBE_SSH_MLKEM)
        _, scan = e.json("scan", "--repo", e.repo)
        fid = _by(scan["findings"], "ECDH")[0]["id"]
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual(plans[0]["status"], "needs your approval")
        self.assertIn("mlkem768x25519-sha256 first", plans[0]["target"])
        code, _ = e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration")
        self.assertEqual(code, 0)
        e.edit("etc/ssh/sshd_config", "KexAlgorithms curve25519-sha256", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256")
        code, out = e.run("check", fid, "--repo", e.repo, "--tests", "pass")
        self.assertEqual(code, 0, out)
        self.assertIn("migrated", out)

    def test_dropping_the_line_is_not_a_migration(self):
        e = self._project({"etc/ssh/sshd_config": "Port 22\nKexAlgorithms curve25519-sha256\n"}, PROBE_SSH_MLKEM)
        _, scan = e.json("scan", "--repo", e.repo)
        fid = scan["findings"][0]["id"]
        e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration")
        e.edit("etc/ssh/sshd_config", "KexAlgorithms curve25519-sha256\n", "")
        code, out = e.run("check", fid, "--repo", e.repo)
        self.assertNotEqual(code, 0)
        self.assertIn("planned target does not appear", out)

    def test_signatures_and_appended_algorithms_are_blocked_with_the_reason(self):
        e = self._project({"etc/ssh/sshd_config": "HostKeyAlgorithms ssh-ed25519\nKexAlgorithms +diffie-hellman-group14-sha256\n"},
                          PROBE_SSH_MLKEM)
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        by = {p["algorithm"]: p for p in plans}
        self.assertEqual(by["EdDSA"]["status"], "blocked")
        self.assertIn("no post-quantum signature algorithm", by["EdDSA"]["why"])
        self.assertNotIn("target", by["EdDSA"])
        self.assertEqual(by["DH"]["status"], "blocked")
        self.assertIn("default stays preferred", by["DH"]["why"])

    def test_local_ssh_does_not_speak_for_the_server(self):
        probe = json.loads(json.dumps(PROBE_SSH_MLKEM))
        probe["ssh"]["local"] = True
        e = self._project({"etc/ssh/sshd_config": "KexAlgorithms curve25519-sha256\n"}, probe)
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual(plans[0]["readiness"]["state"], "unknown")


class SshPhase0Test(unittest.TestCase):
    """Exact names, list members, SHA-1 by role and check rules for OpenSSH lists."""

    def _project(self, files, probe=PROBE_SSH_MLKEM):
        return SshConfigTest._project(self, files, probe)

    def _scan(self, e):
        _, scan = e.json("scan", "--repo", e.repo)
        return scan

    def _fix(self, e, scan, pred, edit_from, edit_to, rel="etc/ssh/sshd_config"):
        f = [x for x in scan["findings"] if pred(x)][0]
        code, out = e.run("plan", "--repo", e.repo, "--fix", f["id"], "--approve", "migration")
        self.assertEqual(code, 0, out)
        e.edit(rel, edit_from, edit_to)
        _, res = e.json("check", f["id"], "--repo", e.repo, "--tests", "pass")
        return res

    def test_invented_names_are_unrecognised(self):
        self.assertEqual(configs.scan_ssh("KexAlgorithms mlkemBOGUS\n")[0][2], "unrecognized:mlkemBOGUS")
        self.assertIsNone(rules.group_algo("mlkemBOGUS"))
        self.assertIsNone(rules.keytype("mlkemBOGUS")[0])
        e = self._project({"nginx/s.conf": "ssl_ecdh_curve X25519MLKEM768:mlkemBOGUS;\n"})
        scan = self._scan(e)
        self.assertEqual([f["algorithm"] for f in scan["findings"]], ["unrecognized:mlkemBOGUS"])
        self.assertEqual(scan["status"], "INCOMPLETE")

    def test_node_ecdh_curve_list(self):
        hits, _ = patterns.scan_text("tls.createSecureContext({ecdhCurve: 'X25519MLKEM768:prime256v1'});\n", "js")
        self.assertEqual(hits[0][2], "HYBRID-KEM")
        hits, _ = patterns.scan_text("tls.createSecureContext({ecdhCurve: 'X25519:mlkemBOGUS'});\n", "js")
        self.assertEqual(hits[0][2], "unrecognized:mlkemBOGUS")

    def test_every_member_is_recorded(self):
        e = self._project({"etc/ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"})
        scan = self._scan(e)
        d = scan["inventory"][0]
        self.assertEqual([(m["name"], m["class"]) for m in d["members"]],
                         [("mlkem768x25519-sha256", "hybrid"), ("curve25519-sha256", "quantum-vulnerable")])
        self.assertEqual(scan["findings"], [], "a classical fallback after a hybrid is the recommended setup")
        _, hit = e.json("scan", "--repo", e.repo, "--algorithm", "curve25519-sha256")
        self.assertEqual(len(hit["inventory"]), 1)

    def test_weak_fallback_is_its_own_finding(self):
        hits = configs.scan_ssh("KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group1-sha1\n")
        self.assertEqual([(h[0], h[2], h[3]) for h in hits],
                         [("ssh-kex", "HYBRID-KEM", "key-establishment"), ("ssh-sha1", "SHA-1", "hash")])
        hits = configs.scan_ssh("Ciphers aes256-gcm@openssh.com,3des-cbc\n")
        self.assertEqual([(h[0], h[2]) for h in hits], [("ssh-cipher", "AES"), ("ssh-member", "TDEA")])

    def test_sha1_by_role(self):
        server = configs.scan_ssh("HostKeyAlgorithms ssh-rsa\nPubkeyAcceptedAlgorithms ssh-rsa\n", server=True)
        client = configs.scan_ssh("HostKeyAlgorithms ssh-rsa\nPubkeyAcceptedAlgorithms ssh-rsa\n", server=False)
        sha = lambda hits: [h[3] for h in hits if h[0] == "ssh-sha1"]  # noqa: E731
        self.assertEqual(sha(server), ["signature", "signature-verification"])
        self.assertEqual(sha(client), ["signature-verification", "signature"])
        e = self._project({"etc/ssh/sshd_config": "HostKeyAlgorithms ssh-rsa\n", ".ssh/config": "HostKeyAlgorithms ssh-rsa\n"})
        scan = self._scan(e)
        cls = {(f["file"], f["algorithm"]): f["class"] for f in scan["findings"]}
        self.assertEqual(cls[("etc/ssh/sshd_config", "SHA-1")], "disallowed")
        self.assertEqual(cls[(".ssh/config", "SHA-1")], "legacy-use")

    def test_append_list_keeps_operator_and_reports_the_weak_member(self):
        hits = configs.scan_ssh("KexAlgorithms +mlkem768x25519-sha256,diffie-hellman-group14-sha256\n")
        self.assertEqual((hits[0][0], hits[0][2], hits[0][5]),
                         ("ssh-kex-added", "DH", "+mlkem768x25519-sha256,diffie-hellman-group14-sha256"))

    def test_appending_the_target_is_not_a_migration(self):
        e = self._project({"etc/ssh/sshd_config": "KexAlgorithms curve25519-sha256\n"})
        res = self._fix(e, self._scan(e), lambda f: f["algorithm"] == "ECDH",
                        "KexAlgorithms curve25519-sha256", "KexAlgorithms +mlkem768x25519-sha256")
        self.assertNotEqual(res["status"], "migrated")

    def test_removing_ntru_is_only_for_review(self):
        e = self._project({"etc/ssh/sshd_config": "KexAlgorithms -sntrup761x25519-sha512*\n"})
        scan = self._scan(e)
        self.assertEqual([f["algorithm"] for f in scan["findings"]], ["SSH-NTRU-KEX-REMOVED"])
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual(plans[0]["status"], "inventory only")
        self.assertNotIn("target", plans[0])

    def test_unremoving_mlkem_keeps_other_exclusions(self):
        conf = "KexAlgorithms -mlkem768x25519-sha256,diffie-hellman-group1-sha1\n"
        pred = lambda f: f["algorithm"] == "SSH-PQ-KEX-REMOVED"  # noqa: E731
        e = self._project({"etc/ssh/sshd_config": conf})
        res = self._fix(e, self._scan(e), pred, conf, "KexAlgorithms -diffie-hellman-group1-sha1\n")
        self.assertEqual(res["status"], "migrated")
        e = self._project({"etc/ssh/sshd_config": conf})
        res = self._fix(e, self._scan(e), pred, conf, "KexAlgorithms ^mlkem768x25519-sha256\n")
        self.assertEqual(res["status"], "exclusions_changed")
        e = self._project({"etc/ssh/sshd_config": "Port 22\nKexAlgorithms -mlkem*\n"})
        res = self._fix(e, self._scan(e), pred, "KexAlgorithms -mlkem*\n", "")
        self.assertEqual(res["status"], "migrated")

    def test_removing_a_member_with_its_sha1(self):
        conf = "HostKeyAlgorithms ssh-ed25519,ssh-dss\n"
        e = self._project({"etc/ssh/sshd_config": conf})
        scan = self._scan(e)
        self.assertEqual(sorted(f["pattern"] for f in scan["findings"]), ["ssh-member", "ssh-sha1", "ssh-sig"])
        res = self._fix(e, scan, lambda f: f["pattern"] == "ssh-member", conf, "HostKeyAlgorithms ssh-ed25519\n")
        self.assertEqual(res["status"], "migrated")

    def test_removing_the_preferred_sha1_member_may_change_preference(self):
        conf = "HostKeyAlgorithms ssh-rsa,ssh-ed25519\n"
        e = self._project({"etc/ssh/sshd_config": conf})
        res = self._fix(e, self._scan(e), lambda f: f["pattern"] == "ssh-sha1", conf, "HostKeyAlgorithms ssh-ed25519\n")
        self.assertEqual(res["status"], "migrated")

    def test_removing_a_member_must_not_touch_the_rest(self):
        conf = "HostKeyAlgorithms ssh-ed25519,ssh-dss\n"
        e = self._project({"etc/ssh/sshd_config": conf})
        res = self._fix(e, self._scan(e), lambda f: f["pattern"] == "ssh-member", conf, "HostKeyAlgorithms ecdsa-sha2-nistp256\n")
        self.assertNotEqual(res["status"], "migrated")

    def test_cipher_and_mac_lists(self):
        conf = "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nMACs hmac-sha1,hmac-sha2-256\n"
        e = self._project({"etc/ssh/sshd_config": conf})
        scan = self._scan(e)
        got = {(f["pattern"], f["algorithm"], f["class"]) for f in scan["findings"]}
        self.assertIn(("ssh-cipher", "CHACHA20", "not-approved"), got)
        self.assertIn(("ssh-mac", "HMAC-SHA-1", "deprecated"), got)
        res = self._fix(e, scan, lambda f: f["pattern"] == "ssh-cipher", "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                        "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com")
        self.assertEqual(res["status"], "migrated", res)

    def test_disallowed_comes_first(self):
        e = self._project({"etc/ssh/sshd_config": "KexAlgorithms curve25519-sha256\nCiphers 3des-cbc\n"})
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual([p["algorithm"] for p in plans], ["TDEA", "ECDH"])


def _make_cert(tmp, key_args, ext, issuer=None):
    """A real certificate made with the openssl CLI (key, then cert)."""
    key = os.path.join(tmp, "k%d.pem" % len([n for n in os.listdir(tmp) if n.endswith(".pem")]))
    subprocess.run(["openssl", "genpkey", "-out", key] + key_args, check=True, capture_output=True)
    crt = key + ".crt"
    # A minimal config, so the system openssl.cnf adds no extensions of its own
    # (distributions differ); the test sets every extension it needs.
    cnf = os.path.join(tmp, "min.cnf")
    with open(cnf, "w") as fh:
        fh.write("[req]\ndistinguished_name = dn\n[dn]\n")
    cmd = ["openssl", "req", "-config", cnf, "-new", "-x509", "-key", key, "-subj", "/CN=t", "-days", "30", "-out", crt]
    if issuer:
        csr = key + ".csr"
        subprocess.run(["openssl", "req", "-config", cnf, "-new", "-key", key, "-subj", "/CN=leaf", "-out", csr],
                       check=True, capture_output=True)
        extf = key + ".ext"
        with open(extf, "w") as fh:
            fh.write("\n".join(ext) + "\n")
        cmd = ["openssl", "x509", "-req", "-in", csr, "-CA", issuer[1], "-CAkey", issuer[0], "-days", "30",
               "-extfile", extf, "-out", crt]
    else:
        for e in ext:
            cmd += ["-addext", e]
    subprocess.run(cmd, check=True, capture_output=True)
    with open(crt) as fh:
        return key, crt, fh.read()


def _openssl_has(alg):
    try:
        return subprocess.run(["openssl", "genpkey", "-algorithm", alg], capture_output=True).returncode == 0
    except OSError:
        return False


class CertificateTest(unittest.TestCase):
    def setUp(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl not on PATH")
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def _items(self, pem):
        return [x for x in inventory._key_findings("c.crt", keys.scan_text(pem))]

    def test_roles_and_key_usage(self):
        ca = _make_cert(self.tmp, ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                        ["basicConstraints=critical,CA:TRUE", "keyUsage=keyCertSign,cRLSign"])
        leaf = _make_cert(self.tmp, ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                          ["basicConstraints=CA:FALSE", "keyUsage=keyAgreement", "extendedKeyUsage=serverAuth"], issuer=ca)
        c = keys.scan_text(ca[2])[0]
        self.assertEqual((c["role"], c["self_issued"]), ("possible root", True))
        self.assertEqual(c["key_usage"], ["keyCertSign", "cRLSign"])
        recs = self._items(leaf[2])
        subj = [f for f in recs if f["pattern"] == "pem-certificate"][0]
        self.assertEqual((subj["algorithm"], subj["usage"], subj["role"], subj["eku"]),
                         ("ECDH", "key-establishment", "end entity", ["serverAuth"]))
        iss = [f for f in recs if f["pattern"] == "cert-issuer-signature"][0]
        self.assertEqual((iss["algorithm"], iss["usage"]), ("ECDSA", "signature"))

    def test_leaf_without_key_usage_stays_undetermined(self):
        leaf = _make_cert(self.tmp, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], ["basicConstraints=CA:FALSE"])
        subj = [f for f in self._items(leaf[2]) if f["pattern"] == "pem-certificate"][0]
        self.assertEqual((subj["usage"], subj["role"]), ("undetermined", "self-issued"))

    def test_pq_key_signed_with_rsa_still_depends_on_rsa(self):
        if not _openssl_has("ML-DSA-65"):
            self.skipTest("openssl without ML-DSA")
        ca = _make_cert(self.tmp, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                        ["basicConstraints=critical,CA:TRUE", "keyUsage=keyCertSign"])
        leaf = _make_cert(self.tmp, ["-algorithm", "ML-DSA-65"], ["keyUsage=digitalSignature"], issuer=ca)
        recs = {f["pattern"]: f for f in self._items(leaf[2])}
        self.assertEqual((recs["pem-certificate"]["algorithm"], recs["pem-certificate"]["params"]), ("ML-DSA", "ML-DSA-65"))
        self.assertEqual((recs["cert-issuer-signature"]["algorithm"], recs["cert-issuer-signature"]["class"]),
                         ("RSA", "quantum-vulnerable"))

    def test_sha1_issuer_signature_is_one_disallowed_record(self):
        c = _make_cert(self.tmp, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], [])
        der_items = keys.scan_text(c[2])
        der_items[0]["sig_hash"] = "SHA-1"
        recs = [f for f in inventory._key_findings("c.crt", der_items) if f["pattern"] == "cert-issuer-signature"]
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["class"], "disallowed")
        self.assertIn("SHA-1", facets.of_finding(recs[0]))


class SigningInventoryTest(unittest.TestCase):
    def test_signing_setups_and_host_keys_are_listed_not_classified(self):
        e = SshConfigTest._project(self, {
            ".github/workflows/release.yml": "steps:\n  - uses: sigstore/cosign-installer@v3\n  - run: cosign sign --yes img\n"
                                             "  - run: npm publish --provenance\n",
            ".goreleaser.yaml": "signs:\n  - artifacts: checksum\n",
            "package.json": '{"name": "x", "publishConfig": {"provenance": true}}',
            "etc/ssh/sshd_config": "HostKey /etc/ssh/ssh_host_rsa_key\n",
            "docs/notes.md": "cosign sign is how we do it\n",
        })
        _, scan = e.json("scan", "--repo", e.repo)
        tools = {(x["tool"], x["file"]) for x in scan["signing"]}
        self.assertEqual(tools, {("goreleaser signs", ".goreleaser.yaml"), ("cosign", ".github/workflows/release.yml"),
                                 ("npm provenance", ".github/workflows/release.yml"), ("npm provenance", "package.json"),
                                 ("sshd HostKey", "etc/ssh/sshd_config")})
        self.assertEqual(scan["findings"], [])
        self.assertEqual(scan["status"], "COMPLETE")
        _, out = e.run("scan", "--repo", e.repo)
        self.assertIn("## Signing setups and host keys", out)
        self.assertIn("(path only, not read)", out)


class CaFirstTest(unittest.TestCase):
    def test_ca_certificates_lead_the_signature_tier(self):
        e = Env("app")
        self.addCleanup(e.close)
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        sig = [p for p in plans if p["priority"] == 3]
        self.assertEqual(sig[0]["role"], "possible root")


@unittest.skipUnless(shutil.which("git"), "git not on PATH")
class GuardTest(unittest.TestCase):
    """scan --base: regressions against a git revision, read in memory."""

    def _repo(self, files):
        e = SshConfigTest._project(self, files)
        g = ["git", "-C", e.repo, "-c", "user.email=t@example.com", "-c", "user.name=t"]
        subprocess.run(g + ["init", "-q"], check=True)
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-qm", "base"], check=True)
        return e

    def _write(self, e, rel, text):
        os.makedirs(os.path.dirname(os.path.join(e.repo, rel)) or e.repo, exist_ok=True)
        with open(os.path.join(e.repo, rel), "w") as f:
            f.write(text)

    def _guard(self, e, *extra):
        code, out = e.run("scan", "--repo", e.repo, "--base", "HEAD", "--json", *extra)
        return code, json.loads(out)["comparison"]

    def test_unchanged_project_passes(self):
        e = self._repo({"src/a.js": "crypto.createHash('sha1');\n"})
        code, cmp = self._guard(e)
        self.assertEqual((code, cmp["regressions"]), (0, []))

    def test_new_weak_use_downgrade_and_removed_hybrid_fail(self):
        e = self._repo({"src/a.js": "crypto.createHash('sha256');\n",
                        "nginx/s.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"})
        self._write(e, "src/a.js", "crypto.createHash('sha1');\ncrypto.createHash('sha256');\n")
        self._write(e, "nginx/s.conf", "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519;\n")
        code, cmp = self._guard(e)
        self.assertEqual(code, 1)
        kinds = sorted((r["kind"], r["algorithm"]) for r in cmp["regressions"])
        self.assertEqual(kinds, [("downgrade", "ECDH"), ("downgrade", "TLS<1.3"), ("new finding", "SHA-1"),
                                 ("post-quantum use removed", "HYBRID-KEM")])

    def test_moved_lines_and_files_are_not_new(self):
        e = self._repo({"src/a.js": "crypto.createHash('sha1');\n"})
        os.rename(os.path.join(e.repo, "src/a.js"), os.path.join(e.repo, "src/b.js"))
        self._write(e, "src/b.js", "\n\n// moved\ncrypto.createHash('sha1');\n")
        code, cmp = self._guard(e)
        self.assertEqual((code, cmp["regressions"], cmp["moved"]), (0, [], 1))

    def test_replacing_one_hybrid_with_another_is_not_a_removal(self):
        e = self._repo({"nginx/s.conf": "ssl_ecdh_curve X25519MLKEM768:X25519;\n"})
        self._write(e, "nginx/s.conf", "ssl_ecdh_curve SecP256r1MLKEM768:X25519;\n")
        code, cmp = self._guard(e)
        self.assertEqual((code, cmp["regressions"]), (0, []))

    def test_new_classical_fallback_is_a_warning(self):
        e = self._repo({"etc/ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256\n"})
        self._write(e, "etc/ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")
        code, cmp = self._guard(e)
        self.assertEqual(code, 0)
        self.assertTrue(any("curve25519-sha256 added" in w for w in cmp["warnings"]), cmp)

    def test_unsupported_language_warns_unless_strict(self):
        e = self._repo({"src/a.js": "x;\n"})
        self._write(e, "tool.go", "package main\n")
        code, cmp = self._guard(e)
        self.assertEqual((code, cmp["regressions"]), (0, []))
        self.assertTrue(cmp["warnings"])
        code, cmp = self._guard(e, "--strict-incomplete")
        self.assertEqual(code, 1)

    def test_new_uninspectable_file_fails(self):
        e = self._repo({"src/a.js": "x;\n"})
        os.symlink("a.js", os.path.join(e.repo, "src/link.js"))
        code, cmp = self._guard(e)
        self.assertEqual(code, 1)
        self.assertEqual(cmp["regressions"][0]["kind"], "not inspected")

    def test_base_is_read_without_touching_the_working_tree(self):
        e = self._repo({"src/a.js": "crypto.createHash('sha1');\n", "k.pem": "-----BEGIN RSA PRIVATE KEY-----\nx\n-----END RSA PRIVATE KEY-----\n"})
        os.remove(os.path.join(e.repo, "k.pem"))
        before = sorted(os.listdir(e.repo))
        self._guard(e)
        self.assertEqual(sorted(os.listdir(e.repo)), before)
        status = subprocess.run(["git", "-C", e.repo, "status", "--porcelain"], capture_output=True, text=True).stdout
        self.assertEqual(status.strip(), "D k.pem")

    def test_bad_ref_is_a_usage_error(self):
        e = self._repo({"src/a.js": "x;\n"})
        code, out = e.run("scan", "--repo", e.repo, "--base", "no-such-ref")
        self.assertEqual(code, 3)
        self.assertIn("not a commit", out)

    def test_renewed_certificate_is_not_a_new_finding(self):
        with open(os.path.join(FIXTURES, "app", "certs", "server.crt")) as f:
            pem = f.read()
        e = self._repo({"certs/server.crt": pem})
        _, scan = e.json("scan", "--repo", e.repo)
        records = scan["findings"] + scan["inventory"]
        self.assertTrue(any("expires " in r["evidence"] for r in records))
        base_records = json.loads(json.dumps(records))
        for r in base_records:  # the same certificate, issued with other dates
            r["key"] = re.sub(r"expires \d{4}", "expires 1999", r["key"])
            r["evidence"] = re.sub(r"expires \d{4}", "expires 1999", r["evidence"])
        base = {"ref": "HEAD", "commit": "x" * 40, "records": base_records, "not_scanned": {}, "skipped": []}
        self.assertEqual(guard.compare(base, scan)["regressions"], [])

    def test_a_named_policy_moving_to_another_line_is_not_new(self):
        e = self._repo({"infra/main.tf": 'resource "x" "y" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'})
        self._write(e, "infra/main.tf", '# note\nresource "x" "y" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n')
        code, cmp = self._guard(e)
        self.assertEqual((code, cmp["regressions"]), (0, []))

    def test_project_in_a_subdirectory_of_the_repository(self):
        e = self._repo({"svc/a.js": "crypto.createHash('sha256');\n"})
        self._write(e, "svc/a.js", "crypto.createHash('sha1');\ncrypto.createHash('sha256');\n")
        sub = os.path.join(e.repo, "svc")
        code, out = e.run("scan", "--repo", sub, "--base", "HEAD", "--json")
        cmp = json.loads(out)["comparison"]
        self.assertEqual(code, 1)
        self.assertEqual([(r["kind"], r["algorithm"], r["file"]) for r in cmp["regressions"]],
                         [("new finding", "SHA-1", "a.js")])
        self.assertEqual(cmp["moved"], 0)

    def test_scan_json_has_a_schema_version(self):
        e = self._repo({"src/a.js": "x;\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(scan["schema"], 1)


class BlockedTableTest(unittest.TestCase):
    def test_report_lists_blocked_findings_with_what_would_unblock_them(self):
        e = Env("app")
        self.addCleanup(e.close)
        _, scan = e.json("scan", "--repo", e.repo)
        _, rep = e.json("report", "--repo", e.repo)
        rows = {b["id"]: b for b in rep["blocked"]}
        ecdh = _by(scan["findings"], "ECDH", "src/tokens.js")[0]["id"]
        nginx = _by(scan["findings"], "ECDH", "nginx/site.conf")[0]["id"]
        self.assertEqual(rows[ecdh]["unblock"], "ml-kem in node 22.11.0: upgrade it or add a library, as a separate change")
        self.assertIn("--openssl-cmd", rows[nginx]["unblock"])
        self.assertEqual({rows[ecdh][k] for k in ("owner", "mitigation", "recheck")}, {None})
        _, out = e.run("report", "--repo", e.repo)
        self.assertIn("| Owner | Interim mitigation | Recheck |", out)


class PythonTest(unittest.TestCase):
    def _hits(self, src):
        return [(h[0], h[2], h[3]) for h in patterns.scan_text(src, "py")[0]]

    def test_common_apis(self):
        src = ("h = hashlib.md5(b'x')\nhashlib.new('sha1')\nhashlib.new(name)\nhmac.new(k, m, hashlib.sha1)\n"
               "Cipher(algorithms.TripleDES(k), modes.CBC(iv))\nAESGCM(key)\nec.generate_private_key(ec.SECP256R1())\n"
               "ec.ECDH()\nctx.minimum_version = ssl.TLSVersion.TLSv1_2\nssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
               "jwt.encode(p, k, algorithm='RS256')\nDES3.new(key, DES3.MODE_CBC)\nAES.new(key, AES.MODE_ECB)\n")
        self.assertEqual(self._hits(src), [
            ("py-hashlib", "MD5", "hash"), ("py-hashlib-new", "SHA-1", "hash"), ("py-hashlib-dynamic", "dynamic", "hash"),
            ("py-hmac", "HMAC-SHA-1", "mac"), ("py-cipher", "TDEA", "encryption"), ("py-aead", "AES", "encryption"),
            ("py-ec", "EC", "undetermined"), ("py-ecdh", "ECDH", "key-establishment"),
            ("py-tls-min", "TLS<1.3", "protocol"), ("jwt-alg", "RSA", "signature"),
            ("pycryptodome-cipher", "TDEA", "encryption"), ("pycryptodome-cipher", "AES", "encryption"),
            ("pycryptodome-ecb", "ECB", "encryption")])

    def test_a_neighbouring_gcm_is_not_this_calls_mode(self):
        src = "c1 = Cipher(algorithms.AES(k), modes.CBC(iv))\nc2 = Cipher(algorithms.AES(k), modes.GCM(iv))\n"
        toks = [h[5] for h in patterns.scan_text(src, "py")[0]]
        self.assertEqual(toks, ["AES", "aes-gcm"])

    def test_the_probe_does_not_run_code_from_the_working_directory(self):
        tmp = tempfile.mkdtemp(prefix="pqc-sweep-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        marker = os.path.join(tmp, "ran")
        with open(os.path.join(tmp, "json.py"), "w") as f:
            f.write("open(%r, 'w').close()\nraise SystemExit(0)\n" % marker)
        env = {k: v for k, v in os.environ.items() if k != "PQC_SWEEP_PROBE"}
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            with mock.patch.dict(os.environ, env, clear=True):
                res = runtimes.probe(python_cmd=sys.executable)
        finally:
            os.chdir(cwd)
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(res["python"].get("runtime"), "python")
        self.assertNotIn("error", res["python"])

    def test_comments_and_strings_are_not_code(self):
        src = "# hashlib.md5()\nmsg = 'use hashlib.sha1() here'\ndoc = \"\"\"\nhashlib.md5()\n\"\"\"\nx = 1\n"
        self.assertEqual(self._hits(src), [])

    def test_python_is_scanned_not_incomplete(self):
        e = SshConfigTest._project(self, {"app/tokens.py": "import hashlib\nhashlib.sha1(b'x').hexdigest()\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual([(f["algorithm"], f["source"]) for f in scan["findings"]], [("SHA-1", "py")])
        self.assertEqual(scan["coverage"]["scanned"]["py"], 1)
        self.assertFalse(any("Python" in r for r in scan["incomplete"]))

    def test_migration_loop(self):
        e = SshConfigTest._project(self, {"app/tokens.py": "import hashlib\nd = hashlib.sha1(b'x').hexdigest()\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        fid = scan["findings"][0]["id"]
        e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration")
        e.edit("app/tokens.py", "hashlib.sha1(", "hashlib.sha256(")
        _, res = e.json("check", fid, "--repo", e.repo, "--tests", "pass")
        self.assertEqual(res["status"], "migrated")

    def test_aes_gcm_target_from_the_key(self):
        e = SshConfigTest._project(self, {"app/c.py": "c = Cipher(algorithms.TripleDES(k), modes.CBC(iv))\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        fid = _by(scan["findings"], "TDEA")[0]["id"]
        e.run("plan", "--repo", e.repo, "--fix", fid, "--approve", "migration")
        e.edit("app/c.py", "Cipher(algorithms.TripleDES(k), modes.CBC(iv))", "AESGCM(k)")
        _, res = e.json("check", fid, "--repo", e.repo, "--tests", "pass")
        self.assertEqual(res["status"], "migrated", res)

    def test_declared_python_versions(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        for rel, text in ((".python-version", "3.12.7\n"), ("pyproject.toml", '[project]\nrequires-python = ">=3.10"\n'),
                          ("Dockerfile", "FROM python:3.12.7-slim\n")):
            with open(os.path.join(tmp, rel), "w") as f:
                f.write(text)
        decl = runtimes.declared(tmp, [".python-version", "pyproject.toml", "Dockerfile"])["python"]
        self.assertEqual(sorted((d["version"], d["pinned"]) for d in decl),
                         [("3.12.7", True), ("3.12.7", True), (">=3.10", False)])

    def test_pqc_target_needs_a_probe_of_production_python(self):
        e = SshConfigTest._project(self, {"app/k.py": "from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()\n"})
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual(plans[0]["status"], "blocked")
        self.assertIn("--python-cmd", plans[0]["why"])


class OtherConfigTest(unittest.TestCase):
    def _scan(self, files):
        e = SshConfigTest._project(self, files)
        _, scan = e.json("scan", "--repo", e.repo)
        return e, scan

    def _got(self, scan):
        return sorted((f["pattern"], f["algorithm"]) for f in scan["findings"] + scan["inventory"])

    def test_haproxy(self):
        _, scan = self._scan({"haproxy/haproxy.cfg": "global\n  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\n"
                                                      "  ssl-default-bind-curves X25519MLKEM768:X25519\n"
                                                      "frontend f\n  bind :443 ssl crt /c.pem ssl-min-ver TLSv1.3 curves P-256\n"})
        self.assertEqual(self._got(scan), [("haproxy-curves", "ECDH"), ("haproxy-curves", "HYBRID-KEM"),
                                           ("haproxy-tls", "TLS1.3"), ("haproxy-tls", "TLS<1.3")])

    def test_envoy(self):
        _, scan = self._scan({"envoy/envoy.yaml": "tls_params:\n  tls_minimum_protocol_version: TLSv1_2\n"
                                                  "  ecdh_curves:\n  - X25519MLKEM768\n  - X25519\n"
                                                  "other:\n  tls_minimum_protocol_version: TLS_AUTO\n"})
        self.assertEqual(self._got(scan), [("envoy-curves", "HYBRID-KEM"), ("envoy-tls-min", "TLS<1.3")])

    def test_ingress_nginx_configmap(self):
        _, scan = self._scan({"k8s/ingress.yaml": "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: \"TLSv1.2 TLSv1.3\"\n"
                                                  "  ssl-ecdh-curve: \"X25519:prime256v1\"\n"})
        self.assertEqual(self._got(scan), [("k8s-nginx-curves", "ECDH"), ("k8s-nginx-protocols", "TLS<1.3")])

    def test_terraform_tls_kms_and_named_policies(self):
        e, scan = self._scan({"infra/main.tf": 'resource "azurerm_storage_account" "a" {\n  min_tls_version = "TLS1_2"\n}\n'
                                               'resource "aws_cloudfront_distribution" "d" {\n'
                                               '  minimum_protocol_version = "TLSv1.2_2021"\n}\n'
                                               'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "RSA_2048"\n}\n'
                                               'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'})
        self.assertEqual(self._got(scan), [("tf-kms-key", "RSA"), ("tf-tls-min", "TLS<1.3"), ("tf-tls-min", "TLS<1.3"),
                                           ("tls-policy", "TLS<1.3"), ("tls-policy-kex", "ECDH")])
        self.assertEqual(scan["status"], "COMPLETE")
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        kms = [p for p in plans if p["algorithm"] == "RSA"][0]
        self.assertEqual(kms["status"], "inventory only")
        self.assertIn("KMS", kms["why"])

    def test_ipsec_is_listed_and_never_read(self):
        _, scan = self._scan({"etc/ipsec.secrets": ": PSK \"secret\"\n", "etc/swanctl/swanctl.conf": "connections {}\n"})
        self.assertEqual(scan["findings"], [])
        self.assertEqual(sum("IPsec configuration" in r for r in scan["incomplete"]), 2)


class BuildReviewTest(unittest.TestCase):
    """Reproductions from the three-way review of the build, 2026-12-11."""

    def _p(self, files, probe=PROBE_SSH_MLKEM):
        return SshConfigTest._project(self, files, probe)

    def _fix(self, e, pred, old, new, rel="etc/ssh/sshd_config"):
        _, scan = e.json("scan", "--repo", e.repo)
        f = [x for x in scan["findings"] if pred(x)][0]
        e.run("plan", "--repo", e.repo, "--fix", f["id"], "--approve", "migration")
        e.edit(rel, old, new)
        _, res = e.json("check", f["id"], "--repo", e.repo, "--tests", "pass")
        return res["status"]

    def test_member_removal_must_not_touch_other_members(self):
        conf = "MACs hmac-sha2-256,hmac-sha1,hmac-sha2-512\n"
        e = self._p({"etc/ssh/sshd_config": conf})
        self.assertEqual(self._fix(e, lambda f: f["pattern"] == "ssh-member", conf, "MACs hmac-sha2-256\n"), "list_changed")
        e = self._p({"etc/ssh/sshd_config": conf})
        self.assertEqual(self._fix(e, lambda f: f["pattern"] == "ssh-member", conf, "MACs hmac-sha2-256,hmac-sha2-512\n"),
                         "migrated")

    def test_member_removal_must_not_delete_another_block(self):
        conf = "MACs hmac-sha2-256,hmac-sha1\nMatch User x\n  MACs hmac-md5\n"
        e = self._p({"etc/ssh/sshd_config": conf})
        self.assertNotEqual(self._fix(e, lambda f: f["pattern"] == "ssh-member" and f["line"] == 1, conf,
                                      "MACs hmac-sha2-256\nMatch User x\n"), "migrated")

    def test_sole_member_removal_deletes_the_directive(self):
        e = self._p({"etc/ssh/sshd_config": "Port 22\nHostKeyAlgorithms ssh-rsa\n"})
        self.assertEqual(self._fix(e, lambda f: f["pattern"] == "ssh-sha1", "HostKeyAlgorithms ssh-rsa\n", ""), "migrated")

    def test_unremoving_mlkem_next_to_sntrup(self):
        conf = "KexAlgorithms -mlkem768x25519-sha256,sntrup761x25519-sha512\n"
        e = self._p({"etc/ssh/sshd_config": conf})
        self.assertEqual(self._fix(e, lambda f: f["algorithm"] == "SSH-PQ-KEX-REMOVED", conf,
                                   "KexAlgorithms -sntrup761x25519-sha512\n"), "migrated")

    def test_empty_list_is_not_a_fix(self):
        e = self._p({"etc/ssh/sshd_config": "KexAlgorithms -mlkem*\n"})
        self.assertEqual(self._fix(e, lambda f: f["algorithm"] == "SSH-PQ-KEX-REMOVED", "KexAlgorithms -mlkem*\n",
                                   'KexAlgorithms ""\n'), "exclusions_changed")

    def test_aes_size_and_mode_come_from_the_call(self):
        hits = patterns.scan_text("Cipher(algorithms.AES128(k), modes.GCM(iv))\n", "py")[0]
        self.assertEqual(hits[0][5], "aes-128-gcm")
        hits = patterns.scan_text("Cipher(algorithms.AES(k), modes.CBC(iv))\nunused = modes.GCM(iv)\n", "py")[0]
        self.assertEqual(hits[0][5], "AES")

    def test_python_names_built_at_run_time_are_dynamic(self):
        hits = [(h[0], h[2]) for h in patterns.scan_text('hashlib.new("sha256" + s)\nhmac.new(k, m, algo)\n', "py")[0]]
        self.assertEqual(hits, [("py-hashlib-dynamic", "dynamic"), ("py-hmac-dynamic", "dynamic")])

    def test_kms_names_are_exact(self):
        hits = configs.scan_terraform('key_spec = "ML_DSA_BOGUS"\nalgorithm = "ECDSA"\nkey_spec = "SYMMETRIC_DEFAULT"\n')[0]
        self.assertEqual([h[2] for h in hits], ["unrecognized:ML_DSA_BOGUS", "ECDSA"])

    def test_envoy_json_and_max_version(self):
        hits = configs.scan_envoy('{"tls_params":{"tls_minimum_protocol_version":"TLSv1_2","tls_maximum_protocol_version":"TLSv1_2",'
                                  '"ecdh_curves":["X25519"]}}')
        self.assertEqual(sorted((h[0], h[2], h[5]) for h in hits),
                         [("envoy-curves", "ECDH", "X25519"), ("envoy-tls-min", "TLS<1.3", "TLSv1.2")])

    def test_envoy_is_never_approved_on_the_openssl_probe(self):
        probe = dict(PROBE_NODE22_NO_PQC, openssl={"runtime": "openssl", "version": "OpenSSL 3.5.0", "local": False,
                                                   "command": "server-openssl", "caps": {"tls-hybrid": True}})
        e = self._p({"envoy.yaml": "tls_params:\n  ecdh_curves: [X25519]\n"}, probe)
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual((plans[0]["status"], plans[0]["readiness"]["state"]), ("blocked", "unknown"))

    def test_code_tls_groups_need_the_tls_hybrid_capability(self):
        probe = {"node": {"runtime": "node", "version": "22.11.0", "local": False, "command": "prod-node",
                          "caps": {"ml-kem": False, "ml-dsa": False, "tls-hybrid": True}}, "php": None, "openssl": None}
        e = self._p({"src/s.js": "tls.createServer({ecdhCurve: 'prime256v1'});\n"}, probe)
        e.run("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual(plans[0]["status"], "needs your approval")
        self.assertIn("X25519MLKEM768", plans[0]["target"])

    def test_haproxy_versions_turned_off_one_by_one(self):
        hits = configs.scan_haproxy("frontend f\n  bind :443 ssl crt /c.pem no-sslv3 no-tlsv10 no-tlsv11\n")
        self.assertEqual([(h[2], h[5]) for h in hits], [("TLS<1.3", "TLSv1.2 TLSv1.3")])

    def test_long_lines_with_a_common_prefix_are_two_findings(self):
        a = "ssl_conf_command Groups " + ":".join(["X25519"] * 12)
        e = self._p({"nginx/s.conf": a + ":prime256v1;\n" + a + ":secp384r1;\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(len({f["key"] for f in scan["findings"]}), 2)

    def test_tls_group_lists_record_members(self):
        e = self._p({"nginx/s.conf": "ssl_ecdh_curve X25519MLKEM768:X25519;\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual([m["name"] for m in scan["inventory"][0]["members"]], ["X25519MLKEM768", "X25519"])

    def test_git_signing_host_keys_ingress_and_python_lockfiles(self):
        e = self._p({".github/workflows/r.yml": "run: git tag -s v1 -m v1\n", ".gitconfig": "[commit]\n  gpgsign = true\n",
                     "k8s/ing.yaml": "kind: Ingress\nspec:\n  tls:\n  - hosts: [a]\n", "requirements.txt": "cryptography==44\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertEqual(sorted({x["tool"] for x in scan["signing"]}), ["git signing"])
        reasons = " ".join(s["reason"] for s in scan["coverage"]["skipped"])
        self.assertIn("Kubernetes Ingress", reasons)
        self.assertNotIn("requirements.txt", reasons)
        self.assertEqual([(d["name"], d["version"]) for d in scan["dependencies"]], [("cryptography", "44")])


class AdvisorReviewTest(unittest.TestCase):
    def test_hmac_key_never_in_evidence_and_nested_hash_found(self):
        hits = patterns.scan_text("hmac.new(b'hunter2-secret', m, hashlib.sha1)\n", "py")[0]
        self.assertEqual(hits[0][4], "hmac.new(..., hashlib.sha1)")
        e = SshConfigTest._project(self, {"a.py": "hmac.new(b'hunter2-secret', m, hashlib.sha1)\n"})
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertNotIn("hunter2", json.dumps(scan))
        hits = patterns.scan_text("hmac.new(hashlib.md5(k).digest(), m, hashlib.sha256)\n", "py")[0]
        self.assertEqual(sorted(h[2] for h in hits), ["HMAC-SHA-2", "MD5"])

    def test_member_removal_next_to_another_block(self):
        conf = "MACs hmac-sha2-256,hmac-sha1\nMatch User x\n  MACs hmac-md5\n"
        e = SshConfigTest._project(self, {"etc/ssh/sshd_config": conf}, PROBE_SSH_MLKEM)
        st = BuildReviewTest._fix(self, e, lambda f: f["pattern"] == "ssh-member" and f["line"] == 1, conf,
                                  "MACs hmac-sha2-256\nMatch User x\n  MACs hmac-md5\n")
        self.assertEqual(st, "migrated")


class SecondPassTest(unittest.TestCase):
    """Reproductions from the second three-way review, 2026-12-11."""

    def _p(self, files):
        return SshConfigTest._project(self, files, PROBE_SSH_MLKEM)

    def _st(self, e, pred, old, new):
        return BuildReviewTest._fix(self, e, pred, old, new)

    def test_deleting_an_identical_directive_in_another_block_is_out_of_scope(self):
        conf = "Host a\n  MACs hmac-sha2-256,hmac-sha1\nHost b\n  MACs hmac-sha2-256\n"
        e = self._p({"etc/ssh/sshd_config": conf})
        st = self._st(e, lambda f: f["pattern"] == "ssh-member", conf, "Host a\n  MACs hmac-sha2-256\nHost b\n")
        self.assertNotIn(st, ("migrated", "applied_untested"))

    def test_only_the_planned_line_may_change(self):
        e = self._p({"etc/ssh/sshd_config": "Port 22\nKexAlgorithms -mlkem*\n"})
        st = self._st(e, lambda f: f["algorithm"] == "SSH-PQ-KEX-REMOVED", "KexAlgorithms -mlkem*\n", '\nKexAlgorithms ""\n')
        self.assertEqual(st, "exclusions_changed")
        e = self._p({"etc/ssh/sshd_config": "KexAlgorithms -mlkem768x25519-sha256\n"})
        st = self._st(e, lambda f: f["algorithm"] == "SSH-PQ-KEX-REMOVED", "KexAlgorithms -mlkem768x25519-sha256\n",
                      "KexAlgorithms -curve25519-sha256\n")
        self.assertEqual(st, "exclusions_changed")

    def test_pycryptodome_mode_is_read_from_its_own_call(self):
        hits = patterns.scan_text("c = AES.new(k, AES.MODE_CBC)\nunused = AES.MODE_GCM\n", "py")[0]
        self.assertEqual(hits[0][5], "AES")

    def test_envoy_limits_from_different_blocks_are_not_paired(self):
        hits = configs.scan_envoy('[{"tls_params":{"tls_minimum_protocol_version":"TLSv1_3"}},'
                                  '{"tls_params":{"tls_maximum_protocol_version":"TLSv1_2"}}]')
        self.assertEqual(sorted((h[0], h[2]) for h in hits), [("envoy-tls-max", "TLS<1.3"), ("envoy-tls-min", "TLS1.3")])

    def test_gitconfig_sections_and_values(self):
        from pqcsweep import signing
        got = signing.scan_text(".gitconfig", "[commit]\n  gpgsign = false\n[log]\n  format = oneline\n[pretty]\n  format = ssh\n"
                                              "[tag]\n  gpgsign = true\n[gpg]\n  format = ssh\n")
        self.assertEqual([x["line"] for x in got], [8, 10])

    def test_symlinked_yaml_is_reported(self):
        e = self._p({"real/envoy.yaml": "tls_params:\n  tls_minimum_protocol_version: TLSv1_2\n"})
        os.symlink("real/envoy.yaml", os.path.join(e.repo, "envoy.yaml"))
        _, scan = e.json("scan", "--repo", e.repo)
        self.assertTrue(any(s["path"] == "envoy.yaml" for s in scan["coverage"]["skipped"]))

    def test_python_set_groups_is_scanned(self):
        hits = patterns.scan_text("ctx.set_groups('prime256v1')\n", "py")[0]
        self.assertEqual((hits[0][0], hits[0][2]), ("py-tls-groups", "ECDH"))


@unittest.skipUnless(shutil.which("git"), "git not on PATH")
class GuardReviewTest(unittest.TestCase):
    def _repo(self, files):
        return GuardTest._repo(self, files)

    def _guard(self, e, *extra):
        return GuardTest._guard(self, e, *extra)

    def test_a_move_that_changes_the_class_is_a_regression(self):
        e = self._repo({"etc/ssh/ssh_config": "HostKeyAlgorithms ssh-rsa\n"})
        os.makedirs(os.path.join(e.repo, "etc/ssh2"))
        os.rename(os.path.join(e.repo, "etc/ssh/ssh_config"), os.path.join(e.repo, "etc/ssh2/sshd_config"))
        code, cmp = self._guard(e)
        self.assertEqual(code, 1, cmp)

    def test_each_removed_hybrid_needs_its_own_replacement(self):
        e = self._repo({"nginx/a.conf": "ssl_ecdh_curve X25519MLKEM768;\nssl_ecdh_curve X25519MLKEM768;\n"})
        GuardTest._write(self, e, "nginx/a.conf", "ssl_ecdh_curve SecP256r1MLKEM768;\n")
        code, cmp = self._guard(e)
        self.assertEqual(code, 1)
        self.assertEqual([r["count"] for r in cmp["regressions"]], [1])

    def test_a_lockfile_the_change_breaks_is_a_regression(self):
        e = self._repo({"package.json": '{"name": "x"}', "package-lock.json": '{"name": "x", "lockfileVersion": 3, "packages": {}}'})
        GuardTest._write(self, e, "package-lock.json", "{bad")
        code, cmp = self._guard(e)
        self.assertEqual(code, 1, cmp)

    def test_editing_a_manifest_that_never_had_a_lockfile_is_not_a_regression(self):
        e = self._repo({"package.json": '{"name": "x", "dependencies": {"node-forge": "^1.3.1"}}'})
        GuardTest._write(self, e, "package.json", '{"name": "x", "version": "2", "dependencies": {"node-forge": "^1.3.1"}}')
        code, cmp = self._guard(e)
        self.assertEqual((code, cmp["regressions"]), (0, []))

    def test_deleting_a_lockfile_is_a_regression(self):
        e = self._repo({"package.json": '{"name": "x", "dependencies": {"node-forge": "^1.3.1"}}',
                        "package-lock.json": '{"name": "x", "lockfileVersion": 3, "packages": {"": {"dependencies": '
                                             '{"node-forge": "^1.3.1"}}, "node_modules/node-forge": {"version": "1.3.1"}}}'})
        os.remove(os.path.join(e.repo, "package-lock.json"))
        code, cmp = self._guard(e)
        self.assertEqual(code, 1, cmp)

    def test_tracked_files_matched_by_gitignore_are_compared_the_same_way(self):
        e = self._repo({".gitignore": "*.conf\n", "src/a.js": "x;\n"})
        GuardTest._write(self, e, "nginx.conf", "ssl_protocols TLSv1.2;\n")
        g = ["git", "-C", e.repo, "-c", "user.email=t@example.com", "-c", "user.name=t"]
        subprocess.run(g + ["add", "-f", "nginx.conf"], check=True)
        subprocess.run(g + ["commit", "-qm", "conf"], check=True)
        code, cmp = self._guard(e)
        self.assertEqual((code, cmp["regressions"]), (0, []))


class PlanPriorityTest(unittest.TestCase):
    def test_key_establishment_then_signatures_then_the_rest(self):
        e = Env("app")
        self.addCleanup(e.close)
        _, scan = e.json("scan", "--repo", e.repo)
        _, plans = e.json("plan", "--repo", e.repo)
        self.assertEqual(sorted(p["id"] for p in plans), sorted(f["id"] for f in scan["findings"]))
        tiers = [p["priority"] for p in plans]
        self.assertEqual(tiers, sorted(tiers))
        usage = {p["usage"]: p["priority"] for p in plans if p["class"] != "disallowed"}
        self.assertEqual([p["algorithm"] for p in plans if p["priority"] == 1], ["TDEA"])
        self.assertEqual((usage["key-establishment"], usage["protocol"], usage["undetermined"]), (2, 2, 2))
        self.assertEqual(usage["signature"], 3)
        self.assertEqual(usage["hash"], 4)
        for t in (1, 2, 3, 4):
            ids = [int(p["id"][1:]) for p in plans if p["priority"] == t]
            self.assertEqual(ids, sorted(ids), "scan order (and IDs) kept within a tier")

    def test_markdown_has_one_heading_per_tier_in_order(self):
        e = Env("app")
        self.addCleanup(e.close)
        e.run("scan", "--repo", e.repo)
        _, out = e.run("plan", "--repo", e.repo)
        heads = [l for l in out.splitlines() if l.startswith("## ")]
        self.assertEqual(heads, ["## 1. Already disallowed", "## 2. Key establishment and TLS versions",
                                 "## 3. Signatures", "## 4. Hashes, MACs and ciphers"])
        self.assertIn("EO 14412", out)

    def test_single_fix_has_no_heading(self):
        e = Env("app")
        self.addCleanup(e.close)
        _, scan = e.json("scan", "--repo", e.repo)
        _, out = e.run("plan", "--repo", e.repo, "--fix", _by(scan["findings"], "SHA-1")[0]["id"])
        self.assertNotIn("## ", out)

    def test_every_priority_cites_what_it_quotes(self):
        for t in rules.load()["priorities"]:
            self.assertTrue(t["title"] and t["why"])


class FinalReviewTest(unittest.TestCase):
    def test_envoy_max_is_not_borrowed_from_the_next_chain(self):
        text = ("a:\n  tls_minimum_protocol_version: TLSv1_0\nb:\n  tls_minimum_protocol_version: TLSv1_2\n"
                "  tls_maximum_protocol_version: TLSv1_2\n# tls_minimum_protocol_version: TLSv1_0\n")
        hits = configs.scan_envoy(text)
        self.assertEqual([(h[1], h[5]) for h in hits], [(2, "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"), (4, "TLSv1.2")])

    def test_kms_specs_real_names_are_recognised(self):
        for name in ("RSA_SIGN_PKCS1_2048_SHA1", "ECC_NIST_EDWARDS25519", "ML_KEM_768", "PQ_SIGN_ML_DSA_65"):
            self.assertFalse(configs._kms_algo(name)[0].startswith("unrecognized:"), name)

    def test_git_signing_ignores_signoff_and_pretty_format(self):
        from pqcsweep import signing
        self.assertEqual(signing.scan_text(".github/workflows/x.yml", "run: git commit -s -m x\n"), [])
        self.assertEqual(signing.scan_text(".gitconfig", "[pretty]\n  format = %h\n"), [])
        self.assertTrue(signing.scan_text(".github/workflows/x.yml", "run: git tag -s v1\n"))


class ReadEverythingTest(unittest.TestCase):
    """Python lockfiles, named provider TLS policies and Kubernetes
    controller TLS settings are read, not listed as not covered."""

    def _scan(self, files):
        return OtherConfigTest._scan(self, files)

    def _got(self, scan):
        return OtherConfigTest._got(self, scan)

    def _reasons(self, scan):
        return " | ".join(s["reason"] for s in scan["coverage"]["skipped"])

    def test_requirements_pins_hashes_includes_and_unpinned(self):
        _, scan = self._scan({"requirements.txt": "# top\ncryptography==44.0.1 \\\n    --hash=sha256:aa\n"
                                                  "PyJWT[crypto]>=2 ; python_version > '3.8'\n-r svc/base.in\n",
                              "svc/base.in": "paramiko==3.4.0\n"})
        self.assertEqual(sorted((d["name"], d["version"]) for d in scan["dependencies"]),
                         [("cryptography", "44.0.1"), ("paramiko", "3.4.0"), ("pyjwt", "unpinned (>=2)")])
        self.assertEqual(scan["status"], "COMPLETE")
        self.assertTrue(any("requirements.txt: 1 requirement(s) without an exact version" in b for b in scan["blind_spots"]))

    def test_poetry_uv_pdm_and_pipfile_locks(self):
        toml = '[[package]]\nname = "PyNaCl"\nversion = "1.5.0"\n\n[package.dependencies]\ncffi = ">=1"\n'
        _, scan = self._scan({"a/poetry.lock": toml, "b/uv.lock": toml, "c/pdm.lock": toml,
                              "d/Pipfile.lock": json.dumps({"_meta": {}, "default": {"rsa": {"version": "==4.9"}},
                                                            "develop": {}})})
        self.assertEqual(sorted((d["lockfile"], d["name"], d["version"]) for d in scan["dependencies"]),
                         [("a/poetry.lock", "pynacl", "1.5.0"), ("b/uv.lock", "pynacl", "1.5.0"),
                          ("c/pdm.lock", "pynacl", "1.5.0"), ("d/Pipfile.lock", "rsa", "4.9")])
        self.assertEqual(scan["status"], "COMPLETE")

    def test_unreadable_lockfile_and_outside_include_are_incomplete(self):
        _, scan = self._scan({"Pipfile.lock": "{bad", "requirements.txt": "-r ../../etc/reqs.txt\n"})
        self.assertEqual(scan["status"], "INCOMPLETE")
        text = " ".join(scan["incomplete"])
        self.assertIn("Pipfile.lock: cannot parse", text)
        self.assertIn("not a file of this project", text)

    def test_listed_policy_gives_version_and_key_exchange(self):
        _, scan = self._scan({"main.tf": 'resource "aws_lb_listener" "l" {\n'
                                         '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"\n}\n'
                                         'resource "aws_api_gateway_domain_name" "d" {\n  security_policy = "TLS_1_0"\n}\n'})
        self.assertEqual(self._got(scan), [("tls-policy", "TLS<1.3"), ("tls-policy", "TLS<1.3"),
                                           ("tls-policy-kex", "ECDH"), ("tls-policy-kex", "HYBRID-KEM")])
        self.assertEqual(scan["status"], "COMPLETE")

    def test_unlisted_policy_and_unresolvable_reference_are_incomplete(self):
        _, scan = self._scan({"main.tf": 'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-Made-Up"\n}\n'
                                         'resource "aws_lb_listener" "m" {\n  ssl_policy = local.p\n}\n'})
        self.assertEqual(scan["status"], "INCOMPLETE")
        self.assertIn("ELBSecurityPolicy-Made-Up", self._reasons(scan))
        self.assertIn("local.p", self._reasons(scan))

    def test_policy_names_follow_the_provider_scheme(self):
        self.assertEqual(configs.policy("ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07")[1:], ("1.2", "1.3", False))
        self.assertEqual(configs.policy("ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07")[1:], ("1.3", "1.3", True))
        self.assertEqual(configs.policy("ELBSecurityPolicy-TLS-1-2-Ext-2018-06")[1:], ("1.2", "1.2", False))
        self.assertEqual(configs.policy("ELBSecurityPolicy-2016-08")[1:], ("1.0", "1.2", False))
        self.assertEqual(configs.policy("SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09")[1:], ("1.2", "1.3", True))
        self.assertEqual(configs.policy("SecurityPolicy_TLS13_2025_EDGE")[1:], ("1.3", "1.3", False))
        self.assertEqual(configs.policy("AppGwSslPolicy20170401S")[1:], ("1.2", "1.2", False))
        self.assertIsNone(configs.policy("ELBSecurityPolicy-FS-2018-06"))
        self.assertIsNone(configs.policy("AppGwSslPolicy20990101"))

    def test_policy_expressions_are_not_followed(self):
        _, scan = self._scan({"main.tf": 'resource "aws_lb_listener" "l" {\n  ssl_policy = var.pol\n}\n'
                                         'resource "aws_lb_listener" "m" {\n  ssl_policy = null\n}\n'})
        self.assertEqual(scan["status"], "INCOMPLETE")
        self.assertIn('"var.pol" is not one pqc-sweep recognises, or is set by an expression', self._reasons(scan))
        self.assertNotIn('"null"', self._reasons(scan))

    def test_not_tls_policies_are_ignored(self):
        _, scan = self._scan({"main.tf": 'resource "google_compute_backend_service" "b" {\n'
                                         '  security_policy = google_compute_security_policy.armor.id\n}\n'
                                         'resource "aws_iam_role_policy" "r" {\n  policy_name = "x"\n}\n'
                                         'resource "aws_ses_configuration_set" "s" {\n  delivery_options {\n'
                                         '    tls_policy = "Require"\n  }\n}\n'})
        self.assertEqual(scan["status"], "COMPLETE")

    def test_azure_policy_name_and_gcp_reference(self):
        _, scan = self._scan({"main.tf": 'resource "azurerm_application_gateway" "g" {\n  ssl_policy {\n'
                                         '    policy_type = "Predefined"\n    policy_name = "AppGwSslPolicy20220101"\n  }\n}\n'})
        self.assertEqual(scan["status"], "COMPLETE")
        self.assertEqual(self._got(scan), [("tls-policy", "TLS<1.3"), ("tls-policy-kex", "ECDH")])
        _, scan = self._scan({"main.tf": 'resource "google_compute_target_https_proxy" "p" {\n'
                                         '  ssl_policy = google_compute_ssl_policy.s.id\n}\n'})
        self.assertIn("google_compute_ssl_policy.s.id", self._reasons(scan))

    def test_plan_for_policy_key_exchange(self):
        e, scan = self._scan({"main.tf": 'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'
                                         'resource "azurerm_application_gateway" "g" {\n  ssl_policy {\n'
                                         '    policy_name = "AppGwSslPolicy20220101"\n  }\n}\n'})
        _, plan = e.json("plan", "--repo", e.repo)
        kex = {p["evidence"].split()[0]: p for p in plan if p["algorithm"] == "ECDH"}
        self.assertEqual(kex["ssl_policy"]["status"], "needs your approval")
        self.assertIn("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", kex["ssl_policy"]["target"])
        self.assertEqual(kex["policy_name"]["status"], "blocked")
        self.assertIn("Azure Application Gateway lists no TLS policy", kex["policy_name"]["why"])

    def test_ingress_without_its_own_settings_is_not_covered(self):
        _, scan = self._scan({"k8s/ing.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\nspec:\n"
                                              "  ingressClassName: nginx\n  tls:\n  - hosts: [a]\n---\n"
                                              "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: \"TLSv1.2 TLSv1.3\"\n"})
        self.assertEqual(self._got(scan), [("k8s-nginx-protocols", "TLS<1.3")])
        self.assertEqual(scan["coverage"]["skipped"][0]["path"], "k8s/ing.yaml:1")
        self.assertIn("does not work out which one applies", self._reasons(scan))

    def test_traefik_tlsoption(self):
        _, scan = self._scan({"k8s/opt.yaml": "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nmetadata:\n  name: default\n"
                                              "spec:\n  minVersion: VersionTLS12\n  curvePreferences:\n"
                                              "    - X25519MLKEM768\n    # classical fallback\n    - CurveP256\n"})
        self.assertEqual(scan["status"], "COMPLETE", scan["incomplete"])
        self.assertEqual(self._got(scan), [("traefik-curves", "HYBRID-KEM"), ("traefik-tls-version", "TLS<1.3")])
        members = [f for f in scan["inventory"] if f["pattern"] == "traefik-curves"][0]["members"]
        self.assertEqual([m["name"] for m in members], ["X25519MLKEM768", "secp256r1"])

    def test_envoy_gateway_policy(self):
        _, scan = self._scan({"ctp.yaml": "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: ClientTrafficPolicy\nspec:\n"
                                          "  tls:\n    minVersion: \"1.3\"\n    ecdhCurves: [X25519MLKEM768, X25519]\n---\n"
                                          "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: ClientTrafficPolicy\nspec:\n"
                                          "  tls:\n    minVersion: Auto\n"})
        self.assertEqual(scan["status"], "COMPLETE", scan["incomplete"])
        self.assertEqual(self._got(scan), [("envoy-gw-curves", "HYBRID-KEM"), ("envoy-gw-tls-version", "TLS1.3")])

    def test_alb_annotation(self):
        ing = ("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n"
               "    \"alb.ingress.kubernetes.io/ssl-policy\": ELBSecurityPolicy-TLS13-1-3-PQ-2025-09\n"
               "spec:\n  tls:\n  - hosts: [a]\n")
        _, scan = self._scan({"ing.yaml": ing})
        self.assertEqual(scan["status"], "COMPLETE", scan["incomplete"])
        self.assertEqual(self._got(scan), [("tls-policy", "TLS1.3"), ("tls-policy-kex", "HYBRID-KEM")])

    def test_istio_gateway_versions(self):
        gw = ("apiVersion: networking.istio.io/v1\nkind: Gateway\nspec:\n  servers:\n  - port: {number: 443}\n"
              "    tls:\n      mode: SIMPLE\n%s")
        _, scan = self._scan({"gw.yaml": gw % "      minProtocolVersion: TLSV1_3\n"})
        self.assertEqual(scan["status"], "COMPLETE", scan["incomplete"])
        self.assertEqual(self._got(scan), [("envoy-istio-tls-version", "TLS1.3")])
        _, scan = self._scan({"gw.yaml": gw % ""})
        self.assertIn("minProtocolVersion", self._reasons(scan))

    def test_istio_gateway_reads_every_server(self):
        gw = ("apiVersion: networking.istio.io/v1\nkind: Gateway\nspec:\n  servers:\n"
              "  - port: {number: 443}\n    tls:\n      mode: SIMPLE\n      minProtocolVersion: TLSV1_3\n"
              "  - port: {number: 8443}\n    tls:\n      mode: SIMPLE\n      minProtocolVersion: TLSV1_0\n"
              "  - port: {number: 9443}\n    tls:\n      mode: MUTUAL\n")
        _, scan = self._scan({"gw.yaml": gw})
        self.assertEqual(sorted(self._got(scan)), [("envoy-istio-tls-version", "TLS1.3"), ("envoy-istio-tls-version", "TLS<1.3")])
        self.assertIn("minProtocolVersion", self._reasons(scan))

    def test_yaml_document_marker_with_comment(self):
        from pqcsweep import k8s
        self.assertEqual(len(k8s.documents("a: 1\n--- # Source: chart/x.yaml\nkind: B\n")), 2)

    def test_cloudfront_and_path_requirement_names(self):
        from pqcsweep import pylocks
        for v in ("TLSv1", "TLSv1_2016", "SSLv3"):
            hits, _ = configs.scan_terraform('minimum_protocol_version = "%s"\n' % v)
            self.assertEqual([(h[0], h[2]) for h in hits], [("tf-tls-min", "TLS<1.3")], v)
        entries, _, unpinned = pylocks.parse_requirements("vendor/pkg-1.0.whl\nrequests==2.0\n")
        self.assertEqual([e["name"] for e in entries], ["requests"])
        self.assertEqual(unpinned, 1)

    def test_crlf_yaml_documents(self):
        _, scan = self._scan({"opt.yaml": "a: b\r\n---\r\napiVersion: traefik.io/v1alpha1\r\nkind: TLSOption\r\n"
                                          "spec:\r\n  minVersion: VersionTLS13\r\n"})
        self.assertEqual([(f["pattern"], f["line"]) for f in scan["inventory"]], [("traefik-tls-version", 6)])

    def test_excluded_requirements_include_is_not_read(self):
        _, scan = self._scan({"requirements.txt": "-r extra/reqs.txt\n", "extra/reqs.txt": "rsa==4.9\n"})
        self.assertEqual(len(scan["dependencies"]), 1)
        e = SshConfigTest._project(self, {"requirements.txt": "-r extra/reqs.txt\n", "extra/reqs.txt": "rsa==4.9\n"})
        _, scan = e.json("scan", "--repo", e.repo, "--exclude", "extra/*")
        self.assertEqual(scan["dependencies"], [])

    def test_python_fstring_expression_is_code(self):
        hits, _ = patterns.scan_text('import hashlib\nx = f"{hashlib.md5(b).hexdigest()} and {{hashlib.sha1}}"\n', "py")
        self.assertEqual([h[2] for h in hits], ["MD5"])

    def test_signing_evidence_leaves_out_arguments(self):
        from pqcsweep import signing
        got = signing.scan_text(".github/workflows/x.yml", "run: gpg --batch --passphrase hunter2 --detach-sign a\n")
        self.assertEqual([x["evidence"] for x in got], ["gpg"])


if __name__ == "__main__":
    unittest.main()
