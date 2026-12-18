"""Gate behaviour: baseline, risk acceptance, audit vs enforce, sanitizing."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GATE = Path(__file__).resolve().parent.parent / "scan" / "gate.py"


def sarif(tool, results, rules=None):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": rules or []}}, "results": results}]}


def result(rule, path, line, snippet="x", level=None, pf=None):
    r = {"ruleId": rule, "message": {"text": rule},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": path},
                                             "region": {"startLine": line, "snippet": {"text": snippet}}}}]}
    if level:
        r["level"] = level
    if pf:
        r["partialFingerprints"] = pf
    return r


class GateTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        (self.dir / "raw").mkdir()
        (self.dir / "raw" / "semgrep.sarif").write_text(json.dumps(sarif("Semgrep OSS", [
            result("rules.sql-built-from-strings-js", "api/a.js", 10, "db.query(`x${y}`)", "error"),
            result("rules.cors-wildcard-js", "api/b.js", 3, "cors()", "warning"),
        ])))
        (self.dir / "raw" / "gitleaks.sarif").write_text(json.dumps(sarif("gitleaks", [
            result("generic-api-key", "config.yaml", 4, "REDACTED",
                   pf={"commitSha": "abc123", "email": "someone@example.com", "author": "Someone"}),
        ])))

    def run_gate(self, *args, today="2026-12-17"):
        p = subprocess.run([sys.executable, str(GATE), *map(str, self.dir.glob("raw/*.sarif")),
                            "--out-dir", str(self.dir), "--today", today, *map(str, args)],
                           capture_output=True, text=True)
        findings = json.loads((self.dir / "report" / "findings.json").read_text())
        return p.returncode, {f["rule"]: f for f in findings}, p.stdout

    def risk(self, body):
        f = self.dir / "risk.toml"
        f.write_text(body)
        return f

    def test_audit_never_fails(self):
        rc, _, out = self.run_gate("--mode", "audit")
        self.assertEqual(rc, 0)
        self.assertIn("would block", out)

    def test_enforce_fails_on_new_error(self):
        rc, f, _ = self.run_gate("--mode", "enforce")
        self.assertEqual(rc, 1)
        self.assertEqual(f["generic-api-key"]["level"], "error")  # secrets are always error

    def test_warning_does_not_block_at_error_threshold(self):
        base = self.dir / "baseline.json"
        self.run_gate("--write-baseline", base)
        data = json.loads(base.read_text())
        data["findings"] = [e for e in data["findings"] if e["rule"] != "cors-wildcard-js"]
        base.write_text(json.dumps(data))
        rc, f, _ = self.run_gate("--mode", "enforce", "--baseline", base)
        self.assertEqual(f["cors-wildcard-js"]["state"], "new")
        self.assertEqual(rc, 0)

    def test_baseline_makes_existing_findings_non_blocking(self):
        base = self.dir / "baseline.json"
        self.run_gate("--write-baseline", base)
        rc, f, _ = self.run_gate("--mode", "enforce", "--baseline", base)
        self.assertEqual(rc, 0)
        self.assertTrue(all(x["state"] == "baselined" for x in f.values()))

    def test_fingerprint_survives_line_shift(self):
        base = self.dir / "baseline.json"
        self.run_gate("--write-baseline", base)
        doc = json.loads((self.dir / "raw" / "semgrep.sarif").read_text())
        for r in doc["runs"][0]["results"]:
            r["locations"][0]["physicalLocation"]["region"]["startLine"] += 40
        (self.dir / "raw" / "semgrep.sarif").write_text(json.dumps(doc))
        _, f, _ = self.run_gate("--baseline", base)
        self.assertEqual(f["sql-built-from-strings-js"]["state"], "baselined")

    def test_valid_acceptance_suppresses(self):
        risk = self.risk('''
[[accept]]
rule = "sql-built-from-strings-js"
path = "api/*.js"
type = "false-positive"
owner = "tejalgoyal2"
reason = "identifier comes from a fixed allowlist two lines up"
expires = 2027-06-01
[[accept]]
rule = "generic-api-key"
path = "config.yaml"
type = "accepted-risk"
owner = "tejalgoyal2"
reason = "sandbox key, revoked at the provider, history rewrite not worth it"
expires = 2027-01-31
''')
        rc, f, _ = self.run_gate("--mode", "enforce", "--risk-file", risk)
        self.assertEqual(rc, 0)
        self.assertEqual(f["generic-api-key"]["state"], "accepted")
        sar = json.loads((self.dir / "sarif" / "gitleaks.sarif").read_text())
        self.assertEqual(sar["runs"][0]["results"][0]["suppressions"][0]["status"], "accepted")

    def test_expired_acceptance_blocks_again(self):
        risk = self.risk('''
[[accept]]
rule = "generic-api-key"
path = "config.yaml"
type = "accepted-risk"
owner = "tejalgoyal2"
reason = "sandbox key, revoked at the provider, history rewrite not worth it"
expires = 2026-12-01
''')
        rc, f, out = self.run_gate("--mode", "enforce", "--risk-file", risk)
        self.assertEqual(f["generic-api-key"]["state"], "new")
        self.assertEqual(rc, 1)
        self.assertIn("Expired acceptances", out)

    def test_incomplete_entry_is_rejected(self):
        for body in [
            'rule = "x"\npath = "y"\ntype = "accepted-risk"\nreason = "long enough reason here ok"\nexpires = 2027-01-01',  # no owner
            'rule = "x"\npath = "y"\ntype = "accepted-risk"\nowner = "a"\nreason = "ok"\nexpires = 2027-01-01',  # short reason
            'rule = "x"\npath = "y"\ntype = "accepted-risk"\nowner = "a"\nreason = "long enough reason here ok"',  # no expiry
            'rule = "x"\npath = "y"\ntype = "accepted-risk"\nowner = "a"\nreason = "long enough reason here ok"\nexpires = 2028-01-01',  # > 90 days
        ]:
            with self.subTest(body=body):
                rc, _, out = self.run_gate("--mode", "enforce", "--risk-file", self.risk("[[accept]]\n" + body))
                self.assertEqual(rc, 1)
                self.assertIn("Invalid risk-acceptance", out)

    def test_published_sarif_has_no_author_identity(self):
        self.run_gate()
        text = (self.dir / "sarif" / "gitleaks.sarif").read_text()
        self.assertNotIn("someone@example.com", text)
        self.assertNotIn("Someone", text)
        self.assertIn("abc123", text)

    def test_fingerprint_ignores_rules_directory(self):
        """Semgrep prefixes custom rule ids with the rules path, which differs per agent."""
        _, f1, _ = self.run_gate()
        doc = json.loads((self.dir / "raw" / "semgrep.sarif").read_text())
        for r in doc["runs"][0]["results"]:
            r["ruleId"] = "home.runner.work.x." + r["ruleId"]
        (self.dir / "raw" / "semgrep.sarif").write_text(json.dumps(doc))
        _, f2, _ = self.run_gate()
        self.assertEqual(f1["sql-built-from-strings-js"]["fingerprint"], f2["sql-built-from-strings-js"]["fingerprint"])


if __name__ == "__main__":
    unittest.main()
