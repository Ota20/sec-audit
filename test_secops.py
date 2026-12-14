import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import monitoring
from privacy_flow import leaks, learn
import sources


def sample():
    return [dict(type="login_failed", split="test" if n % 2 else "train",
                 count=n, alert=n >= 12) for n in range(2, 22)]


def fields():
    return [dict(key="INTERNAL_VALUE", id=n, sensitive=True, split="train" if n < 2 else "test") for n in range(4)]


class Tests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.root = self.base / "app"
        self.root.mkdir()
        self.out = self.base / "private"

    def run_cli(self, code, *args):
        env = dict(os.environ)
        for key in ("OPENAI_API_KEY", "OPENROUTER_API_KEY"):
            env.pop(key, None)
        p = subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("secops.py")),
                            "--cwd", str(self.root), "--out", str(self.out), *map(str, args)],
                           capture_output=True, text=True, env=env, timeout=20)
        self.assertEqual(p.returncode, code, p.stdout + p.stderr)

    def save(self, name, data):
        path = self.base / name
        path.write_text(json.dumps(data))
        return path

    def report(self):
        return json.loads((self.out / "report.json").read_text())

    def test_learning_and_rollback(self):
        (self.root / "demo.py").write_text("x = obj.get('INTERNAL_VALUE')\ny = x\nprint(y)")
        self.run_cli(0)
        self.run_cli(1, "--learn", self.save("labels", fields()), "--auto", self.save("samples", sample()))
        self.assertEqual(self.report()["thresholds"]["login_failed"], 12)
        self.assertEqual(self.report()["findings"][0]["rule"], "LOG-SENSITIVE")
        self.run_cli(1)
        self.run_cli(0, "--rollback")
        self.assertEqual(self.report()["thresholds"], monitoring.DEFAULTS)
        self.run_cli(2, "--rollback")

    def test_reject_regression(self):
        data = sample()
        data[13]["alert"] = False
        data.append(dict(type="login_failed", count=23, alert=True, split="test"))
        state = dict(thresholds=monitoring.DEFAULTS.copy())
        self.assertEqual(monitoring.calibrate(data, state), "sem ganho validado")
        self.assertEqual(state["thresholds"], monitoring.DEFAULTS)

    def test_duplicates(self):
        rows = sample()
        with self.assertRaises(ValueError):
            monitoring.calibrate(rows + rows, {})
        with self.assertRaises(ValueError):
            learn(fields() + fields(), [])

    def test_field_disagreement(self):
        rows = fields()
        rows.append(dict(rows[0], id=5, sensitive=False))
        self.assertEqual(learn(rows, []), [])

    def test_flow_reset(self):
        self.assertEqual(leaks("v = env.get('PASSWORD')\nv = None\nprint(v)"), set())
        self.assertEqual(leaks("v = env.get('PASSWORD')\nprint(v)"), {2})

    def test_inventory(self):
        row = dict(name="<script>asset</script>", approved_ports=[443], public_ports=[443, 1234],
                   mfa=False, backup=True, restore_tested=False, logging=True, least_privilege=True,
                   response_plan=True, web=dict(tls_valid=True, days_left=10, headers=[], session_cookies=[[]]))
        self.run_cli(1, "--inventory", self.save("assets", [row]))
        self.assertEqual(len(self.report()["findings"]), 8)
        self.assertNotIn("<script>", (self.out / "report.html").read_text())

    def test_missing(self):
        self.run_cli(2, "--events", self.base / "missing", "--auto", self.save("examples", sample()))
        self.assertEqual(self.report()["failures"], ["events"])
        self.assertFalse((self.out / "state.json").exists())

    def test_aggregate(self):
        line = dict(time="2026-01-01T12:00:10Z", type="login_failed", count=10)
        events = self.base / "events"
        events.write_text((json.dumps(line) + "\n") * 2)
        self.run_cli(1, "--events", events)
        ident = self.report()["findings"][0]["id"]
        self.run_cli(1, "--events", events, "--tickets", self.save("tasks", {ident: {"owner": "ops"}}))
        self.assertEqual(self.report()["findings"][0]["owner"], "ops")

    def test_catalog(self):
        item = dict(VulnerabilityID="CVE-2000-0001", PkgName="demo", InstalledVersion="1", Severity="LOW")
        data = dict(SchemaVersion=2, Results=[dict(Target="demo", Class="lang-pkgs", Vulnerabilities=[item])])
        self.run_cli(1, "--trivy-json", self.save("trivy", data), "--kev",
                     self.save("catalog", dict(count=1, vulnerabilities=[dict(cveID=item["VulnerabilityID"])])))
        self.assertEqual(self.report()["findings"][0]["severity"], "CRITICAL")

    def test_no_credentials(self):
        self.run_cli(2, "--events", self.save("input", dict(time="2026-01-01T01:00:10Z", type="ddos_alert")), "--ai")
        self.assertEqual(self.report()["failures"], ["ai"])

    def test_no_report_in_project(self):
        self.run_cli(2, "--out", self.root / "report")
        self.assertFalse((self.root / "report").exists())

    def test_restore(self):
        import hashlib
        path = self.save("restored", {})
        self.run_cli(0, "--restore", path, "--expected", hashlib.sha256(path.read_bytes()).hexdigest())
        self.run_cli(1, "--restore", path, "--expected", "0" * 64)
        self.assertEqual(self.report()["findings"][0]["rule"], "RESTORE-HASH")

    def test_edge_export(self):
        data = dict(EdgeStartTimestamp="2026-01-01T12:00:10Z", EdgeResponseStatus=503)
        file = self.base / "edge"
        file.write_text((json.dumps(data) + "\n") * 100)
        self.run_cli(1, "--events", file)
        self.assertEqual(self.report()["findings"][0]["rule"], "EVENT-server_error")

    def test_event_validation(self):
        self.run_cli(2, "--events", self.save("events", dict(time="2026-01-01", type="requests", count=-2)))

    def test_ci(self):
        folder = self.root / ".github/workflows"
        folder.mkdir(parents=True)
        (folder / "demo.yml").write_text("permissions: write-all\n- uses: org/action@main")
        alerts = []
        sources.pipeline(self.root, lambda *args: alerts.append(args))
        self.assertEqual(len(alerts), 2)


if __name__ == "__main__":
    unittest.main()
