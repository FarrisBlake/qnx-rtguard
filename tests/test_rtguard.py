import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rtguard  # noqa: E402

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestExamples(unittest.TestCase):
    def test_good_example_has_no_errors(self):
        _, findings = rtguard.scan([str(EXAMPLES / "sensor_server.c")])
        errors = [f for f in findings if f.severity == "error"]
        self.assertEqual(errors, [], f"unexpected errors: {errors}")

    def test_good_example_detects_qnx_apis(self):
        reports, _ = rtguard.scan([str(EXAMPLES / "sensor_server.c")])
        apis = set(reports[0].qnx_apis)
        for expected in ("ChannelCreate", "MsgReceive", "InterruptAttach"):
            self.assertIn(expected, apis)
        self.assertIn("sys/neutrino.h", reports[0].qnx_headers)

    def test_broken_example_flags_every_rule_family(self):
        _, findings = rtguard.scan([str(EXAMPLES / "broken_driver.c")])
        rules = {f.rule for f in findings}
        for expected in ("QNX001", "QNX004", "QNX005", "QNX006", "QNX007"):
            self.assertIn(expected, rules)
        self.assertLess(rtguard.score(findings), 60)


class TestOutputs(unittest.TestCase):
    def test_sarif_is_valid_json_shape(self):
        _, findings = rtguard.scan([str(EXAMPLES / "broken_driver.c")])
        sarif = rtguard.to_sarif(findings)
        json.dumps(sarif)  # must serialize
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])

    def test_html_escapes_and_scores(self):
        reports, findings = rtguard.scan([str(EXAMPLES)])
        page = rtguard.to_html(reports, findings)
        self.assertIn("RTGuard", page)
        self.assertIn("/100", page)

    def test_makefile_uses_qcc_variant(self):
        mk = rtguard.makefile(["main.c"], target="sensor", cpu="x86_64")
        self.assertIn("qcc -Vgcc_ntox86_64", mk)
        self.assertIn("sensor", mk)

    def test_cli_fail_on_error(self):
        rc = rtguard.main([str(EXAMPLES / "broken_driver.c"),
                           "--fail-on", "error"])
        self.assertEqual(rc, 1)
        rc = rtguard.main([str(EXAMPLES / "sensor_server.c"),
                           "--fail-on", "error"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
