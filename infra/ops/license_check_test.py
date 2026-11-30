"""Tests for license-check.py (run: python3 -I infra/ops/license_check_test.py)."""
import importlib.util, os, sys, unittest
sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("lc", os.path.join(os.path.dirname(os.path.abspath(__file__)), "license-check.py"))
lc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lc)


class Verdict(unittest.TestCase):
    def test_expressions(self):
        for expr, want in [
            ("MIT", "allow"),
            ("AGPL-3.0-only", "deny"),
            ("GPL-2.0-or-later", "deny"),
            ("GPL-2.0+", "deny"),
            ("LGPL-2.1-only", "review"),
            ("MIT OR GPL-3.0-only", "allow"),
            ("GPL-3.0-only OR AGPL-3.0-only", "deny"),
            ("MIT AND GPL-3.0-only", "deny"),
            ("MIT OR GPL-2.0-only AND AGPL-3.0-only", "allow"),          # AND binds tighter: MIT OR (GPL AND AGPL)
            ("GPL-2.0-only AND AGPL-3.0-only OR MIT", "allow"),
            ("(MIT OR GPL-3.0-only) AND AGPL-3.0-only", "deny"),         # parentheses respected
            ("MIT AND (GPL-3.0-only OR Apache-2.0)", "allow"),
            ("(Apache-2.0 OR MIT) AND BSD-3-Clause", "allow"),
            ("((MIT))", "allow"),
            ("GPL-2.0-only WITH Classpath-exception-2.0", "deny"),       # exception never relaxes
            ("Apache-2.0 WITH LLVM-exception", "allow"),
            ("MIT OR Unknown-License", "allow"),
            ("Unknown-License AND MIT", "review"),
            ("(MIT", "review"), ("MIT)", "review"), ("MIT AND", "review"), ("OR MIT", "review"), ("", "review"),
            ("mit or gpl-3.0-only", "review"),                          # ids are case-sensitive; operators are not
        ]:
            with self.subTest(expr=expr):
                self.assertEqual(lc.verdict(expr), want)

    def test_most_restrictive_across_declared_and_evidence(self):
        c = {"licenses": [{"license": {"id": "MIT"}}], "evidence": {"licenses": [{"license": {"id": "GPL-3.0-only"}}]}}
        self.assertEqual(lc.component_verdict(c)[0], "deny")
        c = {"licenses": [{"expression": "MIT OR Apache-2.0"}], "evidence": {"licenses": [{"license": {"id": "LGPL-3.0-only"}}]}}
        self.assertEqual(lc.component_verdict(c)[0], "review")
        self.assertEqual(lc.component_verdict({})[0], "review")


if __name__ == "__main__":
    unittest.main()
