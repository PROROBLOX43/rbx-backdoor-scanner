import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import rbxscan  # noqa: E402

HERE = os.path.dirname(__file__)
EXAMPLE = os.path.join(HERE, "..", "examples", "infected_model.rbxmx")


def rules_for(source: str, name: str = "Script"):
    s = rbxscan.ScriptSource("x", name, "Script", name, source)
    return {f.rule for f in rbxscan.scan_script(s)}


class RuleTests(unittest.TestCase):
    def test_numeric_require(self):
        self.assertIn("remote-require", rules_for("require(4815162342)"))
        self.assertIn("remote-require", rules_for("local m = require( 123456 + 1 )"))

    def test_normal_require_is_clean(self):
        self.assertEqual(rules_for("local M = require(script.Parent.Module)"), set())
        self.assertEqual(rules_for('local M = require(game:GetService("ReplicatedStorage").Shared)'), set())
        self.assertEqual(rules_for('local M = require("./Module")'), set())

    def test_hidden_require(self):
        self.assertIn("obfuscated-require", rules_for("require(tonumber('48'..'15'))"))
        self.assertIn("obfuscated-require", rules_for("require(a..b)"))
        self.assertIn("obfuscated-require", rules_for("require('4815162342')"))

    def test_loadstring_and_fenv(self):
        r = rules_for("loadstring(x)()\ngetfenv(0).require = nil")
        self.assertIn("loadstring", r)
        self.assertIn("getfenv", r)

    def test_webhook(self):
        self.assertIn("discord-webhook", rules_for('local u = "https://discord.com/api/webhooks/1/abc"'))

    def test_escape_obfuscation(self):
        self.assertIn("char-escape-obfuscation", rules_for('local s = "' + "\\104" * 20 + '"'))
        self.assertIn("string-char-obfuscation", rules_for("string.char(1,2,3,4,5,6,7,8,9,10)"))

    def test_comments_ignored(self):
        self.assertEqual(rules_for("-- require(4815162342)"), set())

    def test_suspicious_name(self):
        self.assertIn("suspicious-name", rules_for("print(1)", name="Vaccine"))
        self.assertNotIn("suspicious-name", rules_for("print(1)", name="VaccineShop"))

    def test_long_line(self):
        self.assertIn("very-long-line", rules_for("local x = '" + "a" * 2000 + "'"))


class FileTests(unittest.TestCase):
    def test_example_model(self):
        findings, scripts = rbxscan.scan([EXAMPLE])
        self.assertEqual(scripts, 3)
        paths = {f.script for f in findings}
        self.assertIn("Tree.Leaves.Vaccine", paths)
        self.assertIn("Tree.Trunk.Weld", paths)
        self.assertNotIn("Tree.Sway", paths)
        self.assertEqual(findings[0].severity, "high")
        vaccine = {f.rule for f in findings if f.script == "Tree.Leaves.Vaccine"}
        self.assertIn("fenv-lookup", vaccine)

    def test_folder_and_luau(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "src"))
            with open(os.path.join(d, "src", "init.server.luau"), "w") as fh:
                fh.write("print('ok')\nrequire(99999999)\n")
            findings, scripts = rbxscan.scan([d])
            self.assertEqual(scripts, 1)
            self.assertEqual(findings[0].rule, "remote-require")
            self.assertEqual(findings[0].line, 2)
            self.assertEqual(findings[0].script_class, "Script")

    def test_cli_exit_codes_and_json(self):
        out = StringIO()
        with redirect_stdout(out):
            code = rbxscan.main([EXAMPLE, "--json"])
        self.assertEqual(code, 1)
        data = json.loads(out.getvalue())
        self.assertEqual(data["scripts_scanned"], 3)
        with redirect_stdout(StringIO()):
            self.assertEqual(rbxscan.main([EXAMPLE, "--fail-on", "never"]), 0)
            self.assertEqual(rbxscan.main(["does/not/exist.rbxlx"]), 2)


if __name__ == "__main__":
    unittest.main()
