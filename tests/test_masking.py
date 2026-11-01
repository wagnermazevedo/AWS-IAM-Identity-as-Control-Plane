"""Modo gravação (lib/mask.py): o que vai para a tela sai mascarado; YAML e JSON ficam reais."""

import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fakes import ACCOUNT, GOLLUM, OUTSIDER, PIPPIN, World  # noqa: E402
from test_control_plane import Runner  # noqa: E402


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class Masking(unittest.TestCase):
    def test_console_summary_and_csv_hide_accounts_but_keep_lab_names(self):
        runner = Runner(World())
        path, _ = runner.scan()
        folder = os.path.dirname(path)
        for human in ("summary.md", "identity_scan_export.csv"):
            text = read(os.path.join(folder, human))
            self.assertNotIn(ACCOUNT, text, human)
            self.assertNotIn(OUTSIDER, text, human)
            self.assertIn(GOLLUM, text, human)
        self.assertNotIn(ACCOUNT, runner.console)
        self.assertIn(PIPPIN, runner.console)

    def test_yaml_keeps_real_values(self):
        path, scan = Runner(World()).scan()
        self.assertEqual(scan["metadata"]["callerAccountId"], ACCOUNT)
        self.assertIn(OUTSIDER, read(path))

    def test_no_mask_flag_turns_it_off(self):
        runner = Runner(World())
        runner.extra = ["--no-mask"]
        path, _ = runner.scan()
        self.assertIn(ACCOUNT, read(os.path.join(os.path.dirname(path), "summary.md")))


if __name__ == "__main__":
    unittest.main()
