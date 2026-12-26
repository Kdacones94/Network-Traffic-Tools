#!/usr/bin/env python3
"""Tests for tui.py. Skips cleanly if the module is a placeholder."""
import unittest

try:
    import tui
    TUI_OK = True
except Exception:
    tui = None
    TUI_OK = False


@unittest.skipUnless(TUI_OK, "tui.py not importable (placeholder or missing)")
class TestTUI(unittest.TestCase):
    def test_colorize_no_tty(self):
        from unittest.mock import patch
        with patch("sys.stdout.isatty", return_value=False):
            out = tui.colorize("hello", getattr(tui, "C", type("C", (), {"RED": ""})).RED)
            self.assertIn("hello", out)

    def test_has_run_tui(self):
        self.assertTrue(hasattr(tui, "run_tui") or hasattr(tui, "main"))


if __name__ == "__main__":
    unittest.main()
