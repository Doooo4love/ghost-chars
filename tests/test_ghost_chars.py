import unittest

from ghost_chars.cli import main, scan_text


class ScanText(unittest.TestCase):
    def kinds(self, text):
        return [f.kind for f in scan_text(text)]

    def test_clean_code(self):
        self.assertEqual(self.kinds("def add(a, b):\n    return a + b\n"), [])

    def test_zero_width(self):
        self.assertIn("zero-width", self.kinds("token = 'abc\u200bdef'"))

    def test_bidi_control_is_high(self):
        findings = scan_text("x = 1  # \u202e evil")
        self.assertEqual(findings[0].kind, "bidi-control")
        self.assertEqual(findings[0].severity, "high")

    def test_homoglyph_identifier(self):
        # Cyrillic a (U+0430) hiding inside an otherwise Latin name
        self.assertIn("homoglyph", self.kinds("p\u0430ssword = 'hunter2'"))

    def test_pure_cyrillic_word_is_fine(self):
        self.assertNotIn("homoglyph", self.kinds("# \u043f\u0440\u0438\u0432\u0435\u0442"))

    def test_bom_at_start_is_fine_but_not_midfile(self):
        self.assertEqual(self.kinds("\ufeffx = 1"), [])
        self.assertIn("zero-width", self.kinds("x = 1\ny = '\ufeff'"))

    def test_nbsp_and_fullwidth(self):
        self.assertIn("odd-space", self.kinds("x\u00a0= 1"))
        self.assertIn("fullwidth", self.kinds("x = 1\uff1b"))

    def test_ghost_ok_suppresses_line(self):
        self.assertEqual(self.kinds("x = 'a\u200bb'  # ghost-ok"), [])

    def test_exit_codes(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.py")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("x = 'a\u200bb'\n")
            self.assertEqual(main([p]), 1)
            self.assertEqual(main([p, "--fail-on", "never"]), 0)
            self.assertEqual(main([p, "--fail-on", "high"]), 0)


if __name__ == "__main__":
    unittest.main()
