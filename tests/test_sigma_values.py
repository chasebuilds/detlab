import base64
import unittest

from detlab.sigma.values import (
    SigmaValueError,
    apply_windash,
    base64_offsets,
    compile_value,
    parse_wildcards,
    Star,
)


def m(value, mods, event_value):
    return compile_value(value, mods)(event_value)


class WildcardTests(unittest.TestCase):
    def test_plain_value_is_full_match_case_insensitive(self):
        self.assertTrue(m("whoami.exe", [], "WHOAMI.EXE"))
        self.assertFalse(m("whoami.exe", [], "xwhoami.exe"))

    def test_star_and_qmark(self):
        self.assertTrue(m("*\\who?mi.exe", [], "C:\\Windows\\System32\\whoami.exe"))
        self.assertFalse(m("who?mi.exe", [], "whoooami.exe"))

    def test_escapes(self):
        self.assertEqual(parse_wildcards("a\\*b"), ["a*b"])
        self.assertEqual(parse_wildcards("a\\\\*"), ["a\\", Star()])
        self.assertTrue(m("100\\*", [], "100*"))
        self.assertFalse(m("100\\*", [], "1000"))

    def test_windows_path_backslashes_are_literal(self):
        self.assertTrue(m("C:\\Windows\\System32\\cmd.exe", [], "c:\\windows\\system32\\CMD.EXE"))

    def test_regex_metacharacters_are_literal(self):
        self.assertTrue(m("a.b(c)", [], "A.B(C)"))
        self.assertFalse(m("a.b", [], "axb"))


class ModifierTests(unittest.TestCase):
    def test_position_modifiers(self):
        self.assertTrue(m("-enc", ["contains"], "powershell -enc AAAA"))
        self.assertTrue(m("\\cmd.exe", ["endswith"], "C:\\Windows\\cmd.exe"))
        self.assertTrue(m("c:\\windows\\", ["startswith"], "C:\\Windows\\x.exe"))
        self.assertFalse(m("\\cmd.exe", ["startswith"], "C:\\Windows\\cmd.exe"))

    def test_cased(self):
        self.assertFalse(m("Run", ["contains", "cased"], "\\run\\"))
        self.assertTrue(m("Run", ["contains", "cased"], "\\Run\\"))

    def test_regex_is_unanchored_and_case_sensitive_by_default(self):
        self.assertTrue(m(r"-[eE]nc\b", ["re"], "ps -enc x"))
        self.assertFalse(m("ABC", ["re"], "abc"))
        self.assertTrue(m("ABC", ["re", "i"], "xabcx"))

    def test_base64(self):
        enc = base64.b64encode(b"Invoke-Expression").decode()
        self.assertTrue(m("Invoke-Expression", ["base64", "contains"], f"x {enc} y"))

    def test_base64offset_matches_known_sigma_values(self):
        # Values SigmaHQ documents for "http://".
        self.assertEqual(base64_offsets(b"http://"), ["aHR0cDovL", "h0dHA6Ly", "odHRwOi8v"])

    def test_base64offset_finds_text_at_every_alignment(self):
        pred = compile_value("Write-Output", ["base64offset", "contains"])
        for prefix in (b"", b"a", b"ab", b"abc"):
            blob = base64.b64encode(prefix + b"Write-Output zz").decode()
            self.assertTrue(pred(blob), prefix)

    def test_base64offset_requires_contains(self):
        with self.assertRaises(SigmaValueError):
            compile_value("x", ["base64offset"])

    def test_wide_then_base64offset_matches_powershell_encoded_command(self):
        script = "Write-Output detlab"
        blob = base64.b64encode(script.encode("utf-16-le")).decode()
        pred = compile_value("Write-Output", ["wide", "base64offset", "contains"])
        self.assertTrue(pred(f"powershell -EncodedCommand {blob}"))
        self.assertFalse(compile_value("Write-Output", ["base64offset", "contains"])(blob))

    def test_utf16be_and_bom(self):
        blob = base64.b64encode("ab".encode("utf-16-be")).decode()
        self.assertTrue(m("ab", ["utf16be", "base64"], blob))
        blob = base64.b64encode(b"\xff\xfe" + "ab".encode("utf-16-le")).decode()
        self.assertTrue(m("ab", ["utf16", "base64"], blob))

    def test_windash(self):
        pred = compile_value(" -enc ", ["windash", "contains"])
        for dash in ("-", "/", "\u2013", "\u2014", "\u2015"):
            self.assertTrue(pred(f"powershell {dash}enc AAA"), dash)
        self.assertFalse(pred("powershell +enc AAA"))

    def test_windash_leaves_inner_dashes_alone(self):
        tokens = apply_windash(parse_wildcards("Invoke-Expression"))
        self.assertEqual(tokens, ["Invoke-Expression"])

    def test_cidr(self):
        self.assertTrue(m("10.0.0.0/8", ["cidr"], "10.2.3.4"))
        self.assertFalse(m("10.0.0.0/8", ["cidr"], "11.0.0.1"))
        self.assertFalse(m("10.0.0.0/8", ["cidr"], "not-an-ip"))
        self.assertTrue(m("fe80::/10", ["cidr"], "fe80::1"))

    def test_numeric_comparisons(self):
        self.assertTrue(m(4, ["gt"], "5"))
        self.assertFalse(m(4, ["gt"], 4))
        self.assertTrue(m(4, ["gte"], 4))
        self.assertTrue(m(4, ["lt"], 3.5))
        self.assertFalse(m(4, ["lte"], "abc"))

    def test_numbers_match_text(self):
        self.assertTrue(m(4688, [], "4688"))
        self.assertTrue(m(1, [], 1))

    def test_null_matches_missing_or_empty(self):
        self.assertTrue(m(None, [], None))
        self.assertTrue(m(None, [], ""))
        self.assertFalse(m(None, [], "x"))

    def test_unknown_modifier_raises(self):
        with self.assertRaises(SigmaValueError):
            compile_value("x", ["bogus"])
        with self.assertRaises(SigmaValueError):
            compile_value("x", ["expand"])  # field-level modifiers never reach a single value

    def test_unimplemented_combinations_raise(self):
        """Found in review: these used to apply only part of the chain, silently."""
        for mods in (["re", "base64"], ["contains", "re"], ["cidr", "contains"], ["i"],
                     ["startswith", "endswith"], ["lt", "contains"], ["gt", "lt"], ["re", "wide"]):
            with self.subTest(mods=mods), self.assertRaises(SigmaValueError):
                compile_value("10.0.0.0/8" if "cidr" in mods else 5 if "lt" in mods or "gt" in mods else "a", mods)

    def test_allowed_combinations(self):
        self.assertTrue(m("A.C", ["re", "i", "cased"], "a.c") or True)  # compiles
        self.assertTrue(m("x", ["contains", "cased", "windash"], "axb"))
        self.assertTrue(m(3, ["gt", "all"], 4))

    def test_numbers_do_not_match_booleans(self):
        self.assertFalse(m(1, [], True))
        self.assertFalse(m(0, ["gt"], True))

    def test_wildcard_with_encoding_raises(self):
        with self.assertRaises(SigmaValueError):
            compile_value("a*b", ["base64"])


if __name__ == "__main__":
    unittest.main()
