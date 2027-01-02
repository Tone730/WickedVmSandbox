"""Tests for yara_lite.py — pure-Python YARA-subset evaluator."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import yara_lite


def _write(content: bytes) -> str:
    fd, path = tempfile.mkstemp(suffix=".bin")
    os.write(fd, content)
    os.close(fd)
    return path


class YaraParserTests(unittest.TestCase):
    def test_parse_simple_rule(self):
        text = '''
        rule SimpleRule {
            strings:
                $a = "hello"
            condition:
                $a
        }
        '''
        rules = yara_lite.load_rules(text)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].name, "SimpleRule")
        self.assertEqual(len(rules[0].strings), 1)
        self.assertEqual(rules[0].strings[0].value, "hello")

    def test_parse_rule_with_meta_and_tags(self):
        text = '''
        rule TaggedRule : malware trojan {
            meta:
                author = "dj"
                severity = "high"
            strings:
                $s = "bad"
            condition:
                any of them
        }
        '''
        rules = yara_lite.load_rules(text)
        self.assertEqual(rules[0].tags, ["malware", "trojan"])
        self.assertEqual(rules[0].meta["author"], "dj")
        self.assertEqual(rules[0].meta["severity"], "high")

    def test_parse_multiple_rules(self):
        text = '''
        rule R1 { strings: $a = "x" condition: $a }
        rule R2 { strings: $b = "y" condition: $b }
        '''
        rules = yara_lite.load_rules(text)
        self.assertEqual(len(rules), 2)
        self.assertEqual({r.name for r in rules}, {"R1", "R2"})

    def test_parse_hex_pattern(self):
        text = '''
        rule HexRule {
            strings:
                $h = { 48 65 ?? 6C 6F }
            condition:
                $h
        }
        '''
        rules = yara_lite.load_rules(text)
        self.assertEqual(rules[0].strings[0].kind, "hex")
        self.assertEqual(rules[0].strings[0].value, [0x48, 0x65, None, 0x6C, 0x6F])

    def test_parse_regex_pattern(self):
        text = '''
        rule RegexRule {
            strings:
                $r = /foo.*bar/i
            condition:
                $r
        }
        '''
        rules = yara_lite.load_rules(text)
        self.assertEqual(rules[0].strings[0].kind, "regex")

    def test_parse_nocase_modifier(self):
        text = '''
        rule NoCaseRule {
            strings:
                $a = "Hello" nocase
            condition:
                $a
        }
        '''
        rules = yara_lite.load_rules(text)
        self.assertTrue(rules[0].strings[0].nocase)

    def test_parse_rejects_no_condition(self):
        text = "rule NoCond { strings: $a = \"x\" }"
        with self.assertRaises(ValueError):
            yara_lite.load_rules(text)

    def test_parse_strips_comments(self):
        text = '''
        // top comment
        rule C {
            /* block comment
               with multiple lines */
            strings:
                $a = "not // a comment"
            condition:
                $a // trailing
        }
        '''
        rules = yara_lite.load_rules(text)
        self.assertEqual(rules[0].strings[0].value, "not // a comment")


class YaraMatchingTests(unittest.TestCase):
    def setUp(self):
        self._paths = []

    def tearDown(self):
        for p in self._paths:
            try:
                os.unlink(p)
            except OSError:
                pass

    def _make(self, content: bytes) -> str:
        p = _write(content)
        self._paths.append(p)
        return p

    def test_matches_text_string(self):
        rules = yara_lite.load_rules(
            'rule T { strings: $a = "needle" condition: $a }')
        path = self._make(b"haystack needle haystack")
        results = yara_lite.scan_file(path, rules)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["rule"], "T")
        self.assertEqual(results[0]["string_matches"]["a"], [9])

    def test_nocase_match(self):
        rules = yara_lite.load_rules(
            'rule T { strings: $a = "HELLO" nocase condition: $a }')
        path = self._make(b"hello world")
        results = yara_lite.scan_file(path, rules)
        self.assertEqual(len(results), 1)

    def test_no_match_returns_empty(self):
        rules = yara_lite.load_rules(
            'rule T { strings: $a = "absent" condition: $a }')
        path = self._make(b"nothing here")
        results = yara_lite.scan_file(path, rules)
        self.assertEqual(results, [])

    def test_hex_pattern_with_wildcard(self):
        rules = yara_lite.load_rules(
            'rule H { strings: $h = { 48 ?? 4C 4C 4F } condition: $h }')
        path = self._make(b"\x48\x45\x4c\x4c\x4f\x00\x48\x99\x4c\x4c\x4f")
        results = yara_lite.scan_file(path, rules)
        self.assertEqual(len(results), 1)
        # Matches at offset 0 and 6
        self.assertEqual(results[0]["string_matches"]["h"], [0, 6])

    def test_regex_pattern(self):
        rules = yara_lite.load_rules(
            'rule R { strings: $r = /\\bev[il]+l\\.com\\b/i condition: $r }')
        path = self._make(b"connecting to EVIL.com soon")
        results = yara_lite.scan_file(path, rules)
        self.assertEqual(len(results), 1)

    def test_condition_and_operator(self):
        rules = yara_lite.load_rules('''
            rule A {
                strings: $a = "foo" $b = "bar"
                condition: $a and $b
            }
        ''')
        both = self._make(b"foo and bar")
        only_one = self._make(b"just foo")
        self.assertEqual(len(yara_lite.scan_file(both, rules)), 1)
        self.assertEqual(len(yara_lite.scan_file(only_one, rules)), 0)

    def test_condition_or_operator(self):
        rules = yara_lite.load_rules('''
            rule O {
                strings: $a = "foo" $b = "bar"
                condition: $a or $b
            }
        ''')
        only_one = self._make(b"just foo")
        self.assertEqual(len(yara_lite.scan_file(only_one, rules)), 1)

    def test_condition_any_of_them(self):
        rules = yara_lite.load_rules('''
            rule AnyOf {
                strings: $a = "x" $b = "y" $c = "z"
                condition: any of them
            }
        ''')
        path = self._make(b"only z here")
        self.assertEqual(len(yara_lite.scan_file(path, rules)), 1)

    def test_condition_all_of_them(self):
        rules = yara_lite.load_rules('''
            rule AllOf {
                strings: $a = "FIRST" $b = "SECOND"
                condition: all of them
            }
        ''')
        partial = self._make(b"just FIRST here")
        full = self._make(b"FIRST and SECOND")
        self.assertEqual(len(yara_lite.scan_file(partial, rules)), 0)
        self.assertEqual(len(yara_lite.scan_file(full, rules)), 1)

    def test_condition_n_of_set(self):
        rules = yara_lite.load_rules('''
            rule NOf {
                strings: $s1 = "a" $s2 = "b" $s3 = "c"
                condition: 2 of ($s*)
            }
        ''')
        two = self._make(b"a and b only")
        one = self._make(b"just a")
        self.assertEqual(len(yara_lite.scan_file(two, rules)), 1)
        self.assertEqual(len(yara_lite.scan_file(one, rules)), 0)

    def test_condition_not_operator(self):
        rules = yara_lite.load_rules('''
            rule NotRule {
                strings: $a = "present" $b = "absent"
                condition: $a and not $b
            }
        ''')
        path = self._make(b"present in file")
        self.assertEqual(len(yara_lite.scan_file(path, rules)), 1)

    def test_missing_file_returns_empty(self):
        rules = yara_lite.load_rules('rule X { strings: $a = "x" condition: $a }')
        self.assertEqual(yara_lite.scan_file("/nonexistent/file", rules), [])

    def test_render_no_matches(self):
        text = yara_lite.render_scan_results("/tmp/x", [])
        self.assertIn("no rules matched", text)

    def test_render_with_matches(self):
        rules = yara_lite.load_rules('rule X { strings: $a = "foo" condition: $a }')
        path = self._make(b"foo")
        results = yara_lite.scan_file(path, rules)
        text = yara_lite.render_scan_results(path, results)
        self.assertIn("MATCH: X", text)

    def test_hex_with_full_wildcards_skipped(self):
        # A pattern of all wildcards is ignored (would match anywhere)
        rules = yara_lite.load_rules('rule W { strings: $h = { ?? ?? ?? } condition: $h }')
        path = self._make(b"\x00\x01\x02\x03")
        results = yara_lite.scan_file(path, rules)
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
