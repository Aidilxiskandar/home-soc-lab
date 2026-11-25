#!/usr/bin/env python3
"""Unit tests for validate_rules.py. Run: python3 -m unittest tools/test_validate_rules.py"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate_rules as vr  # noqa: E402

HEADER = """<!--
  Lab ID range: 100100-100199.
    100100-100109  01 ssh-brute-force           T1110.001
    100110-100119  02 local-account-creation    T1136.001
-->
"""


def rule(rule_id="100100", level="10", body=None):
    body = body if body is not None else (
        "<if_sid>5760</if_sid><description>ok</description>"
        "<mitre><id>T1110.001</id></mitre>")
    return f'<rule id="{rule_id}" level="{level}">{body}</rule>\n'


def ruleset(*rules):
    return HEADER + '<group name="local,">\n' + "".join(rules) + "</group>\n"


def errors(findings):
    return [f for f in findings if f.severity == vr.ERROR]


def warnings(findings):
    return [f for f in findings if f.severity == vr.WARNING]


class ValidFileTest(unittest.TestCase):
    def test_valid_file_has_no_findings(self):
        text = ruleset(rule("100100"), rule("100101", body=(
            "<if_sid>5715</if_sid><if_matched_sid>100100</if_matched_sid>"
            "<description>chained</description><mitre><id>T1078</id></mitre>")))
        findings, parsed = vr.validate_text(text)
        self.assertEqual(findings, ())
        self.assertEqual(len(parsed.rules), 2)

    def test_header_blocks_are_parsed(self):
        _, parsed = vr.validate_text(ruleset(rule()))
        self.assertEqual(parsed.lab_range, (100100, 100199))
        self.assertEqual([(b.low, b.high) for b in parsed.blocks],
                         [(100100, 100109), (100110, 100119)])

    def test_repo_rules_file_has_no_errors(self):
        findings, _ = vr.validate_path(vr.DEFAULT_RULES, vr.load_docs(vr.REPO_ROOT))
        self.assertEqual(errors(findings), [], [str(f) for f in errors(findings)])


class IdTest(unittest.TestCase):
    def test_duplicate_id_is_an_error_with_line(self):
        findings, _ = vr.validate_text(ruleset(rule("100100"), rule("100100")))
        dupes = [f for f in errors(findings) if "duplicate" in f.message]
        self.assertEqual(len(dupes), 1)
        self.assertEqual(dupes[0].line, 8)

    def test_non_numeric_id(self):
        findings, _ = vr.validate_text(ruleset(rule("10010x")))
        self.assertTrue(any("not numeric" in f.message for f in errors(findings)))

    def test_id_outside_lab_range(self):
        findings, _ = vr.validate_text(ruleset(rule("100250")))
        self.assertTrue(any("outside the lab range" in f.message for f in errors(findings)))

    def test_id_outside_declared_blocks(self):
        findings, _ = vr.validate_text(ruleset(rule("100150")))
        self.assertTrue(any("ID block" in f.message for f in errors(findings)))


class LevelTest(unittest.TestCase):
    def test_bad_levels(self):
        for bad in ("17", "-1", "high", ""):
            with self.subTest(level=bad):
                findings, _ = vr.validate_text(ruleset(rule(level=bad)))
                self.assertTrue(any("level" in f.message for f in errors(findings)))

    def test_boundary_levels_ok(self):
        for good in ("0", "16"):
            findings, _ = vr.validate_text(ruleset(rule(level=good)))
            self.assertFalse(any("level" in f.message for f in errors(findings)))


class ReferenceTest(unittest.TestCase):
    def test_dangling_if_sid(self):
        text = ruleset(rule(body="<if_sid>5402, 100199</if_sid><description>x</description>"
                                 "<mitre><id>T1</id></mitre>"))
        findings, _ = vr.validate_text(text)
        self.assertEqual([f.message for f in errors(findings)],
                         ["rule 100100: references undefined custom rule 100199"])

    def test_dangling_if_matched_sid_to_commented_rule(self):
        text = ruleset(
            rule(body="<if_matched_sid>100101</if_matched_sid><description>x</description>"
                      "<mitre><id>T1</id></mitre>"),
            '<!-- <rule id="100101" level="5"><description>off</description></rule> -->\n')
        findings, parsed = vr.validate_text(text)
        self.assertIn(100101, parsed.disabled_ids)
        self.assertTrue(any("commented out" in f.message for f in errors(findings)))


class DescriptionAndMitreTest(unittest.TestCase):
    def test_missing_description(self):
        findings, _ = vr.validate_text(ruleset(rule(body="<description> </description>")))
        self.assertTrue(any("description" in f.message for f in errors(findings)))

    def test_missing_mitre_is_warning_only_when_file_uses_mitre(self):
        no_mitre = rule("100101", body="<description>x</description>")
        findings, _ = vr.validate_text(ruleset(rule("100100"), no_mitre))
        self.assertEqual(len(warnings(findings)), 1)
        self.assertEqual(errors(findings), [])
        findings, _ = vr.validate_text(ruleset(no_mitre))
        self.assertEqual(findings, ())


class WellFormedTest(unittest.TestCase):
    def test_malformed_xml(self):
        findings, parsed = vr.validate_text(ruleset('<rule id="100100" level="3">'))
        self.assertIsNone(parsed)
        self.assertIn("not well-formed", findings[0].message)


class DocsCrossCheckTest(unittest.TestCase):
    def test_undocumented_and_missing_ids(self):
        text = ruleset(rule("100100"), rule("100101"))
        docs = {"detections/x.md": "Rule 100100 fires.\nAlso 100105 here.\nIP 1001234 no."}
        findings, _ = vr.validate_text(text, docs)
        self.assertEqual(len(errors(findings)), 1)
        self.assertIn("100105", errors(findings)[0].message)
        self.assertIn("detections/x.md:2", errors(findings)[0].message)
        self.assertTrue(any("100101" in f.message and "not mentioned" in f.message
                            for f in warnings(findings)))


if __name__ == "__main__":
    unittest.main()
