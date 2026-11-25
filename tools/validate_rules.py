#!/usr/bin/env python3
"""Validate the lab's custom Wazuh rules (configs/wazuh-rules/local_rules.xml).

Stdlib only. Run from anywhere:  python3 tools/validate_rules.py
Exit code 0 = no errors (warnings allowed), 1 = errors found.

Checks:
  * the file is well-formed XML (wrapped in a synthetic root, as Wazuh does,
    because it holds several top-level <group> elements)
  * every <rule> id is numeric and unique, inside the lab range from the
    header comment, and inside the ID block declared for its simulation
  * level is an integer 0-16
  * every <if_sid>/<if_matched_sid> points to a rule in this file or to a
    Wazuh built-in (id < 100000)
  * every rule has a non-empty <description>
  * warning: a rule at level >= 10 without <mitre> (only when the file uses
    <mitre> at all)
  * docs cross-check: custom ids named in detections/, simulations/ and
    incident-reports/ must exist (error), or be a rule that is present but
    commented out (warning); rules never named in those docs are warnings

Each check is a function that takes parsed data and returns a tuple of
Finding objects, so tests can call them directly.
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = REPO_ROOT / "configs" / "wazuh-rules" / "local_rules.xml"
DOC_DIRS = ("detections", "simulations", "incident-reports")

BUILTIN_MAX_ID = 99999  # Wazuh ships rules below 100000
DEFAULT_LAB_RANGE = (100100, 100199)
MIN_LEVEL, MAX_LEVEL = 0, 16
MITRE_REQUIRED_LEVEL = 10

ERROR, WARNING = "error", "warning"

COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
RULE_OPEN_RE = re.compile(r"<rule\b[^>]*?\bid\s*=\s*[\"']([^\"']*)[\"']")
LAB_RANGE_RE = re.compile(r"Lab ID range:\s*(\d+)\s*-\s*(\d+)")
BLOCK_RE = re.compile(r"^\s*(\d{6})-(\d{6})\s+(\d{2})\s+(\S+)", re.MULTILINE)
DOC_ID_RE = re.compile(r"(?<!\d)(1001\d\d)(?!\d)")
SID_SPLIT_RE = re.compile(r"[,\s]+")


@dataclass(frozen=True)
class Finding:
    severity: str
    message: str
    line: int | None = None

    def __str__(self) -> str:
        where = f"line {self.line}: " if self.line else ""
        return f"[{self.severity.upper()}] {where}{self.message}"


@dataclass(frozen=True)
class Rule:
    raw_id: str
    level: str | None
    line: int | None
    description: str
    if_sids: tuple[str, ...]
    has_mitre: bool

    @property
    def id(self) -> int | None:
        return int(self.raw_id) if self.raw_id.isdigit() else None


@dataclass(frozen=True)
class IdBlock:
    low: int
    high: int
    label: str


@dataclass(frozen=True)
class ParsedRules:
    rules: tuple[Rule, ...]
    disabled_ids: frozenset[int]  # rules present only inside XML comments
    lab_range: tuple[int, int]
    blocks: tuple[IdBlock, ...]
    uses_mitre: bool


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

def _blank_comments(text: str) -> str:
    """Replace comments with spaces, keeping newlines so line numbers hold."""
    return COMMENT_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _rule_lines(text: str) -> list[int]:
    """Line number of each active <rule ...> tag, in document order."""
    clean = _blank_comments(text)
    return [clean.count("\n", 0, m.start()) + 1 for m in RULE_OPEN_RE.finditer(clean)]


def _disabled_ids(text: str) -> frozenset[int]:
    ids = set()
    for comment in COMMENT_RE.findall(text):
        ids.update(int(v) for v in RULE_OPEN_RE.findall(comment) if v.isdigit())
    return frozenset(ids)


def _header_meta(text: str) -> tuple[tuple[int, int], tuple[IdBlock, ...]]:
    first = COMMENT_RE.search(text)
    header = first.group(0) if first else ""
    match = LAB_RANGE_RE.search(header)
    lab_range = (int(match.group(1)), int(match.group(2))) if match else DEFAULT_LAB_RANGE
    blocks = tuple(
        IdBlock(int(lo), int(hi), f"{num} {name}")
        for lo, hi, num, name in BLOCK_RE.findall(header)
    )
    return lab_range, blocks


def check_wellformed(text: str) -> tuple[Finding, ...]:
    try:
        ET.fromstring(f"<root>{text}</root>")
    except ET.ParseError as exc:
        line = exc.position[0] if exc.position else None
        return (Finding(ERROR, f"XML is not well-formed: {exc}", line),)
    return ()


def parse_rules(text: str) -> ParsedRules:
    """Parse rule text. Call check_wellformed first; raises ET.ParseError."""
    root = ET.fromstring(f"<root>{text}</root>")
    elements = list(root.iter("rule"))
    lines = _rule_lines(text)
    if len(lines) != len(elements):  # unusual markup: drop line info, keep checks
        lines = [None] * len(elements)
    rules = tuple(_to_rule(el, line) for el, line in zip(elements, lines))
    lab_range, blocks = _header_meta(text)
    return ParsedRules(
        rules=rules,
        disabled_ids=_disabled_ids(text),
        lab_range=lab_range,
        blocks=blocks,
        uses_mitre=any(r.has_mitre for r in rules),
    )


def _to_rule(el: ET.Element, line: int | None) -> Rule:
    sids: list[str] = []
    for tag in ("if_sid", "if_matched_sid"):
        for ref in el.findall(tag):
            sids.extend(s for s in SID_SPLIT_RE.split((ref.text or "").strip()) if s)
    desc = el.find("description")
    return Rule(
        raw_id=el.get("id", "").strip(),
        level=el.get("level"),
        line=line,
        description=(desc.text or "").strip() if desc is not None else "",
        if_sids=tuple(sids),
        has_mitre=el.find("mitre") is not None,
    )


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def check_ids(parsed: ParsedRules) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    seen: dict[int, int | None] = {}
    low, high = parsed.lab_range
    for rule in parsed.rules:
        if rule.id is None:
            findings.append(Finding(ERROR, f"rule id {rule.raw_id!r} is not numeric", rule.line))
            continue
        if rule.id in seen:
            findings.append(Finding(
                ERROR, f"duplicate rule id {rule.id} (first defined at line {seen[rule.id]})", rule.line))
        else:
            seen[rule.id] = rule.line
        if not low <= rule.id <= high:
            findings.append(Finding(
                ERROR, f"rule {rule.id} is outside the lab range {low}-{high}", rule.line))
        elif parsed.blocks and not any(b.low <= rule.id <= b.high for b in parsed.blocks):
            findings.append(Finding(
                ERROR, f"rule {rule.id} is not in any ID block declared in the header comment",
                rule.line))
    return tuple(findings)


def check_levels(parsed: ParsedRules) -> tuple[Finding, ...]:
    findings = []
    for rule in parsed.rules:
        level = (rule.level or "").strip()
        if not level.isdigit() or not MIN_LEVEL <= int(level) <= MAX_LEVEL:
            findings.append(Finding(
                ERROR, f"rule {rule.raw_id}: level {rule.level!r} is not an integer "
                       f"{MIN_LEVEL}-{MAX_LEVEL}", rule.line))
    return tuple(findings)


def check_references(parsed: ParsedRules) -> tuple[Finding, ...]:
    defined = {r.id for r in parsed.rules if r.id is not None}
    findings = []
    for rule in parsed.rules:
        for ref in rule.if_sids:
            if not ref.isdigit():
                findings.append(Finding(
                    ERROR, f"rule {rule.raw_id}: if_sid reference {ref!r} is not numeric", rule.line))
            elif int(ref) > BUILTIN_MAX_ID and int(ref) not in defined:
                note = " (it is commented out)" if int(ref) in parsed.disabled_ids else ""
                findings.append(Finding(
                    ERROR, f"rule {rule.raw_id}: references undefined custom rule {ref}{note}",
                    rule.line))
    return tuple(findings)


def check_descriptions(parsed: ParsedRules) -> tuple[Finding, ...]:
    return tuple(
        Finding(ERROR, f"rule {r.raw_id}: missing or empty <description>", r.line)
        for r in parsed.rules if not r.description
    )


def check_mitre(parsed: ParsedRules) -> tuple[Finding, ...]:
    if not parsed.uses_mitre:
        return ()
    return tuple(
        Finding(WARNING, f"rule {r.raw_id}: level {r.level} but no <mitre> mapping", r.line)
        for r in parsed.rules
        if (r.level or "").isdigit() and int(r.level) >= MITRE_REQUIRED_LEVEL and not r.has_mitre
    )


def doc_rule_ids(docs: dict[str, str]) -> dict[int, tuple[str, ...]]:
    """Map each custom rule id to the 'file:line' places that mention it."""
    places: dict[int, list[str]] = {}
    for name, text in sorted(docs.items()):
        for lineno, line in enumerate(text.splitlines(), start=1):
            for match in DOC_ID_RE.finditer(line):
                places.setdefault(int(match.group(1)), []).append(f"{name}:{lineno}")
    return {k: tuple(v) for k, v in places.items()}


def check_docs(parsed: ParsedRules, docs: dict[str, str]) -> tuple[Finding, ...]:
    mentioned = doc_rule_ids(docs)
    defined = {r.id: r for r in parsed.rules if r.id is not None}
    findings = []
    for rule_id, places in sorted(mentioned.items()):
        where = ", ".join(places[:3]) + (" ..." if len(places) > 3 else "")
        if rule_id in defined:
            continue
        if rule_id in parsed.disabled_ids:
            findings.append(Finding(
                WARNING, f"rule {rule_id} is documented ({where}) but commented out in the rules file"))
        else:
            findings.append(Finding(
                ERROR, f"rule {rule_id} is documented ({where}) but not defined in the rules file"))
    for rule_id, rule in sorted(defined.items()):
        if rule_id not in mentioned:
            findings.append(Finding(
                WARNING, f"rule {rule_id} is defined but not mentioned in {', '.join(DOC_DIRS)}",
                rule.line))
    return tuple(findings)


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

def validate_text(text: str, docs: dict[str, str] | None = None) -> tuple[tuple[Finding, ...], ParsedRules | None]:
    """Run every check. docs=None skips the docs cross-check."""
    syntax = check_wellformed(text)
    if syntax:
        return syntax, None
    parsed = parse_rules(text)
    findings = (
        check_ids(parsed) + check_levels(parsed) + check_references(parsed)
        + check_descriptions(parsed) + check_mitre(parsed)
    )
    if docs is not None:
        findings += check_docs(parsed, docs)
    return findings, parsed


def validate_path(path: Path, docs: dict[str, str] | None = None):
    return validate_text(path.read_text(encoding="utf-8"), docs)


def load_docs(root: Path) -> dict[str, str]:
    docs = {}
    for folder in DOC_DIRS:
        for md in sorted((root / folder).glob("*.md")):
            docs[str(md.relative_to(root))] = md.read_text(encoding="utf-8")
    return docs


def summary(parsed: ParsedRules, docs: dict[str, str]) -> str:
    levels = Counter(int(r.level) for r in parsed.rules if (r.level or "").isdigit())
    histogram = ", ".join(f"L{lvl}:{n}" for lvl, n in sorted(levels.items()))
    defined = {r.id for r in parsed.rules}
    documented = defined & set(doc_rule_ids(docs))
    return (f"{len(parsed.rules)} rules ({len(parsed.disabled_ids)} commented out), "
            f"levels {histogram}; {len(documented)}/{len(defined)} documented "
            f"in {len(docs)} doc files")


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT_RULES
    if not path.is_file():
        print(f"[ERROR] rules file not found: {path}", file=sys.stderr)
        return 1
    docs = load_docs(REPO_ROOT)
    findings, parsed = validate_path(path, docs)
    for finding in findings:
        print(f"{path.name}: {finding}")
    errors = sum(f.severity == ERROR for f in findings)
    warnings = len(findings) - errors
    if parsed is not None:
        print(f"summary: {summary(parsed, docs)}")
    print(f"result: {errors} error(s), {warnings} warning(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
