#!/usr/bin/env python3
"""Check that relative links and images in the repo's Markdown files resolve.

Stdlib only. Run from anywhere:  python3 tools/check_links.py [ROOT]
Exit code 0 = all relative targets exist, 1 = at least one is broken.

Scans every *.md file (skipping hidden directories such as .git and .claude)
for inline links/images  [text](target "title")  and reference definitions
[label]: target. External links (http, https, mailto, ...) and pure #anchors
are ignored; '#anchor' and '?query' suffixes are stripped before the check.
Links inside fenced code blocks and `inline code` are ignored. A target that
starts with '/' is resolved from the repo root, as GitHub does.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent

FENCE_RE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE_RE = re.compile(r"`+[^`]*`+")
INLINE_LINK_RE = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*(<[^>]*>|[^)\s]+)(?:\s+[\"'(][^)]*)?\)")
REF_DEF_RE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)")
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


@dataclass(frozen=True)
class BrokenLink:
    source: Path
    line: int
    target: str

    def __str__(self) -> str:
        return f"{self.source}:{self.line}: broken link -> {self.target}"


def markdown_files(root: Path) -> list[Path]:
    return sorted(
        p for p in root.rglob("*.md")
        if not any(part.startswith(".") for part in p.relative_to(root).parts)
    )


def extract_links(text: str) -> list[tuple[int, str]]:
    """Return (line number, raw target) for each link outside code."""
    links = []
    in_fence = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        line = INLINE_CODE_RE.sub("", line)
        targets = [m.group(1) for m in INLINE_LINK_RE.finditer(line)]
        ref = REF_DEF_RE.match(line)
        if ref:
            targets.append(ref.group(1))
        links.extend((lineno, t.strip("<>")) for t in targets)
    return links


def local_path(target: str) -> str | None:
    """Path part of a relative target, or None if it is external/anchor-only."""
    if SCHEME_RE.match(target) or target.startswith(("#", "//")):
        return None
    path = unquote(target.split("#", 1)[0].split("?", 1)[0])
    return path or None


def check_file(md: Path, root: Path) -> list[BrokenLink]:
    broken = []
    for lineno, target in extract_links(md.read_text(encoding="utf-8")):
        path = local_path(target)
        if path is None:
            continue
        resolved = root / path.lstrip("/") if path.startswith("/") else md.parent / path
        if not resolved.exists():
            broken.append(BrokenLink(md.relative_to(root), lineno, target))
    return broken


def main(argv: list[str]) -> int:
    root = Path(argv[1]).resolve() if len(argv) > 1 else REPO_ROOT
    files = markdown_files(root)
    checked = sum(
        1 for md in files for _, t in extract_links(md.read_text(encoding="utf-8"))
        if local_path(t) is not None
    )
    broken = [b for md in files for b in check_file(md, root)]
    for item in broken:
        print(f"[ERROR] {item}")
    print(f"summary: {len(files)} Markdown files, {checked} relative links checked, "
          f"{len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
