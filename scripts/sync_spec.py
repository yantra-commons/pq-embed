#!/usr/bin/env python3
"""Copy schemas/*.json into SPEC.md after each `<!-- schema:PATH -->` marker.

The block following a marker (a ```json fence) is replaced with the current file
contents. Run from the repository root: python scripts/sync_spec.py [--check]
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = ROOT / "SPEC.md"
MARK = re.compile(r"(<!-- schema:([^ ]+) -->\n)(```json\n.*?\n```\n)?", re.S)


def render(text: str) -> str:
    def sub(m: re.Match) -> str:
        path = ROOT / "schemas" / m.group(2)
        body = path.read_text(encoding="utf-8").rstrip("\n")
        return f"{m.group(1)}```json\n{body}\n```\n"

    return MARK.sub(sub, text)


def main() -> int:
    old = SPEC.read_text(encoding="utf-8")
    new = render(old)
    if "--check" in sys.argv:
        if old != new:
            print("SPEC.md is out of date; run python scripts/sync_spec.py")
            return 1
        return 0
    SPEC.write_text(new, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
