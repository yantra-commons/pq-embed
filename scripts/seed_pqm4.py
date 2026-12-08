#!/usr/bin/env python3
"""Regenerate data/benchmarks/pqm4.json from refs/pqm4/results/*.md.

Values are copied verbatim from pqm4's result tables; nothing is computed except
removing thousands separators. Every entry cites the exact file and line, with a
URL pinned to the pqm4 commit of the local clone.

Usage (repo root): python scripts/seed_pqm4.py [--check]
"""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PQM4 = ROOT / "refs" / "pqm4"
OUT = ROOT / "data" / "benchmarks" / "pqm4.json"

# (scheme id in pq-embed, scheme name in pqm4, results family file)
SCHEMES = [
    ("ml-dsa-44", "ml-dsa-44", "ml-dsa"),
    ("ml-dsa-65", "ml-dsa-65", "ml-dsa"),
    ("ml-dsa-87", "ml-dsa-87", "ml-dsa"),
    ("slh-dsa-sha2-128s", "slh-dsa-sha2-128s", "slh-dsa"),
]
# pqm4 implementation -> portable C?
IMPLS = {"clean": True, "ref": True, "m4f": False, "m4fstack": False}


def num(cell: str) -> int:
    return int(cell.strip().replace(",", ""))


def header(lines, key):
    for line in lines:
        m = re.match(rf"- {key}: (.*)", line)
        if m:
            return m.group(1).strip()
    raise SystemExit(f"missing '{key}' header")


def rows(path: pathlib.Path, scheme: str):
    """Yield (line_no, impl, cells) for table rows of `scheme`."""
    lines = path.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines, start=1):
        if not line.startswith("| "):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        name = re.sub(r" \(\d+ executions\)$", "", cells[0])
        if name == scheme and cells[1] in IMPLS:
            yield i, cells[1], cells
    return


def main() -> int:
    if not PQM4.exists():
        print("refs/pqm4 not present; nothing to do")
        return 0
    commit = subprocess.check_output(["git", "-C", str(PQM4), "rev-parse", "HEAD"], text=True).strip()
    base = f"https://github.com/mupq/pqm4/blob/{commit}"
    entries = []
    for scheme, pqm4_name, family in SCHEMES:
        found = {}
        for metric, sub in (("verify_cycles", "speed"), ("verify_stack_bytes", "stack"), ("verify_code_bytes", "size")):
            rel = f"results/{sub}/{family}.md"
            path = PQM4 / rel
            text_lines = path.read_text(encoding="utf-8").splitlines()
            toolchain = header(text_lines, "Toolchain")
            platform = header(text_lines, "Platform").strip("`")
            if sub == "speed":
                clock = header(text_lines, "Clock")
                if not clock.startswith("20 MHz"):
                    raise SystemExit(f"unexpected clock in {rel}: {clock}")
            for line_no, impl, cells in rows(path, pqm4_name):
                if metric == "verify_cycles":
                    m = re.search(r"AVG: ([\d,]+)", cells[4])
                    value, stat, scope = num(m.group(1)), "mean", "full"
                elif metric == "verify_stack_bytes":
                    value, stat, scope = num(cells[4]), "single", "full"
                else:
                    value, stat, scope = num(cells[5]), "single", "scheme_only"
                notes = {
                    "verify_cycles": "crypto_sign_open, average over the executions stated in the source row.",
                    "verify_stack_bytes": "Excludes key and signature buffers (pqm4 README).",
                    "verify_code_bytes": "Total of .text/.data/.bss for the scheme; excludes common code such as hashing (pqm4 README).",
                }[metric]
                entries.append({
                    "id": f"pqm4.{scheme}.{impl}.{metric}",
                    "scheme": scheme,
                    "implementation": f"pqm4/{impl}",
                    "portable": IMPLS[impl],
                    "metric": metric,
                    "value": value,
                    "unit": "cycles" if metric == "verify_cycles" else "bytes",
                    "stat": stat,
                    "scope": scope,
                    "kind": "published",
                    "platform": {
                        "core_family": "cortex-m4",
                        "chip": "STM32L4R5ZI",
                        "board": platform,
                        "clock_hz": 20000000,
                        "toolchain": toolchain,
                    },
                    "source": {"url": f"{base}/{rel}?plain=1#L{line_no}", "file": f"refs/pqm4/{rel}", "line": line_no},
                    "notes": notes,
                })
                found[(impl, metric)] = True
        impls = {i for i, _ in found}
        for impl in impls:
            for metric in ("verify_cycles", "verify_stack_bytes", "verify_code_bytes"):
                if (impl, metric) not in found:
                    raise SystemExit(f"missing {metric} for {scheme} {impl}")
        if not impls:
            raise SystemExit(f"no pqm4 rows for {scheme}")
    doc = {
        "schema_version": 1,
        "source_id": "pqm4",
        "description": f"pqm4 Cortex-M4 verify benchmarks from results/*.md at commit {commit} (NUCLEO-L4R5ZI, 20 MHz, CLOCK_BENCHMARK).",
        "entries": entries,
    }
    text = json.dumps(doc, indent=2) + "\n"
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") != text:
            print("data/benchmarks/pqm4.json differs from refs; rerun scripts/seed_pqm4.py")
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(entries)} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
