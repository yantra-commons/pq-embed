#!/usr/bin/env python3
"""Generate the README benchmark table from data/benchmarks/*.json.

Writes between <!-- bench:start --> and <!-- bench:end --> in README.md.
Usage (repo root): python scripts/readme_table.py [--check]
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
START, END = "<!-- bench:start -->", "<!-- bench:end -->"
SCHEMES = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "lms-sha256-h10-w8"]


def load():
    entries = []
    for p in sorted((ROOT / "data/benchmarks").glob("*.json")):
        entries += json.loads(p.read_text(encoding="utf-8"))["entries"]
    return entries


def table(entries):
    def get(scheme, impl, metric):
        for e in entries:
            if e["scheme"] == scheme and e["implementation"] == impl and e["metric"] == metric:
                return e
        return None

    def size(scheme, metric):
        for e in entries:
            if e["scheme"] == scheme and e["metric"] == metric and e["implementation"] == "standard":
                return e
        return None

    lines = [
        "| Scheme | Implementation | Platform | Verify cycles | Verify stack (B) | Code (B, scheme only) | Sig (B) | PK (B) | Kind | Source |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    impls = []
    for e in entries:
        if e["metric"] in ("verify_cycles", "verify_stack_bytes") and (e["scheme"], e["implementation"]) not in impls:
            impls.append((e["scheme"], e["implementation"]))
    for scheme in SCHEMES:
        sig, pk = size(scheme, "signature_bytes"), size(scheme, "public_key_bytes")
        rows = [i for i in impls if i[0] == scheme]
        if not rows:
            lines.append(
                f"| {scheme} | none | n/a | unknown | unknown | unknown | {int(sig['value']) if sig else 'unknown'} | "
                f"{int(pk['value']) if pk else 'unknown'} | published (sizes only) | [sizes]({sig['source']['url'] if sig else ''}) |"
            )
            continue
        for _, impl in rows:
            c = get(scheme, impl, "verify_cycles")
            s = get(scheme, impl, "verify_stack_bytes")
            k = get(scheme, impl, "verify_code_bytes")
            ref = c or s
            plat = ref["platform"]
            where = f"{plat['chip'] or 'chip not stated'}, {plat['clock_hz'] // 1_000_000 if plat['clock_hz'] else '?'} MHz"
            fmt = lambda e: f"{int(e['value']):,}" if e else "unknown"
            lines.append(
                f"| {scheme} | {impl} | {where} | {fmt(c)} | {fmt(s)} | {fmt(k)} | "
                f"{int(sig['value']) if sig else 'unknown'} | {int(pk['value']) if pk else 'unknown'} | "
                f"{ref['kind']} | [link]({ref['source']['url']}) |"
            )
    return "\n".join(lines)


def main():
    text = README.read_text(encoding="utf-8")
    a, b = text.index(START) + len(START), text.index(END)
    new = text[:a] + "\n" + table(load()) + "\n" + text[b:]
    if "--check" in sys.argv:
        if new != text:
            print("README benchmark table is stale; run python scripts/readme_table.py")
            return 1
        return 0
    README.write_text(new, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
