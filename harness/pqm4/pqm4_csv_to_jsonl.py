#!/usr/bin/env python3
"""Convert a pqm4 benchmarks.csv (produced on YOUR board by pqm4's
`benchmarks.py` + `convert_benchmarks.py csv`) into pq-embed harness JSON lines.

Only verify-side numbers for ML-DSA-44/65/87 and SLH-DSA-SHA2-128s are emitted.
The CSV layout is the one in refs/pqm4/benchmarks.csv: a speed section
("Verify [cycles] (mean|min|max)" columns), a stack section ("Verify [bytes]") and a
size section ("Total [bytes]").

Usage:
  python pqm4_csv_to_jsonl.py benchmarks.csv --chip STM32L4R5ZI --clock-hz 20000000 \
      --board NUCLEO-L4R5ZI --toolchain "arm-none-eabi-gcc 15.3.1" > measured.jsonl
  pq-embed --data-dir mydata ingest measured.jsonl --source-url <URL> --profile stm32l4r5
"""
import argparse
import csv
import json
import re
import sys

SCHEMES = {
    "ml-dsa-44": "ml-dsa-44",
    "ml-dsa-65": "ml-dsa-65",
    "ml-dsa-87": "ml-dsa-87",
    "slh-dsa-sha2-128s": "slh-dsa-sha2-128s",
}
PORTABLE = {"clean", "ref"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv")
    ap.add_argument("--chip", required=True)
    ap.add_argument("--clock-hz", type=int, required=True)
    ap.add_argument("--board")
    ap.add_argument("--toolchain")
    a = ap.parse_args()

    rows = list(csv.reader(open(a.csv, newline="", encoding="utf-8")))
    data = {}
    header = None
    for row in rows:
        if not row or not row[0]:
            continue
        if row[0] == "Scheme":
            header = row
            continue
        if header is None or len(row) < 2:
            continue
        m = re.match(r"^(.*?)(?: \((\d+) executions\))?$", row[0])
        name, execs = m.group(1), m.group(2)
        if name not in SCHEMES:
            continue
        key = (SCHEMES[name], row[1])
        d = data.setdefault(key, {})
        cols = dict(zip(header, row))
        if "Verify [cycles] (mean)" in cols and cols["Verify [cycles] (mean)"]:
            d["verify_cycles_mean"] = int(cols["Verify [cycles] (mean)"])
            d["verify_cycles_min"] = int(cols["Verify [cycles] (min)"])
            d["verify_cycles_max"] = int(cols["Verify [cycles] (max)"])
            d["iterations"] = int(execs) if execs else 1
        elif "Verify [bytes]" in cols and cols["Verify [bytes]"]:
            d["verify_stack_bytes"] = int(cols["Verify [bytes]"])
        elif "Total [bytes]" in cols and cols["Total [bytes]"]:
            d["verify_code_bytes"] = int(cols["Total [bytes]"])

    if not data:
        print("no ML-DSA / SLH-DSA-128s rows found", file=sys.stderr)
        return 1
    for (scheme, impl), d in sorted(data.items()):
        print(json.dumps({
            "pq_embed_harness": 1,
            "scheme": scheme,
            "implementation": f"pqm4/{impl}",
            "chip": a.chip,
            "board": a.board,
            "clock_hz": a.clock_hz,
            "iterations": d.get("iterations", 1),
            "verify_cycles_mean": d.get("verify_cycles_mean"),
            "verify_cycles_min": d.get("verify_cycles_min"),
            "verify_cycles_max": d.get("verify_cycles_max"),
            "verify_stack_bytes": d.get("verify_stack_bytes"),
            "verify_code_bytes": None,  # pqm4 size excludes shared hash code; not a full verify size
            "toolchain": a.toolchain,
            "portable": impl in PORTABLE,
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
