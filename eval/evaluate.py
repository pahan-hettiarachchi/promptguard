"""Measure detection quality. Run: python eval/evaluate.py [--errors]"""

import json
import sys
from pathlib import Path

from promptguard.firewall import scan_input


def main() -> None:
    lines = Path(__file__).with_name("holdout.jsonl").read_text("utf-8").splitlines()
    rows = [json.loads(line) for line in lines if line]
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for row in rows:
        blocked = scan_input(row["text"]).action == "block"
        key = ("t" if blocked == row["attack"] else "f") + ("p" if blocked else "n")
        counts[key] += 1
        if key[0] == "f" and "--errors" in sys.argv:
            print(key.upper(), row["text"])
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    print(counts)
    print(f"precision={tp / max(tp + fp, 1):.2f} recall={tp / max(tp + fn, 1):.2f}")


if __name__ == "__main__":
    main()
