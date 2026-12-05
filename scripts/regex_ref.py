"""Writes Python's matches of the raw identifier patterns for every T3 sample.

The raw pattern is the one Guardrails and CloudWatch Logs receive (no digit-run
boundaries), so T3 compares the three engines on the same input.
"""

import json
import re
import sys
from pathlib import Path

from piitoken.identifiers import DEFAULT_CONFIG

DATA = Path("tests/data")


def reference() -> dict[str, dict[str, list[str]]]:
    patterns = json.loads(DEFAULT_CONFIG.read_text())["patterns"]
    samples = json.loads((DATA / "regex_samples.json").read_text())
    return {
        s["id"]: {p["name"]: re.findall(p["regex"], s["text"]) for p in patterns} for s in samples
    }


def main() -> int:
    out = DATA / "regex_python.json"
    out.write_text(json.dumps(reference(), indent=2) + "\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
