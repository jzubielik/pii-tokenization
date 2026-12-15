"""Writes Python's matches of the identifier patterns for every regex sample.

The patterns are the tokenizer's, with digit-run boundaries and without the check digit:
every run of exactly 11 digits, which the tokenizer turns into a token, NATIONAL_ID_ or
INVALID_NATIONAL_ID_, and the CloudWatch rules must mask (make verify-regex-engines).
"""

import json
import sys
from pathlib import Path

from piitoken.identifiers import Identifiers

DATA = Path("tests/data")


def reference() -> dict[str, dict[str, list[str]]]:
    patterns = [p for p in Identifiers.load().patterns if p.masked_in_logs]
    samples = json.loads((DATA / "regex_samples.json").read_text())
    return {
        s["id"]: {p.name: [m.group() for m in p.regex.finditer(s["text"])] for p in patterns}
        for s in samples
    }


def main() -> int:
    out = DATA / "regex_python.json"
    out.write_text(json.dumps(reference(), indent=2) + "\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
