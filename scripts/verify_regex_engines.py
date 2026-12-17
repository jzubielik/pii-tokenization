"""Whether CloudWatch Logs masks the same identifiers the tokenizer finds, run by make
verify-regex-engines.

Every sample of tests/data/regex_samples.json goes through:
- Python: of what the tokenizer replaces, every run of exactly 11 digits and every valid
  identifier written with separators between the digits;
- CloudWatch Logs: written to the regex-probe group by the probe role, read back masked by the
  caller (no unmask); the mask keeps the text length, one asterisk per masked character.

The detector takes no identifier pattern: the tokenizer replaces a run that fails the check
digit with an INVALID_NATIONAL_ID_ token, so there is no third engine to compare.

Expected: every Python match is under the mask, and the mask covers no digit outside a run of
11 digits. The CloudWatch rules check no check digit, so they also mask 11 digits written with
separators that are no valid identifier; and they carry the digit-run boundary as a [^0-9]
inside the match, so one character on each side of a number is masked too. Both are recorded,
not a failure. A Python match left visible or another digit masked fails the test (exit code
1). The sample "valid" not matched, or log events missing after WAIT seconds, stop the script:
both mean a broken setup.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import string
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3

from infra.config import PROBE_STREAM
from infra.naming import PREFIX, validate_env
from piitoken.identifiers import SEPARATORS, Identifiers
from scripts.probe_support import probe_session

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "tests/data/regex_samples.json"
CONTROL = "valid"
WAIT = 120
MARK = "regex-engines"
STARS = re.compile(r"\*+")
# Eleven digits, each but the first after at most one separator, with no digit on either side.
ELEVEN = re.compile(rf"(?<!\d)\d(?:[{re.escape(SEPARATORS)}]?\d){{10}}(?!\d)")


def python_spans(text: str) -> list[tuple[int, int]]:
    """The part of what the tokenizer replaces that is compared, for the patterns the log groups
    have masking rules for: every run such a pattern matches and every valid identifier of it
    written with separators."""
    identifiers = Identifiers.load()
    patterns = [p for p in identifiers.patterns if p.masked_in_logs]
    kinds = {p.name for p in patterns}
    runs = {m.span() for p in patterns for m in p.regex.finditer(text)}
    return sorted(runs | {(m.start, m.end) for m in identifiers.find(text) if m.kind in kinds})


def maskable(text: str) -> set[int]:
    """The positions the CloudWatch rules may mask: runs of 11 digits in either spelling."""
    return {i for m in ELEVEN.finditer(text) for i in range(*m.span())}


def mask_check(original: str, masked: str) -> dict[str, Any]:
    """What the mask covers, compared with Python's matches, position by position."""
    if len(masked) != len(original):
        raise SystemExit(f"mask changed the text length: {masked!r}")
    stars = {i for m in STARS.finditer(masked) for i in range(*m.span())}
    spans = python_spans(original)
    inside = {i for a, b in spans for i in range(a, b)} | maskable(original)
    outside = sorted(stars - inside)
    return {
        "masked": masked,
        "python": [original[a:b] for a, b in spans],
        "visible": [original[a:b] for a, b in spans if not set(range(a, b)) <= stars],
        "otherDigits": "".join(original[i] for i in outside if original[i].isdigit()),
        "neighbours": "".join(original[i] for i in outside if not original[i].isdigit()),
    }


def write_probe(logs_client: Any, group: str, nonce: str, samples: list[dict[str, Any]]) -> int:
    start = int(time.time() * 1000)
    logs_client.put_log_events(
        logGroupName=group,
        logStreamName=PROBE_STREAM,
        logEvents=[
            {"timestamp": start, "message": f"{MARK} {nonce} {s['id']} {s['text']}"}
            for s in samples
        ],
    )
    return start


def read_probe(
    logs_client: Any, group: str, nonce: str, start: int, ids: set[str]
) -> dict[str, str]:
    deadline = time.monotonic() + WAIT
    while True:
        found: dict[str, str] = {}
        for page in logs_client.get_paginator("filter_log_events").paginate(
            logGroupName=group,
            logStreamNames=[PROBE_STREAM],
            startTime=start,
            filterPattern=f'"{nonce}"',
        ):
            for e in page["events"]:
                sid, text = split_probe(e["message"], nonce, ids)
                found[sid] = text
        if ids <= found.keys():
            return found
        if time.monotonic() > deadline:
            raise SystemExit(f"log events missing after {WAIT}s: {sorted(ids - found.keys())}")
        time.sleep(5)


def split_probe(message: str, nonce: str, ids: set[str]) -> tuple[str, str]:
    """Sample id and masked text; the separator after the id may itself be masked."""
    head = f"{MARK} {nonce} "
    sid = max((i for i in ids if message.startswith(head + i)), key=len)
    return sid, message[len(head) + len(sid) + 1 :]


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT of [env.{env}] (local.toml); nothing done")
    group = f"/{PREFIX}/{env}/regex-probe"
    samples = json.loads(SAMPLES.read_text())

    nonce = "".join(secrets.choice(string.ascii_lowercase) for _ in range(12))
    writer = probe_session(session, account, env, MARK).client("logs")
    start = write_probe(writer, group, nonce, samples)
    masked = read_probe(session.client("logs"), group, nonce, start, {s["id"] for s in samples})

    results, failures = [], []
    for s in samples:
        r = {"id": s["id"], "text": s["text"], **mask_check(s["text"], masked[s["id"]])}
        if r["id"] == CONTROL and not r["python"]:
            raise SystemExit(f"{CONTROL} is not matched by Python: a setup error ({r})")
        if r["visible"]:
            failures.append(f"{r['id']}: left visible {r['visible']}  {s['text']!r}")
        if r["otherDigits"]:
            failures.append(f"{r['id']}: other digits masked {r['otherDigits']!r}  {s['text']!r}")
        r["status"] = "fail" if r["visible"] or r["otherDigits"] else "ok"
        results.append(r)

    out = ROOT / "results" / "regex-engines.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "test": "verify-regex-engines",
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "samples": results,
                "failures": failures,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    print(f"{'sample':<18} {'python':<26} {'status':<6} {'neighbours':<10} masked")
    for r in results:
        py = ",".join(r["python"]) or "-"
        print(f"{r['id']:<18} {py:<26} {r['status']:<6} {r['neighbours']!r:<10} {r['masked']!r}")
    print(f"verify-regex-engines: {out.relative_to(ROOT)}; failures: {len(failures)}")
    for f in failures:
        print(f"  FAIL {f}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
