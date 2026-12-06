"""Whether the identifier pattern matches the same text in Python, Guardrails and CloudWatch Logs.

Run by make verify-regex-engines. Every sample of tests/data/regex_samples.json goes through:
- Python: re.findall on the raw pattern (scripts.regex_ref);
- Guardrails: ApplyGuardrail on the environment's guardrail, regexes[].match per pattern name;
- CloudWatch Logs: written to the regex-probe group by the probe role, read back masked by the
  caller (no unmask); the mask keeps the text length, one asterisk per masked character.

Expected: Guardrails matches exactly what Python matches, and the Logs mask covers every Python
match. Either broken is a failure (exit code 1). Logs masking more than Python matches is
recorded as a note: Logs masks the whole run of 11+ digits, Python and Guardrails take
non-overlapping 11-digit matches and leave the rest visible (2026-12-06). The sample "valid"
not matched in an engine, or log events missing after WAIT seconds, stop the script: both
mean a broken setup.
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

import boto3

from infra.config import PROBE_STREAM
from infra.naming import PREFIX, validate_env
from piitoken.identifiers import DEFAULT_CONFIG
from scripts.regex_ref import reference
from scripts.verify_free_text import guardrail, probe_session

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "tests/data/regex_samples.json"
CONTROL = "valid"
WAIT = 120
MARK = "regex-engines"
STARS = re.compile(r"\*+")


def guardrail_matches(out: dict, names: list[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {n: [] for n in names}
    for a in out.get("assessments", []):
        for r in a.get("sensitiveInformationPolicy", {}).get("regexes", []):
            found.setdefault(r["name"], []).append(r.get("match"))
    return found


def python_spans(text: str) -> list[tuple[int, int]]:
    return [m.span() for p in patterns() for m in re.finditer(p["regex"], text)]


def patterns() -> list[dict]:
    return json.loads(DEFAULT_CONFIG.read_text())["patterns"]


def mask_check(original: str, masked: str) -> tuple[list[str], list[str], list[str]]:
    """Logs matches, Python matches left visible, and text masked beyond Python's matches."""
    if len(masked) != len(original):
        raise SystemExit(f"mask changed the text length: {masked!r}")
    stars = {i for m in STARS.finditer(masked) for i in range(*m.span())}
    logs = [original[slice(*m.span())] for m in STARS.finditer(masked)]
    spans = python_spans(original)
    visible = [original[a:b] for a, b in spans if not set(range(a, b)) <= stars]
    inside = {i for a, b in spans for i in range(a, b)}
    extra = sorted(stars - inside)
    runs, start = [], None
    for k, i in enumerate(extra):
        if start is None:
            start = i
        if k + 1 == len(extra) or extra[k + 1] != i + 1:
            runs.append(original[start : i + 1])
            start = None
    return logs, visible, runs


def write_probe(logs_client, group: str, nonce: str, samples: list[dict]) -> int:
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


def read_probe(logs_client, group: str, nonce: str, start: int, ids: set[str]) -> dict[str, str]:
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
                _, _, sid, text = e["message"].split(" ", 3)
                found[sid] = text
        if ids <= found.keys():
            return found
        if time.monotonic() > deadline:
            raise SystemExit(f"log events missing after {WAIT}s: {sorted(ids - found.keys())}")
        time.sleep(5)


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    gid, version = guardrail(session, env)
    probe = probe_session(session, account, env)
    runtime = probe.client("bedrock-runtime")
    group = f"/{PREFIX}/{env}/regex-probe"

    samples = json.loads(SAMPLES.read_text())
    python = reference()
    names = sorted({n for per in python.values() for n in per})

    nonce = "".join(secrets.choice(string.ascii_lowercase) for _ in range(12))
    start = write_probe(probe.client("logs"), group, nonce, samples)

    results, failures, notes = [], [], []
    for s in samples:
        out = runtime.apply_guardrail(
            guardrailIdentifier=gid,
            guardrailVersion=version,
            source="INPUT",
            content=[{"text": {"text": s["text"]}}],
        )
        results.append({**s, "guardrail": guardrail_matches(out, names)})

    masked = read_probe(session.client("logs"), group, nonce, start, {s["id"] for s in samples})
    for r in results:
        logs_found, visible, extra = mask_check(r["text"], masked[r["id"]])
        r["python"] = python[r["id"]]
        r["logs"] = {"masked": masked[r["id"]], "matches": logs_found}
        py_all = [m for n in names for m in r["python"].get(n, [])]
        gr_all = [m for n in names for m in r["guardrail"].get(n, [])]
        if r["id"] == CONTROL and not (py_all and gr_all and logs_found):
            raise SystemExit(f"{CONTROL} is not matched in every engine: a setup error ({r})")
        r["status"] = "ok"
        if py_all != gr_all:
            failures.append(f"{r['id']}: python {py_all} guardrail {gr_all}  {r['text']!r}")
            r["status"] = "fail"
        if visible:
            failures.append(f"{r['id']}: logs leave {visible} visible  {r['text']!r}")
            r["status"] = "fail"
        if extra and r["status"] == "ok":
            notes.append(f"{r['id']}: logs mask more than python: {extra}  {r['text']!r}")
            r["status"] = "logs masks more"

    out = ROOT / "results" / "regex-engines.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "test": "verify-regex-engines",
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "guardrailVersion": version,
                "patterns": names,
                "samples": results,
                "failures": failures,
                "notes": notes,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    print(f"{'sample':<18} {'python':<28} {'guardrail':<28} {'logs':<28} status")
    for r in results:
        py = ",".join(m for n in names for m in r["python"].get(n, [])) or "-"
        gr = ",".join(m for n in names for m in r["guardrail"].get(n, [])) or "-"
        lg = ",".join(r["logs"]["matches"]) or "-"
        print(f"{r['id']:<18} {py:<28} {gr:<28} {lg:<28} {r['status']}")
    print(f"verify-regex-engines: {out.relative_to(ROOT)}; failures: {len(failures)}")
    for f in failures:
        print(f"  FAIL {f}")
    for n in notes:
        print(f"  note {n}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
