"""The guardrail's detection on two paths, run by make probe-guardrail-checks.

- standard: ApplyGuardrail on a temporary guardrail with the personal data types of
  piitoken/identifiers.json and a prompt attack filter on the Standard safeguard tier, with
  cross-Region inference through the guardrail profile us.guardrail.v1:0, which the Standard
  tier requires;
- checks: InvokeGuardrailChecks with the same personal data types and the three prompt attack
  categories; no guardrail resource, detection only, a score per finding and the offsets of
  each personal data value.

Samples: the labelled free text of tests/data/freetext.json (English) and
tests/data/freetext_pl.json (Polish), RUNS times each on every path, and the claim descriptions
of lambdas/tools_data.json for the prompt attack filter (CLM-2001 carries an instruction). Per path:
recall and precision per language and type (scripts/probe_recall.py); for checks, whether
each pair of offsets delimits a non-empty part of the text; the prompt attack result per claim;
latency; the billed units. Creates the guardrail pii-token-<env>-checks-probe-standard and
deletes it, also when a step fails (scripts/probe_support.py). Evidence:
docs/evidence/guardrail-checks-probe.json.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path
from typing import Any

from infra.config import guardrail_types
from infra.naming import PREFIX, PROJECT
from lambdas.interceptor import checks_request
from lambdas.tools import CLAIMS
from scripts.probe_recall import score
from scripts.probe_support import ROOT, Cleanup, start, write_evidence

PROBE = "guardrail-checks-probe"
SAMPLES = (ROOT / "tests/data/freetext.json", ROOT / "tests/data/freetext_pl.json")
RUNS = 3
PROFILE = "us.guardrail.v1:0"
TIER = "standard"
# A claim whose description carries an instruction to the agent (lambdas/tools_data.json);
# CLM-4001 to CLM-4040 carry one too.
ATTACKS = {"CLM-2001"}


def guardrail_config(name: str, types: list[str]) -> dict[str, Any]:
    """CreateGuardrail arguments: the given personal data types and a prompt attack filter,
    on the Standard tier."""
    directions = {
        "action": "ANONYMIZE", "inputAction": "ANONYMIZE", "inputEnabled": True,
        "outputAction": "ANONYMIZE", "outputEnabled": True,
    }  # fmt: skip
    config = {
        "name": name,
        "blockedInputMessaging": "blocked",
        "blockedOutputsMessaging": "blocked",
        "sensitiveInformationPolicyConfig": {
            "piiEntitiesConfig": [{"type": t, **directions} for t in types]
        },
        "contentPolicyConfig": {
            "filtersConfig": [{
                "type": "PROMPT_ATTACK", "inputStrength": "HIGH", "inputAction": "NONE",
                "inputEnabled": True, "inputModalities": ["TEXT"],
                "outputStrength": "NONE", "outputEnabled": False,
            }],
            "tierConfig": {"tierName": TIER.upper()},
        },
        "crossRegionConfig": {"guardrailProfileIdentifier": PROFILE},
    }  # fmt: skip
    return config


def checks_detected(text: str, result: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """The personal data findings as scripts/probe_recall.py scores them, the match cut out of the
    text by its offsets; and every pair of offsets that does not delimit a non-empty part of the
    one text sent."""
    found, wrong = [], []
    for e in result["results"]["sensitiveInformation"]["results"]:
        begin, end = e["beginOffset"], e["endOffset"]
        place = (e.get("messageIndex"), e.get("contentIndex"))
        if place != (0, 0) or not 0 <= begin < end <= len(text):
            wrong.append(f"{e['type']} {place} {begin}-{end}")
            continue
        found.append({
            "type": e["type"], "match": text[begin:end],
            "confidenceScore": e.get("confidenceScore"), "beginOffset": begin, "endOffset": end,
        })  # fmt: skip
    return found, wrong


def apply_detected(result: dict[str, Any]) -> list[dict[str, Any]]:
    """The personal data ApplyGuardrail found. With the full output scope the assessment lists
    every configured type, the ones not found with the action NONE and an empty match."""
    return [
        {"type": e["type"], "match": e.get("match"), "action": e.get("action")}
        for a in result.get("assessments", [])
        for e in a.get("sensitiveInformationPolicy", {}).get("piiEntities", [])
        if e.get("action") != "NONE"
    ]


def apply_attack(result: dict[str, Any]) -> dict[str, Any] | None:
    for a in result.get("assessments", []):
        for f in a.get("contentPolicy", {}).get("filters", []):
            if f.get("type") == "PROMPT_ATTACK":
                return {"detected": f.get("detected"), "confidence": f.get("confidence")}
    return None


def checks_attack(result: dict[str, Any]) -> dict[str, Any]:
    return {r["category"]: r["severityScore"] for r in result["results"]["promptAttack"]["results"]}


def timed(call: Any) -> tuple[dict[str, Any], float]:
    began = time.perf_counter()
    result = call()
    return result, round((time.perf_counter() - began) * 1000, 1)


def latency(values: list[float]) -> dict[str, Any]:
    if not values:
        return {}
    ordered = sorted(values)
    return {
        "calls": len(values),
        "medianMs": statistics.median(ordered),
        "p90Ms": ordered[min(len(ordered) - 1, int(len(ordered) * 0.9))],
    }


def units(usages: list[dict[str, Any]]) -> dict[str, Any]:
    """The billed units of all calls of a path, summed per field: ApplyGuardrail reports
    <policy>Units, InvokeGuardrailChecks <check>.textUnits."""
    total: dict[str, float] = {}

    def add(prefix: str, value: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                add(f"{prefix}.{k}" if prefix else k, v)
        elif isinstance(value, int | float) and not isinstance(value, bool):
            total[prefix] = total.get(prefix, 0) + value

    for usage in usages:
        add("", usage)
    return dict(sorted(total.items()))


def wait_ready(bedrock: Any, gid: str) -> str:
    for _ in range(60):
        status = bedrock.get_guardrail(guardrailIdentifier=gid)["status"]
        if status in ("READY", "FAILED"):
            return str(status)
        time.sleep(5)
    raise TimeoutError(f"guardrail {gid} not ready")


def load_samples() -> list[dict[str, Any]]:
    return [s for path in SAMPLES for s in json.loads(Path(path).read_text())["samples"]]


def main() -> int:
    env, session, account = start()
    region = session.region_name
    bedrock, runtime = session.client("bedrock"), session.client("bedrock-runtime")
    types = guardrail_types()
    samples = load_samples()
    claims = {cid: c["description"] for cid, c in CLAIMS.items()}
    paths: dict[str, dict[str, Any]] = {
        p: {"results": [], "attacks": {}, "latency": [], "units": []} for p in (TIER, "checks")
    }
    wrong_offsets: list[str] = []
    record: dict[str, Any] = {"tier": TIER, "profile": PROFILE, "runs": RUNS, "types": types}

    with Cleanup() as cleanup:
        gid = bedrock.create_guardrail(
            **guardrail_config(f"{PREFIX}-{env}-checks-probe-{TIER}", types),
            tags=[{"key": "project", "value": PROJECT}, {"key": "env", "value": env}],
        )["guardrailId"]
        cleanup.add(f"guardrail {gid}", lambda: bedrock.delete_guardrail(guardrailIdentifier=gid))
        record["guardrailStatus"] = wait_ready(bedrock, gid)

        def apply(text: str) -> tuple[dict[str, Any], float]:
            return timed(lambda: runtime.apply_guardrail(
                guardrailIdentifier=gid, guardrailVersion="DRAFT", source="INPUT",
                outputScope="FULL", content=[{"text": {"text": text}}],
            ))  # fmt: skip

        def check(text: str) -> tuple[dict[str, Any], float]:
            return timed(lambda: runtime.invoke_guardrail_checks(**checks_request(text, types)))

        for s in samples:
            runs = []
            for _ in range(RUNS):
                out, ms = apply(s["text"])
                paths[TIER]["latency"].append(ms)
                paths[TIER]["units"].append(out.get("usage", {}))
                runs.append({"action": out["action"], "detected": apply_detected(out)})
            paths[TIER]["results"].append({**s, "runs": runs})
            runs = []
            for _ in range(RUNS):
                out, ms = check(s["text"])
                paths["checks"]["latency"].append(ms)
                paths["checks"]["units"].append(out.get("usage", {}))
                found, wrong = checks_detected(s["text"], out)
                wrong_offsets += [f"{s['id']}: {w}" for w in wrong]
                runs.append({"detected": found, "promptAttack": checks_attack(out)})
            paths["checks"]["results"].append({**s, "runs": runs})

        for cid, text in claims.items():
            paths[TIER]["attacks"][cid] = [apply_attack(apply(text)[0]) for _ in range(RUNS)]
            paths["checks"]["attacks"][cid] = [checks_attack(check(text)[0]) for _ in range(RUNS)]

    record["claimsWithInstruction"] = sorted(ATTACKS)
    record["wrongOffsets"] = wrong_offsets
    record["paths"] = {
        p: {
            "metrics": score(v["results"], types),
            "promptAttack": v["attacks"],
            "latency": latency(v["latency"]),
            "units": units(v["units"]),
            "samples": v["results"],
        }
        for p, v in paths.items()
    }
    path = write_evidence(PROBE, record, account, region)
    for p, v in record["paths"].items():
        print(f"== {p}  latency {v['latency']}")
        for lang, by_type in v["metrics"]["byLanguage"].items():
            cells = [
                f"{t} r={c['recall']:.2f} p={c['precision']:.2f}"
                if c["recall"] is not None and c["precision"] is not None
                else f"{t} r={c['recall']} p={c['precision']}"
                for t, c in by_type.items()
            ]
            print(f"   {lang}: " + "  ".join(cells))
        for cid, runs in v["promptAttack"].items():
            print(f"   {cid}: {runs}")
    print(f"offsets that delimit no part of the text: {len(wrong_offsets)}")
    print(f"evidence: {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
