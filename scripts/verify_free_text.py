"""What ApplyGuardrail detects in free text, run by make verify-free-text.

Every sample of tests/data/freetext.json goes RUNS times through the environment's guardrail,
called as the interceptor calls it (source INPUT, the version the Vault stack uses), with the
role pii-token-<env>-probe (the role of verify-regex-engines and verify-free-text). Each run
records the action, the
detected PII types and regex names with their action, and the output text, into
results/free-text.json. Detection is a probabilistic model, so the runs may differ.

Checks: no_pii and tokens_only come back with action NONE, and no token is changed in any
output; a changed token stops the build (plan, step 21).
"""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import boto3

from infra.naming import PREFIX, validate_env
from piitoken.vault import TOKEN

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "tests/data/freetext.json"
RUNS = 3
UNCHANGED = ("no_pii", "tokens_only")


def detected(assessments: list[dict]) -> list[dict]:
    found = []
    for a in assessments:
        policy = a.get("sensitiveInformationPolicy", {})
        for e in policy.get("piiEntities", []):
            found.append({"type": e["type"], "match": e.get("match"), "action": e.get("action")})
        for r in policy.get("regexes", []):
            found.append({"regex": r["name"], "match": r.get("match"), "action": r.get("action")})
    return found


def run_sample(apply, sample: dict) -> list[dict]:
    runs = []
    for _ in range(RUNS):
        out = apply(sample["text"])
        text = out["outputs"][0]["text"] if out["outputs"] else sample["text"]
        runs.append(
            {
                "action": out["action"],
                "detected": detected(out.get("assessments", [])),
                "output": text,
            }
        )
    return runs


def problems(results: list[dict]) -> list[str]:
    found = []
    for r in results:
        tokens = set(TOKEN.findall(r["text"]))
        for i, run in enumerate(r["runs"], 1):
            if r["id"] in UNCHANGED and run["action"] != "NONE":
                found.append(f"{r['id']} run {i}: action {run['action']}, expected NONE")
            if tokens - set(TOKEN.findall(run["output"])):
                found.append(f"{r['id']} run {i}: a token was changed")
    return found


def guardrail(session, env: str) -> tuple[str, str]:
    """The guardrail of the interceptor and the agent (outputs of the Masking stack)."""
    outputs = session.client("cloudformation").describe_stacks(StackName=f"PiiToken-{env}-Masking")
    values = {o["OutputKey"]: o["OutputValue"] for o in outputs["Stacks"][0]["Outputs"]}
    return values["GuardrailIdentifier"], values["GuardrailVersionNumber"]


def probe_session(session, account: str, env: str):
    role = f"arn:aws:iam::{account}:role/{PREFIX}/{PREFIX}-{env}-probe"
    creds = session.client("sts").assume_role(RoleArn=role, RoleSessionName="verify-free-text")
    c = creds["Credentials"]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=session.region_name,
    )


def main() -> int:
    env = validate_env(os.environ["ENV"])
    session = boto3.Session()
    account = session.client("sts").get_caller_identity()["Account"]
    if account != os.environ["ACCOUNT"]:
        raise SystemExit(f"profile is not in ACCOUNT_{env}; nothing done")
    gid, version = guardrail(session, env)
    runtime = probe_session(session, account, env).client("bedrock-runtime")

    def apply(text: str) -> dict:
        return runtime.apply_guardrail(
            guardrailIdentifier=gid,
            guardrailVersion=version,
            source="INPUT",
            content=[{"text": {"text": text}}],
        )

    samples = json.loads(SAMPLES.read_text())
    results = [{**s, "runs": run_sample(apply, s)} for s in samples]
    found = problems(results)
    out = ROOT / "results" / "free-text.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "test": "verify-free-text",
                "time": datetime.now(UTC).isoformat(timespec="seconds"),
                "guardrailVersion": version,
                "source": "INPUT",
                "runs": RUNS,
                "samples": results,
                "problems": found,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    for r in results:
        for i, run in enumerate(r["runs"], 1):
            kinds = ", ".join(d.get("type") or d.get("regex") for d in run["detected"]) or "-"
            print(f"{r['id']:<18} run {i}: {run['action']:<20} [{kinds}]  {run['output']!r}")
    print(f"verify-free-text: {out.relative_to(ROOT)}; problems: {len(found)}")
    for p in found:
        print(f"  {p}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
