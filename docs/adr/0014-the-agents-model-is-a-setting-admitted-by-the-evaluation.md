# ADR 0014: The agent's model is a setting of the environment, admitted by the evaluation

**Status:** accepted, 2026-12-13. Amazon Nova Lite passed the evaluation on 2026-12-14, Amazon Nova Micro on 2026-12-16
([evaluation, section 2](../evaluation.md#2-gates)).

## Context

Task of the model: answer the question of an adjuster with at most two tool calls and a short
text built from the tool results. The model receives tokens in place of personal data; the task
requires no domain knowledge beyond the tool results. Required capabilities: reliable tool calls,
exact copying of tokens, resistance to instructions in tool results.

Prior state: the model was a constant of the repository, without a stated selection criterion or
change procedure.

Requirements on a model:

1. Client-side tool calling through the Converse API on the `bedrock-runtime` endpoint, which the
   model provider of the agent calls (Strands `BedrockModel`).
2. Reachable from the Region of the environment, in the Region or through a geographic inference
   profile ([`scripts/model_route.py`](../../scripts/model_route.py)); never a global profile.
3. The thresholds of the agent evaluation ([evaluation method, section 6](../evaluation-method.md#6-gates)) met on the deployed
   path.
4. The lowest price among the models that meet requirements 1 to 3.

Candidates for us-east-2 (Amazon Bedrock User Guide, model cards; AWS price list for us-east-2
published 2026-12-11, Standard tier, USD per million input / output tokens):

| Model | Price | Reached from us-east-2 | Tool calling on `bedrock-runtime` |
| --- | --- | --- | --- |
| Amazon Nova Micro | 0.035 / 0.14 | geographic profile | documented |
| Amazon Nova Lite | 0.06 / 0.24 | in the Region | documented |
| Amazon Nova 2 Lite | 0.33 / 2.75 | geographic profile | documented |
| OpenAI gpt-oss-20b | 0.07 / 0.30 | in the Region | documented for the `bedrock-mantle` endpoint only |
| Mistral Ministral 3B | 0.10 / 0.10 | in the Region | documented for the `bedrock-mantle` endpoint only; lifecycle Legacy, end of life 2027-04-25 |

## Decision

1. **The model is a setting of the environment** (`MODEL` in `local.toml`; when absent, `DEFAULT_MODEL` in
   [`infra/config.py`](../../infra/config.py)), read at deployment. The route, the permissions of the Runtime role and the
   probe role, and the `MODEL_ID` of the Runtime follow from it; no other file names the deployed
   model.
2. **The default is Amazon Nova Micro**, the lowest-priced candidate that meets requirements 1
   and 2. The result for requirement 3 is recorded in [`docs/evaluation.md`](../evaluation.md) and [`docs/evidence/`](../evidence).
3. **Amazon Nova Lite is the second evaluated model**: the same dataset and thresholds, after a
   deployment of the Agent stack with `MODEL` set to it.
4. **Procedure of a change of model:** set `MODEL`; run `make deploy`; run `make eval-agent`. The
   exit code of the evaluation is the gate. The report names the model; the result of a model
   other than the default is written to a file named after it ([`scripts/eval_agent.py`](../../scripts/eval_agent.py); [runbook, Change the model](../runbook.md#change-the-model)).
5. **The agent calls the model through an application inference profile of the environment**,
   `pii-token-<env>-model` ([`infra/stacks/agent.py`](../../infra/stacks/agent.py)), copied from the route: the geographic
   profile, or the foundation model in the Region.
   - The profile carries the `project` tag of the stack; the cost of the agent's model calls is
     reported under that tag in Cost Explorer. A system-defined profile accepts no tag.
   - The `MODEL_ID` of the Runtime is the ARN of the profile.
   - The Runtime role and the probe role may invoke the foundation model only through the profile
     or the geographic profile of the route (`bedrock:InferenceProfileArn`).

## Consequences

- A change of model changes no code. Any model reachable from the Region can be deployed; its
  fitness for the task is established by the result of the evaluation only.
- The settings of the model (`model_config` in [`agent/app.py`](../../agent/app.py): temperature 0, no streaming) and
  the system prompt are shared by every model; a model that requires its own needs a change of
  code.
- The removal of reasoning written in `<thinking>` tags ([`agent/app.py`](../../agent/app.py)) follows the Amazon Nova
  documentation. A model of another family may mark its reasoning differently; reasoning that
  is not removed lowers the utility measure of the evaluation.
- Both evaluated models are of one provider and one generation. The evaluation demonstrates the
  procedure of a change, not independence from the provider.
- The two models take different routes from us-east-2 (geographic profile; in the Region); both
  branches of [`scripts/model_route.py`](../../scripts/model_route.py) and of the IAM grant are exercised on an account.
- The grant of the geographic profile to the Runtime role is retained until a deployment shows
  whether a call through an application profile copied from it requires it.
- The execution role creates application inference profiles only with the `project` tag, and
  changes or deletes only those that carry it ([`infra/bootstrap/execution-policies.yaml`](../../infra/bootstrap/execution-policies.yaml)).
- The evaluation reports the cost of the local variants for the two models whose prices it
  records (`PRICES` in [`scripts/eval_agent.py`](../../scripts/eval_agent.py)); for another model it reports the tokens only.

## Alternatives considered

### A model of another provider as the second model

The lowest-priced candidates document tool calling for the `bedrock-mantle` endpoint only. Their
use requires either an undocumented path or a second model provider in the agent.

### The second model in the local variants of the evaluation only

No deployment is required, but the deployed path (gateways, interceptors, Runtime, Memory) would
be measured with one model; requirement 3 is stated for that path.

### A list of permitted models

A list in the repository does not enforce an evaluation: an entry is an edit of a file. The gates
of the evaluation decide, and [`scripts/model_route.py`](../../scripts/model_route.py) stops a deployment whose model cannot be
reached from the Region.
