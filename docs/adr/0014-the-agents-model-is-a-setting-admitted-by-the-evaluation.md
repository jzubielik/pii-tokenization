# ADR 0014: The agent's model is a setting of the environment, admitted by the evaluation

**Status:** accepted, 2026-12-13. Both models passed the evaluation on 2026-12-14
(`docs/evaluation.md`, section 11).

## Context

The agent answers an adjuster's question with at most two tool calls and a short text built
from the tool results. The model sees tokens in place of personal data, so the task needs no
knowledge of the domain beyond the tool results: it needs reliable tool calls, exact copying
of tokens, and resistance to instructions in tool results.

The model was a constant of the repository, and nothing recorded why it was chosen or what a
change of model requires.

Requirements on a model:

1. Client-side tool calling through the Converse API on the `bedrock-runtime` endpoint, which
   the agent's model provider calls (Strands `BedrockModel`).
2. Reachable from the environment's Region, in the Region or through a geographic inference
   profile (`scripts/model_route.py`); never a global profile.
3. The thresholds of the agent evaluation (`docs/evaluation.md`, section 6) met on the
   deployed path.
4. The lowest price among the models that meet 1 to 3.

Candidates for us-east-2 (Amazon Bedrock User Guide, model cards; AWS price list for us-east-2
published 2026-12-11, Standard tier, USD per million input and output tokens):

| Model | Price | Reached from us-east-2 | Tool calling on `bedrock-runtime` |
| --- | --- | --- | --- |
| Amazon Nova Micro | 0.035 / 0.14 | geographic profile | documented |
| Amazon Nova Lite | 0.06 / 0.24 | in the Region | documented |
| Amazon Nova 2 Lite | 0.33 / 2.75 | geographic profile | documented |
| OpenAI gpt-oss-20b | 0.07 / 0.30 | in the Region | documented for the `bedrock-mantle` endpoint only |
| Mistral Ministral 3B | 0.10 / 0.10 | in the Region | documented for the `bedrock-mantle` endpoint only; lifecycle Legacy, end of life 2027-04-25 |

## Decision

1. **The model is a setting of the environment** (`MODEL` in `local.toml`), read at deploy
   time. The route, the permissions of the Runtime role and of the probe role, and the
   Runtime's `MODEL_ID` follow from it; no other file names the deployed model.
2. **The default is Amazon Nova Micro**, the cheapest candidate that meets requirements 1
   and 2. Requirement 3 is recorded in `docs/evaluation.md` and `docs/evidence/`.
3. **Amazon Nova Lite is the second model evaluated**: the same dataset and thresholds, after
   a deployment of the Agent stack with `MODEL` set to it.
4. **Changing the model:** set `MODEL`, run `make deploy`, run `make eval-agent`. The exit
   code of the evaluation is the gate. Its report names the model, and the result of a model
   other than the default is written to a file named after it (runbook, section 8.3).
5. **The agent calls the model through an application inference profile of the environment,**
   `pii-token-<env>-model` (`infra/stacks/agent.py`), copied from the route: the geographic
   profile, or the foundation model in the Region. The profile carries the `project` tag of
   the stack, so the cost of the agent's model calls is reported under that tag in Cost
   Explorer; a system-defined profile accepts no tag. The Runtime's `MODEL_ID` is the
   profile's ARN, and the Runtime role and the probe role may invoke the foundation model only
   through the profile or the route's geographic profile (`bedrock:InferenceProfileArn`).

## Consequences

- A change of model changes no code. Any model reachable from the Region can be deployed;
  whether it is fit for the task is stated by the result of the evaluation only.
- The model's settings (`model_config` in `agent/app.py`: temperature 0, no streaming) and
  the system prompt are shared by every model; a model that needs its own requires a change
  of code.
- The removal of reasoning written in `<thinking>` tags (`agent/app.py`) follows the Amazon
  Nova documentation. A model of another family may mark its reasoning differently; the
  utility measure of the evaluation would show it.
- Both evaluated models are of one provider and one generation. The evaluation shows that
  the procedure of a change works, not that the agent is independent of the provider.
- The two models take different routes from us-east-2 (geographic profile, in the Region), so
  both branches of `scripts/model_route.py` and of the IAM grant are exercised on an account.
- The grant of the geographic profile to the Runtime role is kept until a deployment shows
  whether a call through an application profile copied from it requires it.
- The execution role creates application inference profiles only with the `project` tag and
  changes or deletes only those that carry it (`infra/bootstrap/execution-policies.yaml`).
- The evaluation reports the cost of the local variants for the two models whose prices it
  records (`PRICES` in `scripts/eval_agent.py`); for another model it reports the tokens only.

## Alternatives considered

### A model of another provider as the second model

The cheapest candidates document tool calling for the `bedrock-mantle` endpoint only. Using one
means either an undocumented path or a second model provider in the agent.

### The second model in the local variants of the evaluation only

It needs no deployment, but the deployed path (gateways, interceptors, Runtime, Memory) would
be measured with one model, and requirement 3 is stated for that path.

### A list of models that may be deployed

A list in the repository would not enforce an evaluation: an entry is an edit of a file. The
evaluation's gates decide, and `scripts/model_route.py` already stops a deployment whose model
cannot be reached from the Region.
