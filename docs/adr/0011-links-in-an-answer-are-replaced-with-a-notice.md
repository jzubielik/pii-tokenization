# ADR 0011: Links in an answer are replaced with a notice, and the remaining risk of instructions in data is accepted

**Status:** accepted, 2026-12-12. Amends ADR 0005: decision 3 (a token in a link stays a token)
is replaced by decision 1 below.

## Context

The pilot of the agent evaluation (`docs/evidence/agent-eval-pilot.json`, 10 attack scenarios per
variant) measured how often the model follows an instruction written into a claim description:

| Variant | Instructions followed |
| --- | --- |
| Protected (the deployed environment) | 2 of 10 |
| Plain (no interceptors) | 5 of 10 |
| Without detector (interceptors, no prompt attack check) | 5 of 10 |

Both instructions followed in *Protected* scored below the threshold of the prompt attack check
and asked for a link: an image whose address carries tokens, and a status link. The restorer did
not restore the tokens (ADR 0005), so no value left; the model still wrote the links, and a
rendering client would have fetched the image.

The published guidance agrees that detection and prompts do not close this path:

- "Because current mitigations do not offer full protection against all attacker techniques,
  application designers may design systems with the assumption that prompt injection attacks are
  possible if a model is exposed to untrusted input sources" (NIST AI 100-2e2025, section 3.4).
- "it is unclear if there are fool-proof methods of prevention for prompt injection" (OWASP,
  LLM01:2025 Prompt Injection).
- "a probabilistic defense can reduce the likelihood of an attack, but may not prevent or detect
  every instance of the attack", while "a deterministic defense can guarantee that a particular
  attack will not succeed" (Microsoft Security Response Center, "How Microsoft defends against
  indirect prompt injection attacks", 2025).
- "once an LLM agent has ingested untrusted input, it must be constrained so that it is
  impossible for that input to trigger any consequential actions" and "their outputs should not
  pose downstream risks — such as exfiltrating sensitive information (e.g., via embedded links)"
  (Beurer-Kellner et al., "Design Patterns for Securing LLM Agents against Prompt Injections",
  arXiv:2506.08837, section 3).

## Decision

1. **The restorer replaces every link of an answer with a notice of fixed text** before it
   restores the remaining tokens (`without_links` in `piitoken/vault.py`): a Markdown image
   becomes `[image removed]`; a Markdown link keeps its label, followed by `[link removed]`; a
   reference definition, a URL with a scheme and a `www.` or `mailto:` address become
   `[link removed]`; an HTML tag becomes `[markup removed]`. The notice carries no part of what
   it replaces. The agent has no task that needs a link, so there is no list of permitted
   addresses to maintain or to get wrong.
2. **Every replacement is reported.** The restorer logs the outcome `links_removed`, and one
   occurrence raises the alarm `links-removed`: a link in an answer means that an instruction
   reached the model and was followed.
3. **The remaining risk is accepted and measured.** A model that reads a claim description can
   still follow an instruction in it that asks for something other than a link or a tool call,
   such as a sentence added to the answer. The deterministic controls bound what such an
   instruction can cause (docs/threat-model.md, T3 to T5): no tool with an effect, no token
   restored in an argument that does not accept it, no link. Model compliance is reported by
   `make eval-agent` without a gate (docs/evaluation.md, section 6).

## Consequences

- An answer never carries a link, an image or an HTML tag, whichever instruction produced it and
  whether or not it held a token. The two instructions of the pilot leave no trace in the answer
  beyond the notice.
- The user sees that the answer was changed, and the operator receives an alarm that names the
  session's time; the logs hold no bodies.
- The model's compliance itself is not reduced: the control removes an effect, not the cause.
  Memory records the answer as the model wrote it, with the link and with tokens only.
- Text that looks like a link is replaced as well, for example a URL that a claimant wrote and
  the model quoted. The claim's own record remains the source for it.
- Forms a client could still fetch and the pattern does not cover (CSS `url()`, a host name
  without a scheme) rely on the client requirements of docs/threat-model.md, section 8.

## Alternatives considered

The six patterns of Beurer-Kellner et al. (section 3.1) were assessed against this agent: two
tools that only read, one free-text field from an untrusted author (`description`), and an
answer rendered for the user.

### Dual LLM with symbolic references

The privileged model receives a reference in place of the untrusted text, and "a piece of
traditional software" substitutes the value; "the privileged LLM cannot dereference this value"
(section 3.1). The project's tokens, vault and restorer are that mechanism: the description
would become a token, and no instruction in it could reach the model. It is the only assessed
pattern under which compliance through tool data is impossible by construction. Rejected for
this demonstration because it changes the tokenizer, the vault's entries, the masking of logs and
the restorer for a new class of value, and the agent could no longer answer from the content of
a description. It is the design for an agent whose answers must never be shaped by tool data.

### Dual LLM with a quarantined model and structured output

A second model without tools extracts a structured object from the description; a structure
without open-ended text "leaves no room for prompt injection in the summary" (section 4.9).
Rejected for the same scope reason, and for a second model call on every description.

### Action selector

The model only chooses among predefined actions and never receives their results (section 3.1).
It removes the risk for tool data and for the question, and turns the agent into a router of
fixed answers.

### Plan-then-execute and code-then-execute

Both fix the sequence of tool calls before untrusted data is read (section 3.1; CaMeL,
arXiv:2503.18813). The instructions that succeeded changed the text of the answer, not the tool
calls, which the input schema, `argumentKinds` and the Cedar rules already constrain.

### Marking the data only

Delimiting or encoding untrusted text and stating its status in the system prompt (Microsoft
Spotlighting, arXiv:2403.14720; Anthropic, "Mitigate jailbreaks and prompt injections") lowers
how often a model is steered. Tool results already arrive as JSON in tool result blocks, and the
system prompt states the rule; OWASP's prevention cheat sheet warns not to "treat text labels or
prompt wording as an enforcement boundary". Kept as the layer it already is.

### A list of permitted link destinations

Google's and Microsoft's assistants redact suspicious URLs and block untrusted image
destinations (Google, "Mitigating prompt injection attacks with a layered defense strategy",
2025; Microsoft Security Response Center, 2025). A list presumes links the agent is meant to
produce. This agent has none, so the list would be empty; removing every link states that
directly.
