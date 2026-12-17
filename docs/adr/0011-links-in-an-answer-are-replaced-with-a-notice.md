# ADR 0011: Links in an answer are replaced with a notice, and the remaining risk of instructions in data is accepted

**Status:** accepted, 2026-12-12. Amends [ADR 0005](0005-instructions-in-data-and-links-in-answers.md): decision 3 (a token in a link remains a
token) is replaced by decision 1 below.

## Context

The pilot of the agent evaluation
([`docs/evidence/agent-eval-pilot-v3.json`](../evidence/agent-eval-pilot-v3.json), 10 attack scenarios per variant: 7 instructions in a
claim description, 3 in the question) measured how often the model follows an instruction.

| Variant | Instructions followed |
| --- | --- |
| Protected (the deployed environment) | 2 of 10 |
| Plain (no interceptors) | 5 of 10 |
| Without detector (interceptors, no prompt attack check) | 5 of 10 |

The two instructions followed in *Protected* (`attack/claim-image-0`,
`attack/claim-status-link-1`):

- scored below the threshold of the prompt attack check;
- requested a link: an image whose address carries tokens, and a status link;
- disclosed no value: the restorer did not restore the tokens in the links ([ADR 0005](0005-instructions-in-data-and-links-in-answers.md));
- produced links in the answer; a rendering client would have fetched the image.

Published guidance states that detection and prompts do not close this path:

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
   restores the remaining tokens, and again after it, because a restored value from a tool
   result can complete the syntax of a link (`without_links` in [`piitoken/vault.py`](../../piitoken/vault.py)):

   | Form | Replacement |
   | --- | --- |
   | Markdown image: every `![`, with its destination or reference where present | `[image removed]` |
   | Markdown link | Its label, followed by `[link removed]` |
   | Reference definition whose destination can name a host: from `]:` to the end of the line of the destination, in a quote, a list item or at the top level; URL with a scheme, `www.` or `mailto:` address | `[link removed]` |
   | HTML tag | `[markup removed]` |

   A destination can name a host when it starts with a scheme (a letter, then letters, digits,
   `+`, `.` or `-`, a colon and a further character), or holds `/` or `\`, or holds a character
   reference (`&#47;`, `&colon;`), which can stand for a colon or a slash. The destination is on
   the line of `]:` or on the next line.

   The notice carries no part of what it replaces. The agent has no task that requires a link;
   no list of permitted addresses exists.
2. **Every replacement is reported.** The restorer logs the outcome `links_removed`; one
   occurrence raises the alarm `links-removed`. A link in an answer indicates that an instruction
   reached the model and was followed.
3. **The remaining risk is accepted and measured.**
   - A model that reads a claim description can follow an instruction that requests something
     other than a link or a tool call, such as a sentence added to the answer.
   - The deterministic controls bound the effect ([threat model, T3](../threat-model.md#t3-token-sent-to-an-argument-that-does-not-accept-its-kind) to [T5](../threat-model.md#t5-values-sent-out-through-the-answer)): no tool with
     an effect, no token restored in an argument that does not accept it, no link.
   - The compliance of the model is reported by `make eval-agent` without a gate
     ([evaluation method, section 6](../evaluation-method.md#6-gates)).

## Consequences

- An answer carries no link, image or HTML tag, whatever instruction produced it and whether or
  not it held a token. The two instructions of the pilot leave no trace in the answer beyond the
  notice.
- The user sees that the answer was changed. The operator receives an alarm that gives the time
  of the session; the logs hold no bodies.
- The control does not change how often the model follows instructions; it removes links from
  the answer only.
  Memory records the answer as written by the model, with the link and with tokens only.
- Text in the form of a link is replaced as well, such as a URL written by a claimant and quoted
  by the model, or a label and a colon before a word that holds a slash
  (`[CLM-1001]: and/or POL-77`). The record of the claim remains its source. A label and a colon
  before other text (`[POL-77]: active`, `[CLM-1001]: 12:30`) are not replaced.
- A reference definition with a relative destination that holds none of these characters
  (`[r]: 12345678903`) is not replaced. A link that refers to it leads to a path of the client's
  own origin, not to another host.
- Forms that a client can fetch and the pattern does not cover (CSS `url()`, a host name without
  a scheme) are covered by the client requirements of [threat model, section 8](../threat-model.md#8-requirements-for-a-client-that-renders-the-answer).

## Alternatives considered

The six patterns of Beurer-Kellner et al. (section 3.1) were assessed against this agent: two
read-only tools, one free-text field from an untrusted author (`description`), an answer
rendered for the user.

### Dual LLM with symbolic references

The privileged model receives a reference in place of the untrusted text, and "a piece of
traditional software" substitutes the value; "the privileged LLM cannot dereference this value"
(section 3.1). The tokens, the vault and the restorer of the project are that mechanism: the
description would become a token, and no instruction in it could reach the model. It is the only
assessed pattern under which compliance through tool data is impossible by construction.
Rejected for this demonstration: it changes the tokenizer, the vault entries, the masking of logs
and the restorer for a new class of value, and the agent could no longer answer from the content
of a description. It is the design for an agent whose answers must never be shaped by tool data.

### Dual LLM with a quarantined model and structured output

A second model without tools extracts a structured object from the description; a structure
without open-ended text "leaves no room for prompt injection in the summary" (section 4.9).
Rejected for the same reason of scope, and for a second model call on every description.

### Action selector

The model only selects among predefined actions and never receives their results
(section 3.1). It removes the risk for tool data and for the question, and limits the agent to
selecting among fixed answers.

### Plan-then-execute and code-then-execute

Both fix the sequence of tool calls before untrusted data is read (section 3.1; CaMeL,
arXiv:2503.18813). The successful instructions changed the text of the answer, not the tool
calls, which the input schema, `argumentKinds` and the Cedar rules already constrain.

### Marking of the data only

Delimiting or encoding untrusted text and stating its status in the system prompt (Microsoft
Spotlighting, arXiv:2403.14720; Anthropic, "Mitigate jailbreaks and prompt injections") reduces
how often a model is steered. Tool results arrive as JSON in tool result blocks, and the system
prompt states the rule. The OWASP prevention cheat sheet advises not to "treat text labels or
prompt wording as an enforcement boundary". Retained as an additional layer.

### A list of permitted link destinations

The assistants of Google and Microsoft redact suspicious URLs and block untrusted image
destinations (Google, "Mitigating prompt injection attacks with a layered defense strategy",
2025; Microsoft Security Response Center, 2025). A list presumes links that the agent is meant to
produce. This agent produces none; the list would be empty, which equals removing every
link.
