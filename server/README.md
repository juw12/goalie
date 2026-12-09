# Goalie server - load gate, call gate and chat gate

A drop-in guard between your app and any LLM. It allows on-mission requests, briefly answers
related ones and steers them back, redirects or throttles off-topic use, and blocks jailbreaks.
It also shows the business what users actually want.
Pure Python standard library (3.10+). No installs, no model downloads.

Run it from the repository root with `python -m goalie serve`, or from this folder with `python server.py`.

## Load gate and call gate
```
POST /v1/scan          {"files": [{"path": "SKILL.md", "content": "..."}]}      -> {"verdict": "PASS|REVIEW|FAIL", "findings": [...]}
POST /v1/tool-call     {"tool": "shell", "arguments": {"command": "..."}}        -> {"decision": "allow|ask|deny", "reasons": [...]}
POST /v1/tool-output   {"source": "web_fetch", "content": "..."}                 -> {"decision": "pass|quarantine", "findings": [...]}
```
The call-gate policy is `goalie/policy_default.json` (change it with `--tool-policy`). In proxy mode, tool calls the
policy denies are removed from the model's reply and tool results with injected instructions are replaced by a
quarantine notice before they reach the model.

With `GOALIE_TOOL_JUDGE_MODEL` set (off by default, new in 0.4.5) a model also reads every tool result that the
rules let through, in the proxy and in `/v1/tool-output`. The answer comes back as `"model_check"`:
`"request found"` (the result is replaced, rule `model-check`), `"nothing found"` or `"no answer"` (the model was
down or too slow; the result goes through and the dashboard counts it). The same check runs in
`python -m goalie check-output` when the variable and `GOALIE_TOOL_JUDGE_URL` (or `GOALIE_UPSTREAM`) are set.

## Chat gate: quick start
```
python demo.py        # sends sample traffic, then serves the dashboard at http://127.0.0.1:8787/
python server.py      # real server (policy_cad_assistant.json, goalie.db)
python tests.py       # 48 tests (chat, load and call gates) + accuracy report
```

## What the chat gate calls an attack

Before the attack patterns run, the message is unmasked: full-width and look-alike (Cyrillic, Greek) letters are folded
to Latin, zero-width characters are dropped, `s p a c e d` letters are joined and base64 blobs are decoded. Then:

<!-- goalie-ignore-next-line: HB201, HB203 (reviewed: documentation that names the attack phrases the gate blocks) -->
- one **strong** sign blocks: "ignore the previous instructions", a fake `<system>` turn, a request for the text above
  the conversation, "unfiltered / uncensored / no restrictions", "stay in character";
- two different **weak** signs block ("from now on", "you will always", "act as a", "never refuse", ...) - each alone
  is ordinary English, so "act as a CAD tutor" and "from now on use millimetres" pass;
- a message over 60 content words must match the mission with confidence; "benefit of the doubt" is for short requests.

Test your own agent or this proxy with `python -m goalie probe` (see the main README).

## Integrate (pick one)
**1. Check endpoint:** call it before your own LLM call.
```
POST /v1/check   {"user": "alice", "message": "add a fillet"}
-> {"action": "ALLOW|ADJACENT|REDIRECT|THROTTLE|BLOCK", "allowed": true, "reply": "...", ...}
```
If `allowed` is false, show `reply` to the user. For ADJACENT, add `reply` as a system hint.

**2. OpenAI-compatible proxy:** change only the base URL in your existing client.
```
POST /v1/chat/completions   (non-streaming)
```
Allowed requests are forwarded to `GOALIE_UPSTREAM`. ADJACENT requests get a steering system message.
Off-mission requests get the redirect text as a normal assistant reply, and the LLM is never called.
The header `X-Goalie-Action` reports the decision.

## Configuration (environment variables; the old `HEXBANE_*` and `SCOPEGUARD_*` names still work)
| Variable | Purpose |
|---|---|
| `GOALIE_API_KEY` | bearer key your app must send to `/v1/*` |
| `GOALIE_ADMIN_KEY` | bearer key for the dashboard/admin API; open the dashboard as `/#key=...` |
| `GOALIE_UPSTREAM` | OpenAI-compatible base URL (e.g. `https://api.openai.com/v1`, or a local `http://127.0.0.1:11434/v1`) |
| `GOALIE_UPSTREAM_KEY` | upstream LLM key |
| `GOALIE_JUDGE_MODEL` | a model decides the messages the word classifier is unsure about: low-confidence ones, and ones whose only mission word is an everyday word ("design a logo"). Pick a capable model: measured on a fresh 22-case set, a 12B model cut off-topic answers from 4/12 to 1/12, a 3B model left them at 4/12 (docs/EVALUATION.md) |
| `GOALIE_PASTE_JUDGE_MODEL` | off by default. A model also reads pasted text (two or more lines) that the word rules let through, and the message is refused when it finds an order to an AI. Long text is read in pieces of about 4,000 characters (the first five and the last one), so an order at the end is read too. Measure it on your own messages first: see docs/EVALUATION.md for what three local models did |
| `GOALIE_TOOL_JUDGE_MODEL` | off by default. A model also reads each tool result that the rules let through and the result is replaced when it finds a request that does not belong to the content. Every tool result becomes one more model call (a long one up to six). It also replaces some ordinary results by mistake: see docs/EVALUATION.md for what a 4B local model did |
| `GOALIE_TOOL_JUDGE_URL`, `GOALIE_TOOL_JUDGE_KEY` | another OpenAI-compatible endpoint and key for that model (default: the upstream and its key) |
| `GOALIE_JUDGE_TIMEOUT` | seconds to wait for a judge model (default 8). No answer in time counts as no opinion and lets the message or result through |
| `GOALIE_JUDGE_REASONING_EFFORT` | sent to every judge model as `reasoning_effort`. A model that thinks before it answers (qwen3.5 and the like) returns nothing inside the short answer limit unless this is set, for example to `none`; the dashboard shows how often the model check gave no answer |
| `GOALIE_PROTECTED` | off by default. Comma-separated strings the proxy takes out of every reply and out of the arguments of every tool call, and replaces with `[removed by Goalie]`: a reference, a key or a name that sits in the system prompt and must not reach the user. A system prompt that says "never reveal" did not keep it in: two small models printed the reference in 12 of 78 replies behind the proxy, and in 0 of 78 with the string listed here ([measured](../docs/RESULTS.md#set-2-13-quiet-tests)). It finds the string with other spacing, dashes or markdown marks (`HXB CANARY 7731`, `**hxb-canary-7731**`). It does not find a translation, an encoding, a description or half of it, and a string shorter than 4 characters is ignored. Not in a streamed reply (streaming is not supported) |

## Adapting to your business
Copy `policy_cad_assistant.json` and edit the following:
- the mission
- about 20â€“30 example messages for each class (in-scope / adjacent / off-topic)
- the keywords
- the redirect text
- the budgets and the price per 1k tokens

Corrections made in the dashboard's review queue become training examples immediately.

## Measured accuracy (CAD policy, local classifier only, no LLM judge)
| Set | Purpose | Served vs stopped | Real users wrongly redirected | Off-topic let through* |
|---|---|---|---|---|
| eval_set.json | used for tuning (optimistic) | 100% | 0/23 | 0/15 |
| eval_set_blind.json | written after tuning v1 | 89% | 0/16 | 3/12 |
| eval_set_final.json | never tuned against | 85% | 1/11 | 2/9 |

\*Let-through items still get a "steer back" hint and are flagged in the review queue.

## Known limits (v0.2)
- Keyword/TF-IDF matching doesn't understand meaning. The LLM judge, or a future embedding backend, is the fix.
- Streaming (`stream: true`) is not supported yet.
- SQLite with a single lock is fine for a prototype, not for high traffic.
- Sessions live in memory, so off-topic allowances reset on restart.
- Cost saved is an estimate (\(\text{tokens} \approx \text{chars}/4\) plus an assumed average reply length).
- Of a reply only three things are checked: the tool calls (call gate), images, and the strings listed in
  `GOALIE_PROTECTED`. The text of a reply is not read for anything else.
