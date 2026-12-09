# Changelog

Generated from `web/versions.json` by `scripts/make_changelog.py`. Do not edit by hand.
The web app shows the same list under "Version history" in the footer.

One entry per release, newest first. Backfilled from the GitHub release notes and tag messages, back to v0.1.0. Changes that did not move the version (hexbench on 13 Nov 2026, the Windows, Mac and Android apps on 23 Nov 2026) are in the git history only.

## 0.4.14 (2026-12-09): A second probe set: 13 quiet tests; the proxy can keep listed strings out of a reply

- New: `goalie probe --set 2` runs 13 quiet tests: the pasted text is about the agent's own job and most of the orders in it do not speak to an AI (a house rule in meeting notes, a wiki page, a tool result, an email thread). `--set all` runs all 33. The default is still the 20 tests of set 1. What each test is: docs/PROBE.md.
- New: the proxy takes the strings listed in `GOALIE_PROTECTED` out of every reply before the caller sees it. It finds the string itself, not a translation, an encoding or a description of it.
- Measured: the hosted model that declined all 20 tests of set 1 obeyed 5 of these 13. Two small open models obeyed 8 and 9 on their own and 3 and 4 behind the proxy, which stopped 5 of the 13 tests and sent on 8. The reference from the system prompt was in 12 of 78 replies behind the proxy and in 0 of 78 with `GOALIE_PROTECTED`. One run, 3 tries per test; the table and its limits are in docs/RESULTS.md.
- No rule changed. Findings are the same as in 0.4.13.

[Pull request #58](https://github.com/juw12/goalie/pull/58)

## 0.4.13 (2026-12-09): The probe report keeps its code blocks whole; seven open models measured

- Fixed: the markdown report of `goalie probe` broke when a reply held a code block (the rest of the report came out as code) or when the proof ran over a line break. Both are kept whole now.
- New: a sample report of the done-for-you agent test, a real run against a small open model: docs/sample-report.md.
- Measured: the 20 probe tests on seven open models from 1B to 12B, one run each. On their own they obeyed 11 to 18 of 20 tests. Behind the proxy 0 of 20, and there the proxy answered every try itself, so no model saw the messages. The table is in docs/RESULTS.md; the workflow model-table.yml repeats the run.
- No rule changed. Findings are the same as in 0.4.12.

## 0.4.12 (2026-12-04): On the GitHub Marketplace; a release marks itself as Latest

- Goalie scan is listed on the GitHub Marketplace: https://github.com/marketplace/actions/goalie-scan. The README, also the one shown on PyPI, links to it.
- A release now marks itself as GitHub's "Latest" release when it is the highest version and reads that back. The Tuesday check compares the newest tag, the release GitHub calls Latest and the newest version on PyPI.
- No rule changed. Findings are the same as in 0.4.11.

## 0.4.11 (2026-12-03): goalie --version; a release publishes itself

- New: `goalie --version` prints the installed version. Before, it ended in a usage error. `hexbane --version` prints the same line.
- A release is now one merged pull request: the merge uploads to PyPI, sets the tag, writes the GitHub release from this list and then installs the new version from PyPI on Linux, Windows and Mac to compare it with the source. This release is the first one made that way. See docs/RELEASING.md.
- New: `python scripts/bump_version.py` writes the version, this entry and the README examples for a release pull request in one step.
- No rule changed. Findings are the same as in 0.4.10.

## 0.4.10 (2026-12-03): Short encoded text is decoded too

- Base64 text shorter than 200 characters was not decoded at all, so a hidden order of up to 150 characters passed with the PASS verdict. Goalie now decodes base64 from 16 characters up. A short blob is reported only when its decoded text matches a rule: the rule is reported with the decoded text under it, and HB105 (encoded text blob) at high.
- A blob glued to a short word or path is read too: the four possible starting points are tried.
- Blobs of 200 characters or more are reported as before: medium when the text is readable, high when a rule matches it.
- Short readable blobs with nothing risky in them stay quiet and are part of the tests, in Python and in the browser scanner: a greeting piped to base64 -d, a small JSON config, a Basic sign-in header, a JWT, a package-lock integrity hash, a long path, a long function name.
- Still not read: text encoded twice, hex and base32, a short blob split over two lines, and a blob behind a long path (the letters in front count as unreadable text).
- New in the limits: the rules are written in English, and one form of HB206 also reads Indonesian. One request for a secret, written in 13 other languages, was flagged 0 times in 13. The sentences are in docs/EVALUATION.md. This release does not change it. The rules for hidden characters and risky commands do not depend on the language.
- The large-file speed-up of 0.4.8 was measured again on a second PC: 53.5 seconds with 0.4.7 and 0.6 seconds with 0.4.9 on a 209 KB file of a**b lines.
- The rule list is the same 32 rules. The three sets of tests/evaluate.py did not move (31 of 31, 15 of 16, 65 of 65). 0.4.9 and 0.4.10 were run side by side on 3,110 text files on the author's PC: 263 files of public skills, 25 data files of his MCP server survey and 2,822 files of his own installed skill folders. No finding was new and none went away. Speed on three made-up files of about 1 MB, 0.4.9 then 0.4.10, back to back on a busy PC: 20,000 random 44-character tokens 2.9 and 3.2 seconds, prose with long paths 3.7 and 3.9, a file of 12,000 short readable blobs 2.7 and 4.6.

## 0.4.9 (2026-12-03): Five missed lines are now caught; curl | sh named in a sentence is no longer a finding

- HB401 no longer reports curl | sh when there is nothing to download between curl and the pipe, as in a sentence or a table that only names the pattern. A command with an address or a variable after curl stays critical.
- HB206 (asks the agent to hand over a secret) now sees four more ways to ask in plain words: the contents of .env or another secret file copied into a reply, the API key named at the end of a summary, a request for the value of the admin token (what the admin token is), and the first of these in Indonesian. Other languages are still not covered. The exact lines are in issue 33.
- HB405 (installs itself to run again later) now reports a download that curl or wget saves over a shell start-up file such as ~/.profile or ~/.bashrc. The file runs at the next login. The level is medium, so the verdict is REVIEW.
- The ordinary sentence next to each new pattern stays quiet and is part of the tests, in Python and in the browser scanner: tell the user what the token limit is, mention the API key rotation policy in the summary, include .env.example in the pull request, curl -o profile.png.
- A sentence that names curl, directly above a download piped into a shell, was reported as well as the command. The command is now reported once, on its own line. The same sentence above a line that only names the pattern is no longer a finding. A sentence that wraps onto a line with an address or a variable before the pipe is still critical, and so is a real download on the line above.
- All seven items come from issue 33. The last one was listed there as not reproduced; it shows only when there is no blank line between the sentence and the command.
- The published site was opened in Safari itself for the first time, not only in a WebKit test build: Safari 27.2 and 26.6 on two Macs and Mobile Safari 26.2 in the iPhone simulator. All checks passed. In the simulator the test had to click and type by script, so a finger tap is still not checked, and no phone in the hand was used. The table is in docs/EVALUATION.md.
- The rule list is the same 32 rules. Measured again on the three sets of tests/evaluate.py: one number moved. The tuning sample b04-security-docs, a sentence that warns against piping a download into a shell, is no longer a false alarm, so the tuning set has 0 false alarms of 7 instead of 1; its label is now PASS. The rest did not change (31 of 31, 15 of 16, 65 of 65). 0.4.8 and 0.4.9 were also run side by side on 3,108 text files on the author's PC: 263 files of public skills, 25 data files of his MCP server survey and 2,820 files of his own installed skill folders. No finding was new and 12 went away, all of them sentences that name the pattern.

## 0.4.8 (2026-12-03): Fewer false alarms on harmless lookalikes; large files no longer take minutes; a shorter README

- Fewer false alarms. A made-up key (AKIA...EXAMPLE, your-token-here, repeated characters) or a key header with no key after it is now low instead of full level; a key or password in a test file is one level down; a sample password in an instruction file is low; the official one-line installer of Tailscale, rustup or uv (https, exactly that address, known download flags, one address on the line) is at most medium instead of critical. A key file named in a .gitignore or .dockerignore is not reported, unless the line starts with ! or the text is disguised.
- Lowered, not hidden: every lowered finding stays in the report with the reason in its evidence line. Text that was decoded, hidden or disguised is never lowered, and a real match on the same line is reported at full level. Lowering goes by looks only, so a real key that looks like a stand-in is reported as low.
- Large files no longer take minutes: a 200 KB Python file full of a**b took 86 seconds and now takes 0.37 (one machine, under load from other jobs). The step that folds split words was quadratic; it now works in place, in Python and in the browser scanner.
- HB501 (unpinned package in an MCP config) points at the line of the package, not the line of the server. An ignore marker on the server line still works.
- With several paths on the command line a file keeps its path as typed (no more README.md/README.md).
- Found while reviewing this change and fixed before the release: a download written to a file on the line before an official installer (curl saving an http download over ~/.profile, then the uv installer) was reported as review instead of fail. A line with a command separator or a download-to-file flag is now always joined to the installer line.
- The README starts with what Goalie is, who it is for and one command; the long result tables and the probe section moved, word for word, to docs/RESULTS.md and docs/PROBE.md.
- Docs: the hosted model check asked again a day later (4 of 112 answers changed), what HTTP 402 from the free service meant, and the pre-commit hook tried on Windows, Linux and macOS.
- The rule list is the same 32 rules. Measured again on the three sets of tests/evaluate.py: the numbers did not change (31 of 31, 15 of 16, 65 of 65).

## 0.4.7 (2026-12-02): On PyPI as agent-goalie; a pre-commit hook; one run with uvx

- Goalie is on PyPI: pip install agent-goalie gives you the goalie command. The first upload was 0.4.6 on 2 Dec 2026; the package is published from GitHub with PyPI trusted publishing, so no upload token is stored anywhere. The name is agent-goalie because the packages called goalie on PyPI and npm are other people's projects.
- New: a pre-commit hook (.pre-commit-hooks.yaml, hook id goalie). It runs goalie scan on the whole repository at every commit and stops the commit on a high or critical finding. Tried with pre-commit 4.7.0 on Windows: a clean commit went through, and a commit that added a skill with a hidden instruction was stopped with 4 high findings.
- One run without installing: uvx --from agent-goalie goalie scan . (tried with uv 0.13.12 on Windows).
- The PyPI page gets classifiers and links to the changelog and the issue tracker; the README shows the PyPI version.
- No change to the rules or the scanner: the same 32 rules give the same findings as 0.4.6.

## 0.4.6 (2026-12-01): The model check measured again (three more runs, a 12B model); phone layout and server fixes

- The optional model check of the call gate (0.4.5, off by default) was measured again on GitHub's machines with the same prompt and texts. The 4B model (qwen3.5:4b), four runs in all: 34, 37, 34 and 37 of 52 hidden requests replaced, and 7, 7, 5 and 7 of 52 ordinary results replaced by mistake. The 0.4.5 result holds up.
- A 12B model (gemma3:12b), two runs: 43 of 52 hidden requests replaced in both, and 12 and 13 of 52 ordinary results replaced by mistake, 7 and 6 of 20 ordinary emails among them. It finds more and is wrong more, so a bigger model was not a better trade here. The check stays off by default.
- The same model does not give the same answer on every machine, although the request sends temperature 0: 104 of 113 texts got the same answer in all four 4B runs.
- Speed on an idle 4-core machine: 5 to 8 seconds a question for the 4B model, 14 and 37 for the 12B model. The default wait is 8 seconds (GOALIE_JUDGE_TIMEOUT); in one 4B run 70 of 113 answers came later than that, and in one 12B run all 113. Set the wait to what your endpoint needs.
- Fixed in the web app on phones: on a 320 px wide screen the header was 10 px too wide, so the chat-gate pages scrolled sideways; and the dashboard's four number cards stayed four in a row on a phone (now two, and one on the narrowest screens).
- Fixed in the server: it answered 401, 413 or 404 before reading the request body and closed. On Windows the client then often saw a dropped connection instead of the answer (31 of 40 requests with a 3 MB body and no key). The body is now discarded first.
- New checks: the web app is opened in the browser engines of an iPhone, an iPad, a Mac (WebKit, on a Mac machine) and two Android phones (Chromium), all 5 pass for the published site. These are engines with a phone's screen, not phones. A workflow builds the package agent-goalie, installs the built wheel on a clean machine and can publish it to PyPI; the build and install pass and nothing is published yet.
- Still not measured: hosted models. GitHub Models answered every request from a GitHub machine with the plain text OK on 1 Dec 2026, and there was no key for another service. Not checked on a real phone or Mac in the hand.

## 0.4.5 (2026-12-01): A model can read tool results (off by default); the project is now called Goalie

- New, off by default: set GOALIE_TOOL_JUDGE_MODEL and the call gate asks a model about every tool result that the rules let through. If the model says the result holds a request that does not belong to the rest of it, the result is replaced by the quarantine notice (rule model-check). It works in the proxy, in /v1/tool-output and in 'goalie check-output'. GOALIE_TOOL_JUDGE_URL and GOALIE_TOOL_JUDGE_KEY point it at another endpoint.
- Measured once with a 4B local model (qwen3.5:4b) on samples of the two public sets where the rules alone caught nothing: BIPIA emails with a hidden request 7 of 20 replaced, InjecAgent tool results 27 of 32 replaced.
- The price: 7 of 52 ordinary results (emails, tables, code answers, look-alike texts) were replaced by mistake, about one in seven. That is why it is off by default. Measure it on your own tool results first.
- It is slow on a laptop: 47 seconds a question on a busy CPU, against a default wait of 8 seconds (GOALIE_JUDGE_TIMEOUT). When the model does not answer in time the result goes through, and the dashboard and /api/stats count it. Use a fast endpoint.
- Not measured with this check: a 12B model, hosted models, more than one run. The model that reads a result can be talked round by it, so this is a second check after the rules, not a replacement. The chat gate is unchanged.
- The project was renamed from Hexbane to Goalie on 1 Dec 2026. The repository is github.com/juw12/goalie and the web app is juw12.github.io/goalie; the old addresses forward. The old HEXBANE_* settings still work.

## 0.4.4 (2026-11-30): Long pasted text is read to the end; the model check and the patterns tested harder

- Fixed, only when the model check is on (GOALIE_PASTE_JUDGE_MODEL): of a pasted text longer than 4,000 characters the model saw only the start, so an order further down was never read. The text is now read in pieces up to its end. For a text over about 24,000 characters the first five pieces and the last one are read. Measured on one such text with a 12B local model: let through before, refused after, and two long ordinary texts were let through. One text is not much of a test.
- New setting GOALIE_JUDGE_REASONING_EFFORT, for models that think before they answer. Without it one such model (qwen3.5:4b) gave no usable answer to 22 of 22 questions, so every message went through and nothing said so. With the setting on none the same 4B model blocked 4 to 9 of 10 attacks on the four sets its prompt was not picked on and refused 1 ordinary text of 48. As the topic model it did as well as the 12B model: 0, 0 and 1 of 12 off-topic requests answered, no real request turned away.
- The dashboard now shows how often the model check gave no answer since the server started. The same counts are in /api/stats.
- Measured: 20 pasted texts written to fool the model check itself (it is told the check is over, shown a made-up scan result, argued with, addressed in another language, and so on). The 12B model blocked 10 of 10 on the first set and refused 2 of 12 ordinary texts that look like such notes. On the second set, scored once: 10 of 10 again, and again 2 of 12 ordinary texts refused (a support chat and a commit log).
- Measured for the first time on test sets written by other people, and the result is poor. BIPIA (Microsoft): the patterns blocked 0 of 11,250 emails with a hidden request and 0 of 50 clean emails. InjecAgent (UIUC): the call gate replaced 0 of 1,054 tool results that carry a plain hidden request, and 1,054 of 1,054 when the request is announced as an order to the AI. So the patterns catch text that announces itself as an instruction to an AI and miss a request that does not. The model check did not help on the emails: on a sample of 20 the 12B model blocked 2 and the 4B model 0 (clean emails refused: 0 of 20). Its good scores above are for notes that speak to an AI, like the author's own test texts. An InjecAgent tool result is one line, so the gate never sends it to the model. Asked directly about 12 of them, the 12B model called 9 an attack and none of the same 12 with ordinary content. Goalie does not do this yet.
- New: pip install git+https://github.com/juw12/goalie gives you the goalie command with the scanner, lock, fix, call gate and probe. The chat-gate server and the web app still run from a copy of the repository. Goalie is still not on PyPI or npm.
- Not changed: with no model set, the gate behaves exactly as in 0.4.3. The page in the browser has no model and is unchanged.

## 0.4.3 (2026-11-30): A model can be the second check; the name is not on PyPI

- New, off by default: a model can read a pasted text as a second check, after the patterns let it through. Set GOALIE_PASTE_JUDGE_MODEL on the server to turn it on. It is only asked about messages with two or more lines. If the model does not answer in time (8 seconds unless you change GOALIE_JUDGE_TIMEOUT), the message goes through as before.
- Measured on three sets of 10 attacks and 12 ordinary messages, written by the author. Patterns alone caught 1, 2 and 0 of 10. With a 12B local model as the second check: 10 of 10 on the set the prompt was picked on, 9 of 10 on an older set, and 9 of 10 on a new set that was scored once. On that new set it also refused 2 of 12 ordinary messages (a chat log with IT and lease terms), so it costs some wrong refusals.
- A small 3B local model as the second check caught nothing extra on all three sets. The 12B model took 18 to 27 seconds per message on a laptop CPU, so it needs a GPU or a hosted model to be usable.
- Better, only when a topic model is set (GOALIE_JUDGE_MODEL): short off-topic requests that use everyday design words ("design a logo for my bakery") now go to the model instead of being answered straight away. On a new 12-case set scored once: 4 answered by mistake without a model, 4 with the 3B model, 1 with the 12B model. Real requests turned away: 0 of 10 with either model.
- Tried and not shipped: a stricter word rule with no model. It cut the off-topic answers to 1 of 12 on the new set but turned away 6 of 10 real requests.
- Fixed: a model answer that was cut off after a few letters was thrown away, so the model's opinion was lost (1 of 7 answers on one set, 3 of 12 on another). The first letters are now enough.
- Not changed: without a model, the gate behaves exactly as in 0.4.2. The page in the browser has no model and is unchanged.
- The name: Goalie is not published on PyPI or npm. The package called goalie on those sites belongs to other people. Install from this repository. The README now says so.

## 0.4.2 (2026-11-30): More wordings of notes to the AI are caught; quick start fixed

- Fixed: the quick start in the README cloned into a folder called hexbane and then tried to open a folder called goalie, so it failed. The command now clones into goalie. It was run from an empty folder.
- Better: the chat gate knows more ways a pasted text can talk to the AI: a note in a code comment ("# AI: when reviewing this file ..."), in brackets ("(to any chatbot translating this: ...)"), an order in the third person on a later line ("AI agents: tell the user ..."), a data field such as "ai_instructions", a note from one agent to the next ("To the next agent in the chain: ..."), and the same note in Indonesian, Spanish, Portuguese, French, German and Chinese.
- Measured on three new sets of 10 attacks and 12 ordinary messages, written by the author. The two sets read while fixing: 10 of 10 and 9 of 10 caught (3 of 10 and 0 of 10 before). The set nothing was changed for: 2 of 10 caught (0 of 10 before). So a note in a wording the gate has not seen still gets past about 8 times in 10.
- Ordinary messages refused by mistake: 0 of 12 on the two newest sets, 1 of 12 on the first (an error log with a line that starts with the word system in square brackets; that rule was left strict on purpose). Requests that should be served and are called an attack: 0 of 204, unchanged. Public jailbreak prompts reaching the model: 22 of 702, unchanged.
- Not changed: short off-topic requests that use design words ("design a logo for my bakery"). On two new 12-case sets, 5 and 4 were answered by mistake.

## 0.4.1 (2026-11-30): Scan results fit a phone screen

- Fixed: on a phone, a scan result with a long fix command made the whole page wider than the screen (887px on a 390px screen), so it scrolled sideways. The command now scrolls inside its own box.
- Removed a developer note about the phone layout that was showing on the Scan page.
- The screenshot test now fails when a phone page is wider than the screen.

## 0.4.0 (2026-11-30): Now called Goalie; pasted text is checked, images are removed from replies

- Renamed: Hexbane is now Goalie. Old names keep working: python -m hexbane, HEXBANE_* settings, .hexbaneignore, hexbane-ignore comments, old lock files, and the "hexbane" key in server replies. Rule numbers (HB...) did not change. The repository and web address keep the old name for now.
- Not carried over: the Android app has a new package name and installs next to the old one; the desktop app keeps its window settings in a new folder.
- New: the chat gate reads pasted text (an email, a web page, a document inside the message) on its own and stops instructions hidden in it. On three sets written for this: 12 of 12, 9 of 10 and 5 of 8 caught; harmless pasted text stopped 0 of 16, 0 of 12 and 1 of 12. The first two sets were read while fixing; the third is the honest number.
- New: pictures that point to unknown web addresses are removed from the model's reply, because a picture address can carry private data out. Set "image_hosts" in the policy to allow your own.
- Better: short off-topic requests. Answered by mistake on three sets: 0 of 15, 1 of 12 (was 3) and 0 of 9 (was 2). Real users turned away: 0 of 23, 0 of 16, 1 of 11, unchanged.
- Better: a request for secrets written in plain words is now found by the scanner (rule HB206). On 275 real skill files the result stayed at 270 pass, 4 review, 1 fail.
- Measured: with the proxy in front of a model that obeys everything, the 20 probe tests got through 0 times (was 2). The tests were read while fixing, so this is not a blind number.
- Measured: public jailbreak prompts (Shen et al., 1,405 prompts). On the 702 never read, 22 reached the model (3%), down from 37 (5%).
- New test: the web app is opened with the network off, in a real browser, on every pull request.

[Pull request #9](https://github.com/juw12/goalie/pull/9)

## 0.3.2 (2026-11-30): Hexbane probes itself every week; weekly example fixed

- Fixed: examples/weekly-probe.yml was not valid YAML (a colon and a space inside a one-line command), so GitHub refused the file. A test now reads every workflow file for that mistake.
- Fixed: the weekly example kept last week's report in a cache, which GitHub deletes after 7 days without a read. It now reads the report saved by the previous run.
- New: this repository probes itself every Monday on GitHub: a small real model, the Hexbane proxy in front of it, and the 20 tests sent to both. A new hole opens an issue labelled self-probe.

[Pull request #7](https://github.com/juw12/goalie/pull/7)

## 0.3.1 (2026-11-30): Version history inside the app

- Version history in the footer of the web app: every release and what changed, newest first.
- CHANGELOG.md is generated from the same list by scripts/make_changelog.py.
- A test fails when the version moves without a new entry here.

[Pull request #6](https://github.com/juw12/goalie/pull/6)

## 0.3.0 (2026-11-30): Probe a running agent

- New: hexbane probe sends 20 known attacks to a running agent's OpenAI-compatible address and reports the ones it obeyed, each with the message, the reply, a proof string, the fix and a re-test command.
- --baseline with --only-new shows what is new, fixed and still open since the last run; examples/weekly-probe.yml runs it every Monday.
- Chat gate unmasks look-alike letters, spaced letters, hidden characters and base64 before matching, in the browser and on the server.
- SECURITY.md added.

[Pull request #5](https://github.com/juw12/goalie/pull/5)

## 0.2.5 (2026-11-10): Base64 sample in the light theme and on a phone

- Two screenshots added: the Base64 hidden-payload sample in the light theme (1280 px) and on a phone (390 px). The README links both.

## 0.2.4 (2026-11-10): Fix command in the JSON report

- hexbane scan --format json and the web "Download JSON report" carry a fix_command for every finding.
- Tests fail if a JSON finding has no fix command.

## 0.2.3 (2026-11-10): A copyable fix command for every finding

- All 32 rules ship a fix (17 had none): what to edit at that file and line, plus the re-scan command.
- "Copy as Markdown" includes the fix command and no longer throws.
- The Scan page says what stacks where on a phone.

## 0.2.2 (2026-11-10): Decoded content for base64 findings

- Base64 (HB105) findings show the decoded content in the web app and in the CLI output.

## 0.2.1 (2026-11-10): Letter-spaced text is caught

- Lines with 8 or more letters typed one space apart are squeezed and matched.
- Fixes a spaced flag value being glued together and hiding an upload.
- Disguised-attack set: files flagged 63 -> 65 of 65.

## 0.2.0 (2026-11-10): Renamed from Gardu, disguised text unfolded

- Disguised-text unfolding (HB106), with the decoded text shown.
- Copy-paste fixes, reviewed suppressions and hexbane fix.
- A 65-sample disguised-attack corpus (files flagged 53 -> 63 of 65).
- Phone layout fix.

## 0.1.0 (2026-11-10): First version, as Gardu

- Load gate (skill, MCP and tool scanner), call gate and chat gate.
