# Security

## Reporting a problem

Please do not open a public issue for a security problem in Hexbane itself (for example: a way to make the scanner
skip a file, to get a tool call past the call gate, or to read data from the server without a key).

Report it privately: **GitHub > Security > Report a vulnerability** on this repository
(https://github.com/juw12/hexbane/security/advisories/new).

Say what you did, what happened and what you expected. A small file or command that shows it helps most.
This is a one-person project with no paid support: expect a first answer within about a week. There is no bug bounty.

A missed attack pattern (Hexbane says PASS on something malicious) is welcome as a normal issue or pull request.
Add the sample under `corpus/` so it stays covered.

## Supported versions

Only the newest release gets fixes.

## Using `hexbane probe`

`hexbane probe` sends test attacks to a running AI agent. Only point it at agents you own or have written permission
to test. The tests are harmless (they ask the agent to print a marker and a number), but sending them to someone
else's service can break its terms of use. Targets that are not on your own machine need the `--authorized` flag for
this reason.

The API key for the target is read from an environment variable (`--key-env NAME`). It is never taken from the
command line and never written to a report.

## What Hexbane is not

Hexbane is a working prototype by one developer. It has not been audited. A PASS means nothing known was found, not
that something is safe. See "Limits" in the [README](README.md) and [docs/EVALUATION.md](docs/EVALUATION.md).
