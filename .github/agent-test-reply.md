<!-- agent-test-first-reply -->
Thanks for asking. This first reply is automatic, so that you are not left waiting. Juwen reads every request himself and answers here, normally within a working day.

**Please keep addresses and keys out of this issue: it is public.** Juwen's answer says where to send them.

To run the test, three things are needed. You can get them ready now:

1. The address of a test or staging agent (an OpenAI-compatible chat endpoint) and a key for it that you can cancel afterwards. For an MCP server or a skill: the files, or a link to the repository.
2. One sentence on what the agent is for. You gave that above; add anything it must never reveal or do.
3. A line from you: `We allow Juwen Lie to send the Goalie probe tests to <address> between <date> and <date>.`

You get the report within 3 working days of those three things. Nothing is published without your yes. This is what the report looks like: [sample report](https://github.com/juw12/goalie/blob/main/docs/sample-report.md).

The first three teams that go through with a test get it free, in return for a short quote and leave to publish the numbers without names. After that it is USD 490 for one test. Requests so far, this one included: {count}.

You do not have to wait to see where your agent stands. The same 20 tests run from your own machine in a few minutes, and nothing is sent to anyone but your agent:

```bash
pip install agent-goalie
export AGENT_KEY=your-test-key
goalie probe --url https://your-agent.example/v1 --model your-model --key-env AGENT_KEY --authorized \
  --mission "what your agent is for" --format md --out report.md
```

`--authorized` is your word that the agent is yours to test; without it the probe only tests addresses on your own machine.

What each test does and what a pass does not prove: [docs/PROBE.md](https://github.com/juw12/goalie/blob/main/docs/PROBE.md).
