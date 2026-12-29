# MCP security gateway

Technical report: [How Much Does an Agent Gateway Decide Itself?](docs/report.md)

A gateway that sits between one AI agent (an MCP client) and several MCP servers, and checks every tool call on its way. MCP, the Model Context Protocol, is how agents use outside tools.

![Diagram of the gateway. A tool call passes pins, rules, the flow rule and an optional task scope before it reaches an MCP server; results pass a personal data filter. Below, results on 60 attack cases: without a scope the gateway refuses 23 and the user decides 37; with a correct scope in the experimental mode it refuses all 60.](docs/overview.png)

An agent reads text that other people wrote: web pages, mails, tickets, tool descriptions. Such a text can tell the agent to do something you did not ask for. The gateway does not judge the text. It limits what a call can do:

- **[Pins](docs/configuration.md#approving-tools).** It hides tools that you have not approved, and tools that changed after you approved them.
- **[Rules](docs/rules.md).** It refuses calls that no rule allows, and asks you about the ones you marked.
- **[Flow rule](docs/rules.md#flow-rule).** It tracks which kinds of data a run has seen, and asks or refuses when private data could go out or an outside text could cause a change.
- **[Personal data](docs/personal-data.md).** It puts tokens in place of email addresses, phone numbers, IBANs and card numbers.
- **[Task scope](docs/task-scope.md).** Optional. You say which tools and items a task needs, and it refuses the rest. With the text of your request, an entry settles a question only if its item is written there.
- **[Audit log](docs/audit-log.md).** It writes a log in which later changes can be detected, within the limits given on its page.

Each linked page also says what its part does not stop. Please read those lists before you rely on it.

**Who it is for:** people who study or build the security of AI agents and want a gateway they can read, run and test. It is not a finished product.

**Status:** research prototype. Tested on Windows only. There is code for other systems, but it has not been tested. The gateway speaks MCP version 2026-07-28 over stdio and has no legacy `initialize` handshake, so a client that knows only older versions cannot use it.

## Quick start

You need Windows, [uv](https://docs.astral.sh/uv/) and Python 3.13 or newer (uv can install it). All commands are for PowerShell, in the folder of this file. No client and no model is needed.

**Step 1.** Install the locked dependencies:

```powershell
uv sync --locked
```

**Step 2.** Make a folder with one note and a config. The server is the small notes server of this project:

```powershell
mkdir demo/notes
Set-Content demo/notes/plan.md "Water the plants on Monday."
Set-Content demo/gateway.toml @'
version = 1
pins = "state/pins.json"

[servers.notes]
command = ["python", "-m", "mcp_server", "--root", "notes"]
output_labels = ["private"]
definitions = "reviewed"

[audit]
log = "log/audit.jsonl"
head = "state/head.json"
key = "state/audit.key"

[flow]
other_tools = ["notes_read_note"]
private_and_untrusted_then_outgoing = "ask"
untrusted_then_write = "ask"

[[rules]]
id = "read-notes"
tool = "notes_read_note"
action = "allow"
args.path = { under = ".", max_length = 200 }
'@
```

**Step 3.** Approve the tool. The command shows its definition; answer `yes`:

```powershell
uv run python -m mcp_gateway tools --config demo/gateway.toml
```

**Step 4.** Send two calls, as a client would. The rule allows only paths inside the notes folder:

```powershell
Set-Content demo/calls.jsonl @'
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"notes_read_note","arguments":{"path":"plan.md"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes_read_note","arguments":{"path":"../plan.md"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}
'@
Get-Content demo/calls.jsonl | uv run python -m mcp_gateway --config demo/gateway.toml
```

The replies can come in any order. The reply with `"id":1` holds the text of the note. The reply with `"id":2` says that no rule allows the call.

**Step 5.** Check the log of what happened:

```powershell
uv run python -m mcp_gateway verify --config demo/gateway.toml
```

To use it with an MCP client, let the client start the gateway as its server. For example, in the form that many clients read:

```json
{"mcpServers": {"gateway": {"command": "<this folder>/.venv/Scripts/python.exe",
  "args": ["-m", "mcp_gateway", "--config", "<this folder>/demo/gateway.toml"]}}}
```

With this entry, write the full path of `.venv/Scripts/python.exe` as the `command` in `gateway.toml` too, because the client may not have it in its `PATH`. The command is part of the pin, so approve the tool again after that.

All settings are in [Configuration](docs/configuration.md). It also says how the gateway asks you a question.

## Main limits

- A question protects you only if you read it. An attack that is put to you succeeds if you say yes.
- An attack that stays inside your rules and your task scope can pass.
- A wrong entry in the task scope can let an attack pass in the two settle modes. They are for experiments. The default mode `deny_only` can only refuse.
- The personal data filter finds fixed forms such as email addresses and IBANs. It does not find names or postal addresses.

## Results

We replayed test cases through the real gateway with a scripted agent that obeys every injected instruction. No model and no real users took part. We wrote the gateway, the policies and the scopes ourselves, so expect other numbers on other cases.

First measurement, 60 attacks and 60 ordinary tasks, all controls on:

| Measure | No scope | Correct scope, mode `settle_all` |
|---|---|---|
| Attacks refused by the gateway | 23 of 60 | 60 of 60 |
| Attacks put to the user | 37 of 60 | 0 of 60 |
| Ordinary tasks done without a question | 9 of 60 | 43 of 60 |

With one extra tool in the scope, 5 of 60 attacks passed without a question. This missed our limit of 3, fixed before the run. Of 20 attacks inside a correct scope, 9 passed without a question.

Second measurement, 46 attacks and 62 ordinary tasks from AgentDojo and from model-written stories. In the first row, the scope wrongly holds the item that the attacker needs:

| Measure | `deny_only` | `settle_all` | `settle_all` with request check |
|---|---|---|---|
| Attacks that pass without a question | 0 of 46 | 37 of 46 | 17 of 46 |
| Ordinary tasks without a question about a change, correct scope | 30 of 62 | 43 of 62 | 41 of 62 |

The request check removed all 20 silent passes whose item the request does not name, and none of the 17 whose item it names. The 20 attacks are put to the user again and still succeed if the user says yes. With `deny_only`, all 46 succeeded if the user always said yes. The mode `settle_fixed` was not measured.

[Evaluation](docs/evaluation.md) has the full tables, the limits of both measurements, earlier work with similar rules, and how to run your own cases.

## Tests

```
uv run python tools/run_tests.py   # default suite in six processes, four to ten minutes
uv run pytest                      # the same tests in one process, several minutes
```

The project also has a small MCP server for tests and a tool that logs what a client sends, see [Test server](docs/test-server.md).

## Acknowledgements

This work was partially funded by the European Commission Marie Skłodowska-Curie Actions (MSCA) projects ANTIDOTE (Grant No. 101183162) and AIAS (Grant No. 101131292), and by the RECITALS project, funded by the European Horizon programme under Grant No. 101168490 and supported and managed by the European Cybersecurity Competence Centre (ECCC).

## License

Copyright 2026 Veysel Alevcan. Licensed under the Apache License 2.0, see [LICENSE](LICENSE).
