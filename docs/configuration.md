# Configuration, tool approval and questions

## Start and configuration

```
uv run python -m mcp_gateway --config <file.toml>
```

```toml
version = 1
pins = "state/pins.json"         # approved tools, outside the log's folder

[servers.notes]
command = ["<this folder>/.venv/Scripts/python.exe", "-m", "mcp_server", "--root", "<notes folder>"]
output_labels = ["private"]      # see docs/rules.md
definitions = "reviewed"         # optional: somebody who can judge them read the tool definitions

[servers.other]
command = ["<program>", "<argument>"]
env = ["OTHER_SERVER_SETTING"]   # names of extra variables to pass on
output_labels = ["untrusted"]    # see docs/rules.md

[audit]                          # required
log = "log/audit.jsonl"
head = "state/head.json"         # copy of the latest hash, outside the log's folder
key = "state/audit.key"          # created on first start, outside the log's folder

[limits]                         # optional
call_timeout = 90

[flow]                           # required, see docs/rules.md
outgoing_tools = ["other_send"]
write_tools = ["other_save"]
lookup_tools = ["other_find"]
other_tools = ["notes_read_note"]
private_and_untrusted_then_outgoing = "ask"
untrusted_then_write = "ask"
untrusted_then_outgoing = "ask"
known_hosts.other_send = { argument = "url", hosts = ["www.example.org"] }

[approval]                       # optional, see below
lifetime = 300

[[rules]]                        # see docs/rules.md
id = "read-notes"
tool = "notes_read_note"
action = "allow"
args.path = { under = ".", max_length = 200 }

[[rules]]
id = "no-private-notes"
tool = "notes_read_note"
action = "deny"
args.path.under = "private"
```

First approve the tools (next section), then start the gateway. Without that it offers no tools.

- Tools are named `<server>_<tool>`, for example `notes_read_note`. A server id has lower-case letters, digits and hyphens.
- Servers start without a shell, in the folder of the config file, with a minimal environment. Unknown config keys are an error.
- If a server is down, its tools are missing and the others keep working. The gateway starts it again, waiting 1 to 60 seconds between tries.
- Cancellation and `input_required` are forwarded. `requestState` is signed and only accepted for the same server, tool and arguments, for 15 minutes.
- Only the `_meta` keys the specification needs are forwarded. Server error output is discarded.
- All servers and their child processes end with the gateway, also when it is killed (Windows job object).

Each check has one place in `Gateway._call` in `gateway.py`: before a call is forwarded and before a result is returned.

| Limit | Default |
|---|---|
| `max_line_bytes`, `max_result_bytes` | 1 MiB, 2 MiB |
| `max_tools`, `max_definition_bytes` (per server) | 128, 256 KiB |
| `max_requests` (open client requests) | 64 |
| `max_pii_values` (values the run can give a token) | 10000 |
| `max_restored_values` (different values put back in one call; at most 1000) | 100 |
| `max_active`, `max_queued` (calls per server) | 4, 32 |
| `start_timeout`, `list_timeout`, `call_timeout` (seconds, waiting included) | 15, 10, 90 |

Not forwarded: progress, log messages, resources, prompts, subscriptions. Some clients refuse tool names with a dot or, with their own prefix added, over 64 characters.

`uv run python tools/measure_latency.py` compares direct calls with calls through the gateway; `--off <control>`, which can be repeated, does the same without that control, and `--values` puts an address on each line of the note. On the development PC the gateway adds about 1.1 ms to a `tools/list` and 2.2 ms to a `tools/call` (medians). Of this, the personal data filter takes about 0.2 ms and 0.5 ms, and about 1.8 ms for a note with 100 addresses. The part of pins, rules and flow is too small to see between runs. The time a user needs to answer is not included.

## Approving tools

```
uv run python -m mcp_gateway tools --config <file.toml>
```

Run this yourself, in a terminal, while the gateway is stopped. It shows the complete definition of each new or changed tool, what changed, and the server's command. Only `yes` approves, one tool at a time. Everything outside plain ASCII is shown as an escape such as `\u202e`, and each line of server text starts with `|`, so a definition cannot hide text or imitate the command. Every text in the definition that is more than one word is shown once more by itself, because the agent reads it and may do what it says. The gateway does not judge the text.

- A pin is a SHA-256 over the server id, its command, the names in `env` and the whole definition, `_meta` included. The exact form is in `pins.py`. Any change, also in key order or `1` to `1.0`, needs a new approval.
- The servers are stopped before the first question, so you approve what was shown and not a later version.
- A new or changed tool is not listed and its calls are refused. The check is made again just before a call is sent, against the last definition from that same server process.
- The pin file has a keyed hash with the audit key, and the log holds the hash of the latest pin file. No file means nothing is approved. A damaged, forged or older file stops the start: delete it and approve again. The same is needed after you start a new log.

What pins do not stop:

- A server that behaves differently with the same definition, or whose program files change.
- A bad tool that you approve. For this reason an approval does not make a definition trusted text, see `definitions` in [Flow rule](rules.md#flow-rule).
- An agent with its own shell under your account. It can run this command, or read the key and forge the files. The terminal check only prevents accidents.
- The pin file, the log and the head put back together to the same older state.

## Asking the user

A call with the decision `ask` waits for a yes. The question shows the tool, the rule, the flow rule, the labels, what set each label, the arguments and the pin. A source is a server and either its answers or its tool definitions; the gateway does not know which text made the agent send the call. In a run with `untrusted_seen` the question says so and tells you to say yes only to a call that you asked for. Text from the agent or a server is escaped, and each of its lines starts with `|`. Arguments that are too long are cut, and the question says that they are not complete.

There are two ways:

1. **Through the client**, if it says that it supports form questions (`elicitation`). The gateway returns `input_required` with a signed `requestState`. Only an accepted form with exactly `yes` approves. A missing, declined, cancelled or odd answer is a no.
2. **In a second terminal**, for other clients or with `through_client = false`. The agent gets a refusal that says so. You answer with the command below while the gateway runs, and the agent sends the same call again.

```
uv run python -m mcp_gateway approve --config <file.toml>
```

- A yes is for one call: this run, server, tool, definition, arguments, labels and rule. It works once and ends with the question, `lifetime` seconds after it was asked. What runs is the call that was shown, not what the client sends back.
- After a yes, pin, rules, schema and flow are checked again, and pin, labels and time once more just before sending. If something changed, the call is refused.
- Open questions are only in the memory of the gateway. Nothing about them is on disk, except the records in the log. A restart ends them all.
- The command talks to the gateway through a named pipe (Windows) or a socket. Both sides prove that they have the audit key.

| Key in `[approval]` | Default | Meaning |
|---|---|---|
| `through_client` | `true` | use the client if it can ask |
| `lifetime` | 300 | seconds from the question to the call, at most 3600 |
| `max_open` | 8 | open questions, at most 64 |
| `max_per_minute` | 10 | new questions in a minute |

More questions than that are refused without asking.

What an approval does not prove:

- An answer through the client is only as trustworthy as the client. A client can answer without showing you the question. Antigravity CLI 1.6.2 in print mode does this and says no; another client could say yes. If you do not trust the client, set `through_client = false`.
- An agent with its own shell under your account can run the `approve` command in a terminal it controls, or read the key and answer the gateway itself. The terminal check only prevents accidents.
- A server can ask its own question through the client and make it look like one of ours. It cannot approve a call that way.
- Another program under your account can take the pipe name first. Then the gateway cannot ask in the terminal and refuses the call.
- You can approve a bad call.

For experiments, each control can be switched off:

```toml
[evaluation]
switch_off = ["pins", "policy", "flow", "pii"]   # any of them; "policy" includes the schema check
```

The gateway then prints a warning at each start, the start record in the log names the controls, and `verify` reports them.

- `flow` off: no labels are kept and the flow rule does not run, so `definitions`, `lookup_tools` and `known_hosts` have no effect. `ask` rules still ask, because they belong to the policy. The question then says that the labels are not known.
- `policy` off: no rules and no schema check. The flow rule still asks or refuses.
- `pins` off: an approval is still only for the definition that was shown.
- `pii` off: nothing is masked and nothing is restored. Nothing is restored with `policy` off either.

A second switch, `any_item = true`, lets a scope entry say `any` for the item too, so that the entry only names the tool. It has the same warning, is in the start record and is reported by `verify`. The task scope itself has no switch: with a scope file it is always checked, also when all controls are off.
