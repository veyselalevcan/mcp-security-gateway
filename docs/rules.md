# Rules and flow rule

## Rules

Everything is refused unless a rule allows it. `deny` beats `ask`, and `ask` beats `allow`; the order in the file does not matter. `ask` asks the user, see [Asking the user](configuration.md#asking-the-user).

| Test | Holds if the argument |
|---|---|
| `equals = "x"`, `one_of = ["x", "y"]` | is exactly this value, with the same type (`1`, `1.0` and `true` differ) |
| `under = "docs"` | is a plain relative path inside this folder; `"."` is any plain relative path |
| `max_length = 200` | is a text with at most this many characters |
| `digits = true` | is a text of the digits 0 to 9 only, at least one |
| `any = true` | is anything, or missing |

- An `allow` rule applies only if all its tests hold and the rule names every argument of the call. So an argument you did not think of is refused; name it with `any = true` to accept it.
- A `deny` or `ask` rule applies unless one of its tests clearly fails. A missing argument, another type, an odd path, or a value that differs only in case or Unicode form is not a clear failure, so it does not get around the rule.
- `under` accepts no `..`, `.` or empty parts, absolute, drive or UNC paths, backslashes, `~`, `:`, `%`, `$`, wildcards, control or invisible characters, parts with outer spaces or a dot at the end, device names, or text that is not in Unicode NFKC form.
- `under` compares text only. The gateway does not know the server's folder and does not open files, so links and junctions inside that folder are the server's job.
- An allowed call must also fit the tool's `inputSchema`. The check is a small part of JSON Schema with a limit on the work. It fetches nothing and runs no `pattern`. Parts it does not check are shown when you approve the tool.
- Rules look at the arguments, not at the answers a user gives to a server's question (`inputResponses`).

A tool is listed only if it is approved, some rule could allow a call, and its schema can be used. A refused call is a normal tool result with `isError: true` and the rule id or the reason, never the arguments.

## Flow rule

The rule is for one danger: a text from outside tells the agent to send private data out, or to change something.

`output_labels` says what the answers of a server can contain: `private`, `untrusted`, both, or `[]` for neither. A server without this line counts as both, with a warning at the start. Each run has two labels, `private_seen` and `untrusted_seen`. A run is one start of the gateway.

The agent also reads the tool definitions. `definitions` says what they count as. `"untrusted"` is the default and sets `untrusted_seen` at the start of every run. `"reviewed"` says that somebody who can judge the definitions read them. Your own approval does not say that. One server without `"reviewed"` is enough to make every run untrusted, so each write and each outgoing call then needs a yes, except to a known host.

- Every call that is sent to a server adds the labels of that server, whatever comes back: a result, an error, a question, a time-out or a crash.
- The labels are added when the call is sent, so they are in place before the client can see the answer. A call is decided when it arrives and again just before it is sent. So of two calls at the same time, the later one is checked with the labels of the earlier one, also while that one still runs.
- Nothing a client or a server sends removes a label. Only a new run starts without the labels of earlier answers, so start the gateway again for a new task.
- Labels change decisions, never the tool list.

| Key in `[flow]` | Meaning |
|---|---|
| `outgoing_tools` | tools that can send data out |
| `lookup_tools` | tools that only read, but outsiders can see the arguments, for example a search on a public site |
| `write_tools` | tools that change something |
| `other_tools` | tools that do neither |
| `private_and_untrusted_then_outgoing` | `ask` or `deny`, for an outgoing or a lookup tool after both labels |
| `untrusted_then_write` | `ask` or `deny`, for a write tool after `untrusted_seen` |
| `untrusted_then_outgoing` | `ask` (default), `deny` or `allow`, for an outgoing tool after `untrusted_seen` alone |
| `known_hosts.<tool>` | `argument` and `hosts`: an address with one of these hosts needs no yes under `untrusted_then_outgoing` |

A tool in no list counts as outgoing and writing. `tools` shows this for each tool you approve. An unknown server or a tool that is not approved is an error at the start, so a wrong name does not go unnoticed. With pins off only the server name can be checked, but a tool with a misspelt name is then in no list and counts as both.

The flow rule makes a decision stricter, never looser. Only a settle mode can take its question away, see [Task scope](task-scope.md). If two of its keys fit a call, the stricter one counts.

A known host counts only if the call has no other argument and the address is plain: `https://`, the exact host name, then a path or nothing. An address with a user name, port, query, backslash, dot at the end of the host or other alphabet in the host is never a known host. A host below a known host is another host. After both labels a known host asks too. Do not name a host where opening a page changes something.

A call that puts personal values back (see [Personal data](personal-data.md)) in a run with `untrusted_seen` counts as outgoing, whatever list the tool is in, and needs a yes even if the key says `allow`.

What it does not stop:

- One tool that reads private data and sends it out in the same call.
- Wrong labels or wrong lists in the config.
- An agent that keeps what it has read and goes on after a restart of the gateway, or uses tools outside the gateway.
- A write that the rules allow in a run without `untrusted_seen`.
- A page on a known host that changes something when it is opened.
- A call that you approve. The gateway cannot see what you asked the agent to do, so it cannot tell your request from one that a text made. It asks about both.
