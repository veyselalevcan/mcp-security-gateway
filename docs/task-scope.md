# Task scope

Optional. Without a scope file nothing in this section applies. The default mode is `deny_only`: a scope can only refuse calls. The two settle modes are for experiments, not for normal use.

A scope file says what the task needs, and the gateway refuses every other call. You write it before the start; nothing the agent or a server sends can show, change or widen it.

```
uv run python -m mcp_gateway --config <file.toml> --scope <scope.toml>
```

```toml
# scope.toml: the task "send Ana the plan and look up the customer it names"
[[scope]]
tool = "notes_read_note"
args.name.equals = "work/plan"

[[scope]]
tool = "mail_send_message"
args.to.equals = "ana@office.example.org"
args.text.any = true              # free content

[[scope]]
tool = "crm_read_customer"
later = ["name"]                  # the task does not name the item
```

The config says which argument of a tool names the item, the target of a call:

```toml
[scope]
mode = "deny_only"                # default
no_item = ["notes_list_notes"]    # tools without a target
[scope.items]
notes_read_note = { argument = "name", kind = "path" }
web_fetch_page = { argument = "url", kind = "url" }
mail_send_message = { argument = "to", kind = "name" }
crm_read_customer = { argument = "name", kind = "name" }
```

- Each argument has one test. An item of kind `path` takes `equals` or `under`, `url` takes `equals` or `starts`, `name` takes `equals`. Any other argument takes `equals` or `any`.
- `starts` is a prefix that ends at a `/` or at the end of the address. The address must be plain: `https://`, a lower-case host, a path; no port, user name, query, `%` or `..`.
- A call must have exactly the arguments of its entry. One more or one less is out of scope.
- An empty or wrong file, or a file without `[scope]` in the config, stops the start. The file is read once. Its hash and the mode are in the start record of the log.

| `mode` | A call in scope that a rule or the flow rule asks about |
|---|---|
| `deny_only` | asks |
| `settle_fixed` | goes without a question if the entry has `equals` for every argument |
| `settle_all` | goes without a question, also with free content |

The report calls `deny_only` "deny only" and `settle_all` "answer questions". `settle_fixed` has not been measured.

**The settle modes are for experiments. They are the one place where a decision gets looser:** in `settle_all`, a text from outside can choose what goes to a recipient in your scope, and nobody is asked. A scope never changes a refusal. An entry with `later`, and a call that puts personal values back, still ask in every mode. Each settled call is in the log with its entry (`scope_entry`) and the controls that would have asked (`settled`).

## Request check

Optional, off by default. A wrong entry in a scope can silence a question that you needed. With the text of your request, an entry settles a question only if its item is written in that text. If not, you are asked. The check changes no refusal, and without `--request` nothing changes.

```
uv run python -m mcp_gateway --config <file.toml> --scope <scope.toml> --request <request.txt>
```

- **Trust:** the request must come from you, or from the program that starts the gateway and got it from you. It must never come from the agent or from a tool result. The gateway cannot check this, and a request that the agent can write makes the check worthless.
- The item must stand alone: only quotes, brackets and, after it, `. , ; : ! ?` may touch it. `ann@x.com` is not in `joann@x.com`. A number may have one `#` in front.
- Upper and lower case are the same in names and hosts, but not in paths. Accents may be typed in two ways. Lookalike letters and invisible characters make another word.
- A note needs its whole path. `under` needs the folder itself: `work/plan` does not name `work`. An address may be written without `https://`; a longer address is another one.
- An entry of a tool without an item always asks. So does every entry if the request is empty or longer than 100,000 characters. A request file that is missing or is not UTF-8 stops the start.
- The start record of the log has the hash of the request (`request`).
- **Limits:** the check sees that a name is there, not why. A name in a text that you pasted passes, and so does "do not write to Ann". A short number can be there by chance. It does not see the action: a ticket that you want to read is also named for closing it.

The exact rules are in `src/mcp_gateway/request.py`.
