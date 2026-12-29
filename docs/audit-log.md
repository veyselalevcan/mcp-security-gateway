# Audit log

```
uv run python -m mcp_gateway verify --config <file.toml>
```

- One JSON line each for gateway start and stop, every call before it is forwarded, its outcome, every call refused before forwarding, every approved tool, the servers with untrusted definitions at each start, and each new or changed definition the gateway meets. Also each label added, each question, answer and expired question. Calls carry the decision, the rule id, the flow rule and the pin.
- Each line has the SHA-256 hash of the line before. The exact byte form is described in `audit.py`.
- A call records how many values of each type were put back (`restored`) and masked (`masked`), never a value or a token map.
- No argument text, result text, `requestState`, `_meta` or paths. Arguments appear as an HMAC-SHA256 with the key file, so a short argument cannot be guessed without the key. The name in a refused call is cut to 128 characters.
- If the record before a call cannot be written, the call is not run. A question is not shown and a yes does not count without its record. If the outcome record cannot be written, the client still gets the real result, and later calls are refused until a restart.
- A log that fails its check is left as it is and the gateway does not start. To start a new log, move the log, the head and the key away together, delete the pin file and approve the tools again.
- Only one gateway can use a log at a time. `tools` and `verify` need the gateway to be stopped; `approve` needs it to run.

Exit codes of `verify`:

| Code | Meaning |
|---|---|
| 0 | The chain and the head agree. |
| 1 | Problem, with the first bad line. |
| 2 | Not checked: key missing, log in use or unreadable. |
| 3 | The log has one line more than the head. A crash or a change of one line: it cannot tell. |

What it detects: changed, removed, added or moved lines, a half line, a cut end, a replaced or rebuilt log, and a log or head put back to an older state.

What it does not detect:

- The log and the head put back together to the same older state.
- Anyone with full access to the same user account can rewrite the log, the head and the key together.
- One line added or the head one record behind looks like a crash (code 3). The next start records it as `unconfirmed`.

Records are flushed to the operating system, so they survive a killed gateway. Only start, stop and approval records are forced to disk (about 45 ms each time on the development PC, too slow for every call). A power cut or system crash can lose the last records and leave a log that fails its check, which looks the same as tampering.
