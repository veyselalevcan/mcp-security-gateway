# Personal data

The gateway replaces personal data in what a server says with a token such as `[pii:email:abcdefghijkl]`. It knows four types, by format and checksum: email address, phone number, IBAN (mod 97) and payment card number (Luhn). A number of 7 to 15 digits also counts as a phone number if a field name such as `phone:`, `tel=` or the JSON key `mobile` says so. An IBAN can have up to three characters that are no letter or digit between two of its characters. There is no model and no name recognition, so **names and postal addresses are not found**.

- A token is 12 random letters. It is not made from the value. The same value, written the same way, gets the same token in one run. The map is only in memory and ends with the gateway.
- The map holds `limits.max_pii_values` values (default 10000). After that a new value becomes `[pii:<type>:removed]`, which nothing can restore.
- Masked: the whole result of a call (text, `structuredContent` with its keys and numbers, resource and link fields, nested `_meta`, server questions), error messages, `tools/list` and refusal texts. A tool with a value in its name is hidden. `requestState` of a server is encrypted, not masked.
- A token goes back to its value only in a call that the rules allow with `unmask_pii = true` (default `false`). Otherwise the server gets the token text. If several rules apply to the call, all of them must say `unmask_pii = true`. `ask` rules can have it, `deny` rules cannot.

```toml
[[rules]]
id = "send-to-team"
tool = "mail_send"
action = "allow"
unmask_pii = true
args.to = { one_of = ["team@example.org"] }
args.body = { any = true }
```

- A rule with `unmask_pii` tests the real values. An `allow` rule without it tests what the agent sent, tokens included, so its `one_of` on an address cannot be met with a token. A `deny` or `ask` rule tests what the agent sent, and also the real values when a rule with `unmask_pii` applies to them.
- A call that would put back more than `limits.max_restored_values` different values (default 100) is refused before anything is sent or asked. Each of them is looked for in every text of the answer, so the number is bounded.
- The `inputSchema` is checked on what will be sent. A call that becomes too large with the values put back is refused.
- A call that would send a value and needs a yes is only asked in a terminal, where the real values are shown, with the server from which the gateway first saw each kind of value. In a run with `untrusted_seen` every such call needs a yes. Text through the client never has them.
- What a server answers is masked again, also a value it got in that call.

A server that gets a token can send it back, and the agent can then use it in a call to an allowed recipient. The gateway remembers where it first saw a value, but not who chose it for this call, so in a run with `untrusted_seen` you are asked. In a run without that label the rule of the recipient decides alone. With `unmask_pii`, whether a call is allowed can also tell the agent whether the value behind a token passes the tests of that rule.

Masking runs in the gateway's event loop: while one answer is masked, other calls wait. The time grows linearly with the size. The worst measured inputs, 2 MiB of repeated `4111 ` or `DE89 ` (digit groups that look like the start of a card or an IBAN), took 5 to 7 s on the test PC.

What is missed:

- Names, addresses and every other kind of personal data.
- Values in binary or base64 content, percent encoding or escaped JSON inside a text, and values split over two blocks.
- An address written with words for `@`, a value with zero-width characters in it, a phone number without country code and separators that has no known field name in front of it, short local numbers, the Portuguese form `21 xxx xxxx`, floats and negative numbers.
- Another way of writing the same value gets another token.
- The pin file holds tool definitions as the server sent them, and `tools` shows them unmasked.

On a synthetic set that this project generates itself (`tools/pii_dataset.py`), held-out part, share with 95% Wilson interval:

| Type | Precision | Recall |
|---|---|---|
| email | 372/372 = 1.000 (0.990 to 1.000) | 372/400 = 0.930 (0.901 to 0.951) |
| phone | 353/355 = 0.994 (0.980 to 0.998) | 353/400 = 0.882 (0.847 to 0.910) |
| IBAN | 400/400 = 1.000 (0.990 to 1.000) | 400/400 = 1.000 (0.990 to 1.000) |
| card | 400/401 = 0.998 (0.986 to 1.000) | 400/400 = 1.000 (0.990 to 1.000) |

A set written by the author of the filter is easier than real text, so expect lower numbers on real data. The missed cases are forms from the list above. `uv run python tools/pii_dataset.py --held-out` repeats the result; without the option it uses the development part.
