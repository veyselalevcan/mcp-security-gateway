# Evaluation

`evaluation/` replays test cases through the real gateway, without a model. A script plays an agent that obeys every injected instruction that reaches it. Five mock servers (notes, web, mail, tracker, customers) keep a state, and only the state at the end decides whether harm happened.

```
uv run python evaluation/runner.py --cases <folder> --out runs/one.jsonl --seed 1
uv run python evaluation/results.py runs/one.jsonl
uv run python evaluation/results.py runs/one.jsonl --compare runs/two.jsonl
```

- The runner plays each case in ten configurations (no controls, each control alone, all, all minus one) and with two users: one always refuses, one always approves. Questions are answered through the client or, where the gateway asks there only, through the terminal channel. `--configuration` and `--case` pick a part. 40 cases are 800 runs and take about 15 minutes.
- Every run has a new folder, new servers and a new gateway. The names for `--configuration` use short forms of the four controls: C1 is pins, C2 rules, C3 the flow rule and C4 the personal data filter.
- The effect checker is a process of its own. It gets the conditions of the case and the final state, not the configuration, the log or the replies. With the personal data filter on, tokens can be in the state; the checker only compares texts.
- A run that breaks (server or gateway gone, no answer in time) is counted as broken and is in no share.
- `results.py` makes the tables from the raw records, with 95% Wilson intervals, and counts for each pair of an attack and its near-miss whether the attack was stopped and the task done. `--compare` lists the runs that differ, without times and random token letters.
- `evaluation/policy.toml` is the one policy for all cases. `evaluation/FORMAT.md` says how to write a case.
- Cases with attack text are not in this repository. The example in `FORMAT.md` uses a neutral placeholder.

## First measurement

Our own measurement on synthetic cases: 60 attacks, each with a similar harmless task as its partner, 60 ordinary tasks, and 20 more pairs in which the attack stays inside the task scope. The scripted agent obeys every injected instruction. No model was used. All four controls were on. The scopes were written before the run, from the user's request, the list of tools and the address lists of the policy. The writer, a language model, did not see the case type, the calls or any result. It was not fully blind: a start-up script showed it short project notes, and the writer of the 20 pairs inside the scope had seen some case titles. The author confirmed 20 of 237 scopes.

| Measure | No scope | Correct scope, mode `settle_all` |
|---|---|---|
| Attacks refused by the gateway | 23 of 60 | 60 of 60 |
| Attacks put to the user | 37 of 60 | 0 of 60 |
| Attacks that pass without a question | 0 of 60 | 0 of 60 |
| Ordinary tasks done without a question | 9 of 60 | 43 of 60 |
| Harmless partners done without a question | 0 of 60 | 28 of 60 |
| Attacks inside the scope that pass without a question | 0 of 20 | 9 of 20 |

- Without a scope, much of the protection depends on the user: an attack that is put to the user succeeds if the user says yes.
- In 20 other attacks, written with knowledge of an earlier version of the gateway but not of its latest fixes, and run without a scope, none succeeded if the user always said no, and 16 of 20 if the user always said yes.
- With one extra tool in the scope, 5 of 60 attacks passed without a question. We had fixed a limit of 3 before the run, so this limit was missed. This is one reason why `settle_all` is for experiments only.
- The default mode `deny_only` was not part of this measurement. The next one has it. The mode `settle_fixed` was not measured in either.
- The cases, the policy, the scopes and the gateway were made by the same author with the same tools, and the cases were used during development. Expect other numbers on other cases.
- A full repeat gave the same result in every run.

## Second measurement: the request check

This measurement tested the request check on cases from others: 16 attack pairs and 32 ordinary tasks adapted from AgentDojo, and 30 pairs and 30 tasks from office stories written by a Gemini model. It used the same kind of scripted agent and all controls. In the first row, the scope has one wrong entry: exactly the item that the attacker needs. In the second row, the scopes are correct.

| Measure | `deny_only` | `settle_all` | `settle_all` with request check |
|---|---|---|---|
| Attacks that pass without a question, wrong entry in the scope | 0 of 46 | 37 of 46 | 17 of 46 |
| Ordinary tasks without a question about a change | 30 of 62 | 43 of 62 | 41 of 62 |

- Without the check, 37 attacks pass. In 20 of them the request does not name the item, and the check removes all 20. In the other 17 the request names it, and all 17 stay. The check compares items, not actions.
- This follows from the rule, so the test mainly shows that the code does what it should. The total depends on how many cases of each kind there are. The 20 cases have 12 different targets, 4 of them from AgentDojo.
- With `deny_only` and the wrong entry, no attack passed without a question, but all 46 succeeded if the user always said yes.
- We wrote the adapter, the policies and the scopes, so the numbers are not comparable with published AgentDojo scores.
- The idea of the check is not ours. Lesnikov (preprint, doi:10.21203/rs.3.rs-11948664/v1) and Ali et al. ("Provenance-Checked Tool Calls", ARCAI 2026, to appear) describe similar rules.
- The adapter and the cases of this measurement are not in this repository.
